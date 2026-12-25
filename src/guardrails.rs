//! Memory and concurrency guardrails for small relays (e.g. 1 GiB `n1` hosts).
//!
//! - Optional cgroup-aware auto-sizing of `max_connections` and `max_sessions`.
//! - Global in-flight request byte budget (semaphore).
//! - Memory-pressure watermark feature shedding (`shake`, anonymous `files`,
//!   `presence_mesh` forwarding, `stickers` uploads) while keeping core relay
//!   forwarding and mailbox delivery alive.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use serde::Serialize;

use crate::subsystem_stats::ProcessStats;

/// Minimum connection/session cap when auto-sizing from memory.
const MIN_AUTO_CAP: usize = 256;
/// Approximate steady-state memory per TLS WebSocket client (bytes), including rustls buffers.
const EST_BYTES_PER_WS: u64 = 68 * 1024;
/// Approximate steady-state memory per QUIC endpoint session (bytes), measured on Linux x86_64.
const EST_BYTES_PER_QUIC: u64 = 90 * 1024;
/// How often `/proc/self/status` is sampled for memory-pressure shedding.
const PRESSURE_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Watermarks with hysteresis (percent of memory limit).
const ELEVATED_ENTER_PCT: u64 = 70;
const ELEVATED_EXIT_PCT: u64 = 60;
const CRITICAL_ENTER_PCT: u64 = 85;
const CRITICAL_EXIT_PCT: u64 = 75;

/// Effective connection/session caps after optional cgroup auto-sizing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EffectiveCaps {
    pub max_connections: usize,
    pub max_sessions: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
    pub auto_sized: bool,
}

/// Computes safe connection and session caps for a given memory limit without ever raising
/// above the explicitly configured caps (0 in `configured_connections` means unlimited).
pub fn auto_scale_caps(
    limit_bytes: u64,
    configured_connections: usize,
    configured_sessions: usize,
) -> EffectiveCaps {
    // Reserve 40% for OS, redb cache, runtime stacks, and burst headroom.
    let usable = limit_bytes.saturating_mul(60) / 100;
    // Split usable connection memory: ~45% for relay WS, ~35% for QUIC endpoint sessions,
    // leaving ~20% for in-flight buffers and maps.
    let ws_budget = usable.saturating_mul(45) / 100;
    let quic_budget = usable.saturating_mul(35) / 100;

    let auto_conns = (ws_budget / EST_BYTES_PER_WS).max(MIN_AUTO_CAP as u64) as usize;
    let auto_sess = (quic_budget / EST_BYTES_PER_QUIC).max(MIN_AUTO_CAP as u64) as usize;

    let max_connections = if configured_connections == 0 {
        auto_conns
    } else {
        configured_connections.min(auto_conns)
    };
    let max_sessions = configured_sessions.max(1).min(auto_sess);

    EffectiveCaps {
        max_connections,
        max_sessions,
        memory_limit_bytes: Some(limit_bytes),
        auto_sized: true,
    }
}

/// Resolves effective caps from config and optional cgroup memory limit.
pub fn resolve_caps(
    auto_size: bool,
    soft_limit_mib: u64,
    configured_connections: usize,
    configured_sessions: usize,
) -> EffectiveCaps {
    let limit = if soft_limit_mib > 0 {
        Some(soft_limit_mib.saturating_mul(1024 * 1024))
    } else {
        ProcessStats::capture().memory_limit_bytes
    };
    if auto_size && let Some(bytes) = limit {
        return auto_scale_caps(bytes, configured_connections, configured_sessions);
    }
    EffectiveCaps {
        max_connections: configured_connections,
        max_sessions: configured_sessions.max(1),
        memory_limit_bytes: limit,
        auto_sized: false,
    }
}

/// Memory pressure tier derived from RSS / memory limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureLevel {
    Normal,
    Elevated,
    Critical,
}

impl PressureLevel {
    /// Transitions from `prev` using hysteresis so RSS near a boundary does not flap every 5 s:
    /// - Enter Elevated >= 70%, return to Normal < 60%.
    /// - Enter Critical >= 85%, leave Critical < 75% (to Normal if < 60%, else Elevated).
    pub fn next(prev: Self, rss_bytes: u64, limit_bytes: u64) -> Self {
        if limit_bytes == 0 {
            return Self::Normal;
        }
        let pct = rss_bytes.saturating_mul(100) / limit_bytes;
        match prev {
            Self::Normal => {
                if pct >= CRITICAL_ENTER_PCT {
                    Self::Critical
                } else if pct >= ELEVATED_ENTER_PCT {
                    Self::Elevated
                } else {
                    Self::Normal
                }
            }
            Self::Elevated => {
                if pct >= CRITICAL_ENTER_PCT {
                    Self::Critical
                } else if pct < ELEVATED_EXIT_PCT {
                    Self::Normal
                } else {
                    Self::Elevated
                }
            }
            Self::Critical => {
                if pct < ELEVATED_EXIT_PCT {
                    Self::Normal
                } else if pct < CRITICAL_EXIT_PCT {
                    Self::Elevated
                } else {
                    Self::Critical
                }
            }
        }
    }
}

/// Optional features that may be shed under memory pressure (core relay + mailbox stay alive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShedFeature {
    Stickers,
    Files,
    PresenceMesh,
    Shake,
}

impl ShedFeature {
    pub fn shed_at(self, pressure: PressureLevel) -> bool {
        match (self, pressure) {
            (_, PressureLevel::Normal) => false,
            (ShedFeature::Stickers | ShedFeature::Files, PressureLevel::Elevated) => true,
            (ShedFeature::PresenceMesh | ShedFeature::Shake, PressureLevel::Elevated) => false,
            (_, PressureLevel::Critical) => true,
        }
    }
}

/// Snapshot exposed in `/stats`.
#[derive(Debug, Clone, Serialize)]
pub struct GuardrailsStats {
    pub pressure: PressureLevel,
    pub shed_under_pressure: bool,
    pub effective_max_connections: usize,
    pub effective_max_sessions: usize,
    pub effective_status_cache_max: usize,
    pub auto_sized: bool,
    pub inflight_bytes: usize,
    pub max_inflight_bytes: usize,
    pub shed_total: u64,
    pub inflight_rejected_total: u64,
}

/// Live memory-pressure and global in-flight byte guard shared across subsystems.
#[derive(Debug)]
pub struct MemoryGuard {
    caps: EffectiveCaps,
    shed_under_pressure: bool,
    max_inflight_bytes: usize,
    status_cache_max_entries: usize,
    inflight_bytes: AtomicUsize,
    shed_total: AtomicU64,
    inflight_rejected: AtomicU64,
    cached_pressure: Mutex<(Instant, PressureLevel)>,
}

impl MemoryGuard {
    pub fn new(caps: EffectiveCaps, max_inflight_mib: usize) -> Arc<Self> {
        Self::with_options(caps, false, max_inflight_mib, 100_000)
    }

    pub fn with_options(
        caps: EffectiveCaps,
        shed_under_pressure: bool,
        max_inflight_mib: usize,
        configured_status_cache_max: usize,
    ) -> Arc<Self> {
        let past = Instant::now()
            .checked_sub(PRESSURE_POLL_INTERVAL)
            .unwrap_or_else(Instant::now);
        let status_cache_max_entries = if caps.auto_sized
            && caps
                .memory_limit_bytes
                .is_some_and(|b| b <= 2 * 1024 * 1024 * 1024)
        {
            configured_status_cache_max.clamp(64, 4_096)
        } else {
            configured_status_cache_max.max(64)
        };
        Arc::new(Self {
            caps,
            shed_under_pressure,
            max_inflight_bytes: max_inflight_mib.saturating_mul(1024 * 1024),
            status_cache_max_entries,
            inflight_bytes: AtomicUsize::new(0),
            shed_total: AtomicU64::new(0),
            inflight_rejected: AtomicU64::new(0),
            cached_pressure: Mutex::new((past, PressureLevel::Normal)),
        })
    }

    pub fn caps(&self) -> EffectiveCaps {
        self.caps
    }

    pub fn status_cache_max_entries(&self) -> usize {
        self.status_cache_max_entries
    }

    /// Current memory pressure level (sampled at most once per [`PRESSURE_POLL_INTERVAL`]).
    pub fn pressure(&self) -> PressureLevel {
        let Some(limit) = self.caps.memory_limit_bytes else {
            return PressureLevel::Normal;
        };
        let now = Instant::now();
        let prev = {
            let guard = self.cached_pressure.lock().unwrap_or_else(|p| p.into_inner());
            if now.duration_since(guard.0) < PRESSURE_POLL_INTERVAL {
                return guard.1;
            }
            guard.1
        };
        let level = ProcessStats::capture()
            .rss_bytes
            .map(|rss| PressureLevel::next(prev, rss, limit))
            .unwrap_or(PressureLevel::Normal);
        if level != prev {
            tracing::warn!(
                ?prev,
                ?level,
                limit_bytes = limit,
                "relay memory pressure changed"
            );
        }
        *self.cached_pressure.lock().unwrap_or_else(|p| p.into_inner()) = (now, level);
        level
    }

    /// Returns `true` when `shed_under_pressure` is enabled and `feature` should be shed.
    pub fn should_shed(&self, feature: ShedFeature) -> bool {
        if !self.shed_under_pressure {
            return false;
        }
        let shed = feature.shed_at(self.pressure());
        if shed {
            self.shed_total.fetch_add(1, Ordering::Relaxed);
        }
        shed
    }

    /// Attempts to reserve `bytes` from the global in-flight budget. When `max_inflight_bytes == 0`
    /// the budget is disabled and always succeeds.
    pub fn try_reserve_inflight(self: &Arc<Self>, bytes: usize) -> Option<InflightPermit> {
        if self.max_inflight_bytes == 0 || bytes == 0 {
            return Some(InflightPermit {
                guard: Arc::clone(self),
                bytes: 0,
            });
        }
        let mut cur = self.inflight_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(bytes);
            if next > self.max_inflight_bytes {
                self.inflight_rejected.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match self
                .inflight_bytes
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => {
                    return Some(InflightPermit {
                        guard: Arc::clone(self),
                        bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn stats(&self) -> GuardrailsStats {
        GuardrailsStats {
            pressure: self.pressure(),
            shed_under_pressure: self.shed_under_pressure,
            effective_max_connections: self.caps.max_connections,
            effective_max_sessions: self.caps.max_sessions,
            effective_status_cache_max: self.status_cache_max_entries,
            auto_sized: self.caps.auto_sized,
            inflight_bytes: self.inflight_bytes.load(Ordering::Relaxed),
            max_inflight_bytes: self.max_inflight_bytes,
            shed_total: self.shed_total.load(Ordering::Relaxed),
            inflight_rejected_total: self.inflight_rejected.load(Ordering::Relaxed),
        }
    }
}

/// RAII release for reserved in-flight bytes.
pub struct InflightPermit {
    guard: Arc<MemoryGuard>,
    bytes: usize,
}

impl Drop for InflightPermit {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.guard.inflight_bytes.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_scale_caps_fits_1_gib_n1_safely() {
        let one_gib = 1024 * 1024 * 1024;
        let caps = auto_scale_caps(one_gib, 0, 20_000);
        assert!(caps.auto_sized);
        assert!(caps.max_connections >= 3_500 && caps.max_connections <= 4_500);
        assert!(caps.max_sessions >= 2_000 && caps.max_sessions <= 2_600);
    }

    #[test]
    fn auto_scale_never_exceeds_explicit_smaller_config() {
        let eight_gib = 8 * 1024 * 1024 * 1024;
        let caps = auto_scale_caps(eight_gib, 500, 300);
        assert_eq!(caps.max_connections, 500);
        assert_eq!(caps.max_sessions, 300);
    }

    #[test]
    fn pressure_hysteresis_and_feature_shedding_order() {
        // Enter Elevated at 70%, stay Elevated at 65%, drop to Normal below 60%.
        let mut p = PressureLevel::Normal;
        p = PressureLevel::next(p, 690, 1000);
        assert_eq!(p, PressureLevel::Normal);
        p = PressureLevel::next(p, 700, 1000);
        assert_eq!(p, PressureLevel::Elevated);
        p = PressureLevel::next(p, 650, 1000);
        assert_eq!(p, PressureLevel::Elevated);
        p = PressureLevel::next(p, 590, 1000);
        assert_eq!(p, PressureLevel::Normal);

        // Enter Critical at 85%, stay Critical at 78%, drop to Elevated at 74%, Normal below 60%.
        p = PressureLevel::next(p, 850, 1000);
        assert_eq!(p, PressureLevel::Critical);
        p = PressureLevel::next(p, 780, 1000);
        assert_eq!(p, PressureLevel::Critical);
        p = PressureLevel::next(p, 740, 1000);
        assert_eq!(p, PressureLevel::Elevated);
        p = PressureLevel::next(p, 590, 1000);
        assert_eq!(p, PressureLevel::Normal);

        // Shedding order: Stickers + Files at Elevated; PresenceMesh + Shake only at Critical.
        assert!(!ShedFeature::Stickers.shed_at(PressureLevel::Normal));
        assert!(ShedFeature::Stickers.shed_at(PressureLevel::Elevated));
        assert!(ShedFeature::Files.shed_at(PressureLevel::Elevated));
        assert!(!ShedFeature::PresenceMesh.shed_at(PressureLevel::Elevated));
        assert!(!ShedFeature::Shake.shed_at(PressureLevel::Elevated));
        assert!(ShedFeature::PresenceMesh.shed_at(PressureLevel::Critical));
        assert!(ShedFeature::Shake.shed_at(PressureLevel::Critical));
    }

    #[test]
    fn inflight_budget_enforces_cap_and_releases_on_drop() {
        let caps = EffectiveCaps {
            max_connections: 100,
            max_sessions: 100,
            memory_limit_bytes: None,
            auto_sized: false,
        };
        let guard = MemoryGuard::new(caps, 1); // 1 MiB
        let p1 = guard.try_reserve_inflight(600 * 1024).expect("first fits");
        assert!(guard.try_reserve_inflight(600 * 1024).is_none());
        assert_eq!(guard.stats().inflight_rejected_total, 1);
        drop(p1);
        let _p2 = guard.try_reserve_inflight(600 * 1024).expect("fits after drop");
    }
}
