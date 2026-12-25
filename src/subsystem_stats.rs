//! Per-subsystem memory estimates, session tier counters, rolling activity rates,
//! and process/cgroup memory readings for `/stats` and admin stats.
//!
//! Counts and byte estimates only: never endpoint IDs or IP addresses.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use serde::Serialize;

const RATE_WINDOW_SECS: usize = 10;

/// Rolling 10-second per-second rate counter with a cumulative total.
#[derive(Debug)]
pub struct RateCounter {
    total: AtomicU64,
    buckets: Mutex<[(u64, u64); RATE_WINDOW_SECS]>,
}

impl Default for RateCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateCounter {
    pub fn new() -> Self {
        Self {
            total: AtomicU64::new(0),
            buckets: Mutex::new([(0, 0); RATE_WINDOW_SECS]),
        }
    }

    pub fn record(&self) {
        self.record_at(unix_secs());
    }

    pub fn record_at(&self, sec: u64) {
        self.total.fetch_add(1, Ordering::Relaxed);
        let idx = (sec as usize) % RATE_WINDOW_SECS;
        let mut b = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        if b[idx].0 == sec {
            b[idx].1 = b[idx].1.saturating_add(1);
        } else {
            b[idx] = (sec, 1);
        }
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    pub fn per_sec(&self) -> f64 {
        self.per_sec_at(unix_secs())
    }

    pub fn per_sec_at(&self, now_sec: u64) -> f64 {
        let cutoff = now_sec.saturating_sub(RATE_WINDOW_SECS as u64 - 1);
        let b = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        let sum: u64 = b
            .iter()
            .filter(|(s, _)| *s >= cutoff && *s <= now_sec)
            .map(|(_, c)| *c)
            .sum();
        let rate = (sum as f64) / (RATE_WINDOW_SECS as f64);
        (rate * 100.0).round() / 100.0
    }
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Session tier for endpoint accounting (ready for Phase 2 tiered admission).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionTier {
    Tier0,
    Tier1,
    Tier2,
}

/// Live endpoint session counts by tier and active `watch` delegations.
#[derive(Debug, Default)]
pub struct SessionTracker {
    tier0: AtomicUsize,
    tier1: AtomicUsize,
    tier2: AtomicUsize,
    watching: AtomicUsize,
    pub handshakes: RateCounter,
}

impl SessionTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enter(self: &Arc<Self>, tier: SessionTier) -> SessionGuard {
        self.handshakes.record();
        self.counter(tier).fetch_add(1, Ordering::Relaxed);
        SessionGuard {
            tracker: Arc::clone(self),
            tier,
        }
    }

    pub fn enter_watch(self: &Arc<Self>) -> WatchGuard {
        self.watching.fetch_add(1, Ordering::Relaxed);
        WatchGuard {
            tracker: Arc::clone(self),
        }
    }

    pub fn snapshot(&self, total: usize, max: usize) -> SessionsByTier {
        SessionsByTier {
            total,
            max,
            tier0: self.tier0.load(Ordering::Relaxed),
            tier1: self.tier1.load(Ordering::Relaxed),
            tier2: self.tier2.load(Ordering::Relaxed),
            watching: self.watching.load(Ordering::Relaxed),
        }
    }

    fn counter(&self, tier: SessionTier) -> &AtomicUsize {
        match tier {
            SessionTier::Tier0 => &self.tier0,
            SessionTier::Tier1 => &self.tier1,
            SessionTier::Tier2 => &self.tier2,
        }
    }
}

/// Decrements the tier counter when an endpoint session ends.
pub struct SessionGuard {
    tracker: Arc<SessionTracker>,
    tier: SessionTier,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.tracker.counter(self.tier).fetch_sub(1, Ordering::Relaxed);
    }
}

/// Decrements the watching counter when a `watch` wait finishes.
pub struct WatchGuard {
    tracker: Arc<SessionTracker>,
}

impl Drop for WatchGuard {
    fn drop(&mut self) {
        self.tracker.watching.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct SessionsByTier {
    pub total: usize,
    pub max: usize,
    pub tier0: usize,
    pub tier1: usize,
    pub tier2: usize,
    pub watching: usize,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct ActivityRates {
    pub handshakes_total: u64,
    pub handshakes_per_sec: f64,
    pub endpoint_handshakes_total: u64,
    pub endpoint_handshakes_per_sec: f64,
    pub relay_handshakes_total: u64,
    pub relay_handshakes_per_sec: f64,
    pub fsyncs_total: u64,
    pub fsyncs_per_sec: f64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct AccessMemStats {
    pub list_entries: usize,
    pub blocked_entries: usize,
    pub per_endpoint_entries: usize,
    pub ips_entries: usize,
    pub refused_log_entries: usize,
    pub strikes_entries: usize,
    pub estimated_bytes: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct MailboxMemStats {
    pub mailboxes: usize,
    pub mail: usize,
    pub mail_bytes: u64,
    pub status_cache_entries: usize,
    pub presence_entries: usize,
    pub beats_entries: usize,
    pub penalty_entries: usize,
    pub estimated_bytes: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct ShakeMemStats {
    pub entries: usize,
    pub areas: usize,
    pub waiting_conns: usize,
    pub rate_entries: usize,
    pub estimated_bytes: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct RendezvousMemStats {
    pub slots: usize,
    pub rate_entries: usize,
    pub estimated_bytes: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct ReputationMemStats {
    pub ledger_entries: usize,
    pub rate_entries: usize,
    pub estimated_bytes: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct StickersMemStats {
    pub packs: usize,
    pub files: usize,
    pub claims: usize,
    pub disk_bytes: u64,
    pub estimated_bytes: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct PresenceMeshMemStats {
    pub peers: usize,
    pub warm_sessions: usize,
    pub cache_entries: usize,
    pub home_hints: usize,
    pub cache_hits: u64,
    pub home_hits: u64,
    pub broadcasts: u64,
    pub estimated_bytes: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct FilesMemStats {
    pub entries: usize,
    pub bytes: u64,
}

/// Per-subsystem map entry counts and approximate heap byte estimates.
///
/// All `estimated_bytes` fields are rough in-memory estimates for trend tracking
/// (not exact allocator accounting; compare with `process.rss_bytes`).
#[derive(Debug, Default, Clone, Serialize)]
pub struct SubsystemStats {
    pub access: AccessMemStats,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mailbox: Option<MailboxMemStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shake: Option<ShakeMemStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rendezvous: Option<RendezvousMemStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reputation: Option<ReputationMemStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stickers: Option<StickersMemStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presence_mesh: Option<PresenceMeshMemStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<FilesMemStats>,
    pub total_estimated_bytes: u64,
}

impl SubsystemStats {
    pub fn compute_total(&mut self) {
        let mut total = self.access.estimated_bytes;
        if let Some(m) = &self.mailbox {
            total = total.saturating_add(m.estimated_bytes);
        }
        if let Some(s) = &self.shake {
            total = total.saturating_add(s.estimated_bytes);
        }
        if let Some(r) = &self.rendezvous {
            total = total.saturating_add(r.estimated_bytes);
        }
        if let Some(r) = &self.reputation {
            total = total.saturating_add(r.estimated_bytes);
        }
        if let Some(s) = &self.stickers {
            total = total.saturating_add(s.estimated_bytes);
        }
        if let Some(p) = &self.presence_mesh {
            total = total.saturating_add(p.estimated_bytes);
        }
        if let Some(f) = &self.files {
            total = total.saturating_add(f.bytes);
        }
        self.total_estimated_bytes = total;
    }
}

/// Best-effort process RSS and cgroup memory limit (Linux).
#[derive(Debug, Default, Clone, Serialize)]
pub struct ProcessStats {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rss_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
}

impl ProcessStats {
    pub fn capture() -> Self {
        let rss_bytes = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| parse_proc_vmrss(&s));
        let memory_limit_bytes = read_cgroup_memory_limit();
        Self {
            rss_bytes,
            memory_limit_bytes,
        }
    }
}

pub(crate) fn parse_proc_vmrss(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kib.saturating_mul(1024));
        }
    }
    None
}

pub(crate) fn parse_cgroup_limit(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    let bytes: u64 = trimmed.parse().ok()?;
    // Cgroup v1 reports ~2^63-4096 when unlimited; ignore values above 1 PiB.
    if bytes == 0 || bytes >= (1u64 << 50) {
        return None;
    }
    Some(bytes)
}

fn read_cgroup_memory_limit() -> Option<u64> {
    if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
        && let Some(v) = parse_cgroup_limit(&raw)
    {
        return Some(v);
    }
    if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes") {
        return parse_cgroup_limit(&raw);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_counter_tracks_window_and_ages_out() {
        let rc = RateCounter::new();
        for _ in 0..5 {
            rc.record_at(100);
        }
        for _ in 0..15 {
            rc.record_at(105);
        }
        assert_eq!(rc.total(), 20);
        // Window [96..=105]: 20 events over 10s = 2.0/s.
        assert!((rc.per_sec_at(105) - 2.0).abs() < 0.001);
        // At t=112, window [103..=112]: only the 15 events at t=105 remain = 1.5/s.
        assert!((rc.per_sec_at(112) - 1.5).abs() < 0.001);
        // At t=120, all events aged out = 0.0/s.
        assert_eq!(rc.per_sec_at(120), 0.0);
    }

    #[test]
    fn session_tracker_guards_balance() {
        let tr = Arc::new(SessionTracker::new());
        {
            let _g0 = tr.enter(SessionTier::Tier0);
            let _g2 = tr.enter(SessionTier::Tier2);
            let _w = tr.enter_watch();
            let s = tr.snapshot(2, 100);
            assert_eq!(s.tier0, 1);
            assert_eq!(s.tier2, 1);
            assert_eq!(s.watching, 1);
            assert_eq!(tr.handshakes.total(), 2);
        }
        let s = tr.snapshot(0, 100);
        assert_eq!(s.tier0, 0);
        assert_eq!(s.tier2, 0);
        assert_eq!(s.watching, 0);
    }

    #[test]
    fn parses_proc_vmrss_and_cgroup_limits() {
        let status = "Name:\tveasna-relay\nVmSize:\t512000 kB\nVmRSS:\t  143200 kB\n";
        assert_eq!(parse_proc_vmrss(status), Some(143_200 * 1024));
        assert_eq!(parse_cgroup_limit("max\n"), None);
        assert_eq!(parse_cgroup_limit("1073741824\n"), Some(1_073_741_824));
        assert_eq!(parse_cgroup_limit("9223372036854771712\n"), None);
    }
}
