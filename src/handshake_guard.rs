//! Pre-TLS handshake protection for the HTTPS/HTTP front listener (Phase 1.3).
//!
//! Runs immediately after `TcpListener::accept()` before any TLS/crypto work:
//! - Bounded per-IP and per-subnet (`/24` IPv4, `/48` IPv6) 10-second accept budgets.
//! - Hard cap on concurrent in-flight TLS handshakes (`Semaphore`) so slow-ClientHello
//!   floods cannot pin tasks or starve existing sessions.
//! - Configurable TLS handshake deadline (default 5 s).

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde::Serialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const WINDOW_SECS: u64 = 10;
const MAX_TRACKED_KEYS: usize = 16_384;

/// Coarse subnet key: `/24` for IPv4, `/48` for IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubnetKey {
    V4([u8; 3]),
    V6([u8; 6]),
}

impl SubnetKey {
    pub fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::V4([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                Self::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        }
    }
}

#[derive(Debug, Default)]
struct RateMaps {
    per_ip: HashMap<IpAddr, (u64, u32)>,
    per_subnet: HashMap<SubnetKey, (u64, u32)>,
}

/// Snapshot exposed in `/stats`.
#[derive(Debug, Default, Clone, Serialize)]
pub struct HandshakeGuardStats {
    pub per_ip_per_10s: u32,
    pub per_subnet_per_10s: u32,
    pub inflight_current: usize,
    pub inflight_max: usize,
    pub timeout_secs: u64,
    pub rejected_ip_total: u64,
    pub rejected_subnet_total: u64,
    pub rejected_inflight_total: u64,
    pub timed_out_total: u64,
}

/// Why an incoming connection was refused before TLS work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeReject {
    PerIpRate,
    PerSubnetRate,
    InflightFull,
}

/// Shared pre-TLS admission guard.
#[derive(Debug)]
pub struct HandshakeGuard {
    per_ip_limit: u32,
    per_subnet_limit: u32,
    timeout: Duration,
    inflight_max: usize,
    inflight: Option<Arc<Semaphore>>,
    started: Instant,
    rates: Mutex<RateMaps>,
    rejected_ip: AtomicU64,
    rejected_subnet: AtomicU64,
    rejected_inflight: AtomicU64,
    timed_out: AtomicU64,
}

impl HandshakeGuard {
    pub fn new(
        per_ip_per_10s: u32,
        per_subnet_per_10s: u32,
        max_inflight: usize,
        timeout_secs: u64,
    ) -> Arc<Self> {
        let inflight = (max_inflight > 0).then(|| Arc::new(Semaphore::new(max_inflight)));
        Arc::new(Self {
            per_ip_limit: per_ip_per_10s,
            per_subnet_limit: per_subnet_per_10s,
            timeout: Duration::from_secs(timeout_secs.clamp(1, 60)),
            inflight_max: max_inflight,
            inflight,
            started: Instant::now(),
            rates: Mutex::new(RateMaps::default()),
            rejected_ip: AtomicU64::new(0),
            rejected_subnet: AtomicU64::new(0),
            rejected_inflight: AtomicU64::new(0),
            timed_out: AtomicU64::new(0),
        })
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn record_timeout(&self) {
        self.timed_out.fetch_add(1, Ordering::Relaxed);
    }

    /// Checks IP and subnet budgets and acquires an in-flight handshake permit.
    /// Returns `Err` immediately (zero crypto) if any budget is exceeded.
    pub fn try_admit(&self, peer_ip: IpAddr) -> Result<Option<OwnedSemaphorePermit>, HandshakeReject> {
        let now_sec = self.started.elapsed().as_secs();
        self.try_admit_at(peer_ip, now_sec)
    }

    pub(crate) fn try_admit_at(
        &self,
        peer_ip: IpAddr,
        now_sec: u64,
    ) -> Result<Option<OwnedSemaphorePermit>, HandshakeReject> {
        let ip = peer_ip.to_canonical();
        let window = now_sec / WINDOW_SECS;

        if self.per_ip_limit > 0 || self.per_subnet_limit > 0 {
            let mut maps = self.rates.lock().unwrap_or_else(|p| p.into_inner());
            if self.per_ip_limit > 0 && !bump(&mut maps.per_ip, ip, window, self.per_ip_limit) {
                self.rejected_ip.fetch_add(1, Ordering::Relaxed);
                return Err(HandshakeReject::PerIpRate);
            }
            if self.per_subnet_limit > 0 {
                let subnet = SubnetKey::of(ip);
                if !bump(&mut maps.per_subnet, subnet, window, self.per_subnet_limit) {
                    self.rejected_subnet.fetch_add(1, Ordering::Relaxed);
                    return Err(HandshakeReject::PerSubnetRate);
                }
            }
        }

        if let Some(sem) = &self.inflight {
            match sem.clone().try_acquire_owned() {
                Ok(permit) => Ok(Some(permit)),
                Err(_) => {
                    self.rejected_inflight.fetch_add(1, Ordering::Relaxed);
                    Err(HandshakeReject::InflightFull)
                }
            }
        } else {
            Ok(None)
        }
    }

    pub fn stats(&self) -> HandshakeGuardStats {
        let inflight_current = self
            .inflight
            .as_ref()
            .map(|s| self.inflight_max.saturating_sub(s.available_permits()))
            .unwrap_or(0);
        HandshakeGuardStats {
            per_ip_per_10s: self.per_ip_limit,
            per_subnet_per_10s: self.per_subnet_limit,
            inflight_current,
            inflight_max: self.inflight_max,
            timeout_secs: self.timeout.as_secs(),
            rejected_ip_total: self.rejected_ip.load(Ordering::Relaxed),
            rejected_subnet_total: self.rejected_subnet.load(Ordering::Relaxed),
            rejected_inflight_total: self.rejected_inflight.load(Ordering::Relaxed),
            timed_out_total: self.timed_out.load(Ordering::Relaxed),
        }
    }
}

fn bump<K: Eq + std::hash::Hash>(map: &mut HashMap<K, (u64, u32)>, key: K, window: u64, limit: u32) -> bool {
    if map.len() >= MAX_TRACKED_KEYS && !map.contains_key(&key) {
        map.retain(|_, (w, _)| *w == window);
        if map.len() >= MAX_TRACKED_KEYS {
            // Bounded fail-safe under extreme IP-spoof flood.
            return false;
        }
    }
    let entry = map.entry(key).or_insert((window, 0));
    if entry.0 != window {
        *entry = (window, 0);
    }
    if entry.1 >= limit {
        return false;
    }
    entry.1 += 1;
    true
}

/// Ensures IPv4-mapped IPv6 addresses share the IPv4 `/24` bucket.
#[allow(dead_code)]
fn _canonical_check(v4: Ipv4Addr) -> SubnetKey {
    SubnetKey::of(IpAddr::V6(v4.to_ipv6_mapped()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn subnet_grouping_v4_24_and_v6_48() {
        let a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200));
        let c = IpAddr::V4(Ipv4Addr::new(192, 0, 3, 10));
        assert_eq!(SubnetKey::of(a), SubnetKey::of(b));
        assert_ne!(SubnetKey::of(a), SubnetKey::of(c));
        assert_eq!(SubnetKey::of(a), _canonical_check(Ipv4Addr::new(192, 0, 2, 55)));

        let v6a = IpAddr::V6("2001:db8:abcd:1::1".parse::<Ipv6Addr>().unwrap());
        let v6b = IpAddr::V6("2001:db8:abcd:ffff::9".parse::<Ipv6Addr>().unwrap());
        let v6c = IpAddr::V6("2001:db8:abce::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(SubnetKey::of(v6a), SubnetKey::of(v6b));
        assert_ne!(SubnetKey::of(v6a), SubnetKey::of(v6c));
    }

    #[test]
    fn per_ip_and_subnet_budgets_enforce_and_reset() {
        let g = HandshakeGuard::new(2, 3, 10, 5);
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));

        assert!(g.try_admit_at(ip1, 0).is_ok());
        assert!(g.try_admit_at(ip1, 1).is_ok());
        assert_eq!(g.try_admit_at(ip1, 2).unwrap_err(), HandshakeReject::PerIpRate);

        // ip2 in the same /24 gets 1 more (subnet total 3), then hits subnet limit.
        assert!(g.try_admit_at(ip2, 3).is_ok());
        assert_eq!(
            g.try_admit_at(ip2, 4).unwrap_err(),
            HandshakeReject::PerSubnetRate
        );

        // Next 10 s window resets both budgets.
        assert!(g.try_admit_at(ip1, 10).is_ok());
        let s = g.stats();
        assert_eq!(s.rejected_ip_total, 1);
        assert_eq!(s.rejected_subnet_total, 1);
    }

    #[test]
    fn inflight_cap_rejects_and_releases_on_drop() {
        let g = HandshakeGuard::new(0, 0, 2, 5);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let p1 = g.try_admit_at(ip, 0).unwrap();
        let p2 = g.try_admit_at(ip, 0).unwrap();
        assert_eq!(g.stats().inflight_current, 2);
        assert_eq!(g.try_admit_at(ip, 0).unwrap_err(), HandshakeReject::InflightFull);
        drop(p1);
        drop(p2);
        assert_eq!(g.stats().inflight_current, 0);
        assert!(g.try_admit_at(ip, 0).is_ok());
    }
}
