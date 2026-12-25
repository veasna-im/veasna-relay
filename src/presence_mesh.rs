//! The presence mesh (`presence_mesh`, PROTOCOL.md; ImCloud nokor #36): a relay forwards a
//! contact's presence `lookup` to its presence peers and merges their answers, so an app asks one
//! relay (its own home relay) where a person's devices are online anywhere in the mesh.
//!
//! Only lookups travel between relays, never mail. The lookup is forwarded unchanged (`hops: 1`):
//! each peer checks the contact pass against its own registration of the mailbox, as for any
//! client. A peer session is kept open (pinged every 25 s), so a forwarded lookup costs one round
//! trip between relays.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayUrl, SecretKey, TransportAddr};
use tokio::sync::{Mutex, OnceCell};
use veasna_mailbox::{
    hex as mhex,
    presence::SeenDevice,
    proto::{self, MailboxFrame},
};

use crate::endpoint::{ALPN, KeepAlive};

/// How long a forwarding relay waits for its peers.
pub const PEER_WAIT: Duration = Duration::from_millis(1_500);
/// How often peer sessions are pinged (kept open).
const PEER_PING: Duration = Duration::from_secs(25);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

struct Peer {
    id_hex: String,
    id: PublicKey,
    url: RelayUrl,
    /// The URL as configured (what answers name as `relay`).
    url_text: String,
    session: Mutex<Option<KeepAlive>>,
    /// Epoch milliseconds when this peer last served a lookup or status query.
    last_used_ms: AtomicI64,
}

/// How long a forwarded lookup answer (positive or negative) is cached before asking peers again.
const LOOKUP_CACHE_TTL: Duration = Duration::from_secs(15);
/// How long a peer home-relay hint is remembered for a mailbox tag.
const HOME_HINT_TTL: Duration = Duration::from_secs(300);
/// Maximum entries kept in each mesh cache map.
const MAX_CACHE_ENTRIES: usize = 4_096;

#[derive(Default)]
struct MeshCache {
    lookups: HashMap<String, (Instant, Vec<SeenDevice>)>,
    home_hints: HashMap<String, (usize, Instant)>,
}

impl MeshCache {
    fn get_lookup(&self, key: &str, now: Instant) -> Option<Vec<SeenDevice>> {
        self.lookups
            .get(key)
            .filter(|(at, _)| now.duration_since(*at) < LOOKUP_CACHE_TTL)
            .map(|(_, v)| v.clone())
    }

    fn put_lookup(&mut self, key: String, devices: Vec<SeenDevice>, now: Instant) {
        if self.lookups.len() >= MAX_CACHE_ENTRIES && !self.lookups.contains_key(&key) {
            self.lookups
                .retain(|_, (at, _)| now.duration_since(*at) < LOOKUP_CACHE_TTL);
            if self.lookups.len() >= MAX_CACHE_ENTRIES
                && let Some(oldest) = self
                    .lookups
                    .iter()
                    .min_by_key(|(_, (at, _))| *at)
                    .map(|(k, _)| k.clone())
            {
                self.lookups.remove(&oldest);
            }
        }
        self.lookups.insert(key, (now, devices));
    }

    fn get_home(&self, tag: &str, now: Instant) -> Option<usize> {
        self.home_hints
            .get(tag)
            .filter(|(_, at)| now.duration_since(*at) < HOME_HINT_TTL)
            .map(|(idx, _)| *idx)
    }

    fn put_home(&mut self, tag: String, peer_idx: usize, now: Instant) {
        if self.home_hints.len() >= MAX_CACHE_ENTRIES && !self.home_hints.contains_key(&tag) {
            self.home_hints
                .retain(|_, (_, at)| now.duration_since(*at) < HOME_HINT_TTL);
            if self.home_hints.len() >= MAX_CACHE_ENTRIES
                && let Some(oldest) = self
                    .home_hints
                    .iter()
                    .min_by_key(|(_, (_, at))| *at)
                    .map(|(k, _)| k.clone())
            {
                self.home_hints.remove(&oldest);
            }
        }
        self.home_hints.insert(tag, (peer_idx, now));
    }
}

/// The presence peers of one relay and the sessions to them.
pub struct PresenceMesh {
    peers: Vec<Peer>,
    client: OnceCell<Endpoint>,
    /// Opt-in idle close window (seconds) for peer sessions; `0` preserves eager warm pings.
    idle_close_secs: AtomicU64,
    cache: std::sync::Mutex<MeshCache>,
    cache_hits: AtomicU64,
    home_hits: AtomicU64,
    broadcasts: AtomicU64,
}

impl PresenceMesh {
    /// The mesh from `"<endpoint id>@<relay url>"` entries, without this relay (`me`). `None`
    /// when no other relay is listed.
    pub fn new(peers: &[String], key: &SecretKey) -> Option<Arc<Self>> {
        let me = mhex::encode(key.public().as_bytes());
        let peers: Vec<Peer> = peers
            .iter()
            .filter_map(|p| {
                let (id, url) = p.split_once('@')?;
                let id_hex = id.trim().to_lowercase();
                if id_hex == me {
                    return None;
                }
                let key = mhex::decode_array::<32>(&id_hex)?;
                Some(Peer {
                    id: PublicKey::from_bytes(&key).ok()?,
                    id_hex,
                    url: crate::endpoint::peer_relay_url(url)?,
                    url_text: url.trim().to_string(),
                    session: Mutex::new(None),
                    last_used_ms: AtomicI64::new(0),
                })
            })
            .collect();
        (!peers.is_empty()).then(|| {
            Arc::new(Self {
                peers,
                client: OnceCell::new(),
                idle_close_secs: AtomicU64::new(0),
                cache: std::sync::Mutex::new(MeshCache::default()),
                cache_hits: AtomicU64::new(0),
                home_hits: AtomicU64::new(0),
                broadcasts: AtomicU64::new(0),
            })
        })
    }

    /// Configures opt-in lazy peer sessions and idle close timeout (`0` = eager warm pings).
    pub fn set_idle_close_secs(&self, secs: u64) {
        self.idle_close_secs.store(secs, Ordering::Relaxed);
    }

    /// The peers' endpoint ids (hex), whose forwarded lookups don't count against an endpoint's
    /// lookup budget.
    pub fn peer_ids(&self) -> HashSet<String> {
        self.peers.iter().map(|p| p.id_hex.clone()).collect()
    }

    /// The peer relays' URLs (for the shared peer client endpoint).
    pub fn peer_urls(&self) -> Vec<iroh::RelayUrl> {
        self.peers.iter().map(|p| p.url.clone()).collect()
    }

    /// Uses `client` (the relay's one peer client endpoint) for every peer session.
    pub fn set_client(&self, client: Endpoint) {
        let _ = self.client.set(client);
    }

    /// Peer count, currently warm peer sessions, cache counts, and estimated heap bytes.
    pub fn mem_stats(&self) -> crate::subsystem_stats::PresenceMeshMemStats {
        let peers = self.peers.len();
        let warm_sessions = self
            .peers
            .iter()
            .filter(|p| p.session.try_lock().is_ok_and(|g| g.is_some()))
            .count();
        let (cache_entries, home_hints) = {
            let c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            (c.lookups.len(), c.home_hints.len())
        };
        let estimated_bytes = (peers as u64)
            .saturating_mul(256)
            .saturating_add((warm_sessions as u64).saturating_mul(4096))
            .saturating_add((cache_entries as u64).saturating_mul(256))
            .saturating_add((home_hints as u64).saturating_mul(96));
        crate::subsystem_stats::PresenceMeshMemStats {
            peers,
            warm_sessions,
            cache_entries,
            home_hints,
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            home_hits: self.home_hits.load(Ordering::Relaxed),
            broadcasts: self.broadcasts.load(Ordering::Relaxed),
            estimated_bytes,
        }
    }

    async fn client(&self) -> Result<&Endpoint> {
        self.client
            .get()
            .ok_or_else(|| anyhow!("presence mesh: no peer client endpoint"))
    }

    async fn open(&self, p: &Peer) -> Result<KeepAlive> {
        let client = self.client().await?;
        let target = EndpointAddr {
            id: p.id,
            addrs: [TransportAddr::Relay(p.url.clone())].into(),
        };
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, client.connect(target, ALPN))
            .await
            .map_err(|_| anyhow!("connect timed out"))??;
        KeepAlive::open_v(conn, proto::MAILBOX_VERSION).await
    }

    /// One request to a peer on its kept session (opened when needed, once again on failure).
    async fn ask(&self, p: &Peer, frame: &serde_json::Value) -> Result<serde_json::Value> {
        p.last_used_ms.store(now_ms(), Ordering::Relaxed);
        let mut slot = p.session.lock().await;
        for attempt in 0..2 {
            if slot.is_none() {
                *slot = Some(self.open(p).await?);
            }
            let s = slot.as_mut().expect("just opened");
            match s.request(frame).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    *slot = None;
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Err(anyhow!("unreachable"))
    }

    /// Forwards a `status` question (`hops: 1`, never forwarded again) to every peer at once and
    /// gathers their answers within [`PEER_WAIT`]. Each peer checks the asker's passes against its
    /// own registrations, so this relay learns nothing it couldn't ask itself.
    pub async fn status(
        self: &Arc<Self>,
        items: &[veasna_mailbox::status::StatusAsk],
    ) -> Vec<veasna_mailbox::status::StatusAnswer> {
        let frame = match serde_json::to_value(MailboxFrame::Status {
            items: items.to_vec(),
            hops: 1,
        }) {
            Ok(f) => f,
            Err(_) => return Vec::new(),
        };
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..self.peers.len() {
            let me = self.clone();
            let frame = frame.clone();
            tasks.spawn(async move {
                let p = &me.peers[i];
                match tokio::time::timeout(PEER_WAIT, me.ask(p, &frame)).await {
                    Ok(Ok(v)) => match serde_json::from_value::<MailboxFrame>(v) {
                        Ok(MailboxFrame::StatusList { items }) => items,
                        _ => Vec::new(),
                    },
                    _ => Vec::new(),
                }
            });
        }
        let mut out = Vec::new();
        while let Some(r) = tasks.join_next().await {
            if let Ok(items) = r {
                out.extend(items);
            }
        }
        out
    }

    /// Drops cached lookup entries and home-peer hints for `mailbox` (e.g. when a device
    /// comes online locally so a stale negative cannot hide it).
    pub fn invalidate(&self, mailbox: &str) {
        let tag = mailbox.trim().to_lowercase();
        let prefix = format!("{tag}|");
        let mut c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        c.lookups.retain(|k, _| !k.starts_with(&prefix));
        c.home_hints.remove(&tag);
    }

    /// Queries one peer for a lookup frame and tags any returned devices with its relay URL.
    /// Returns `None` on timeout, transport error, or non-`Seen` error response (such as
    /// `rate_limited`) so transient failures are never cached as negative answers.
    async fn lookup_peer(
        &self,
        idx: usize,
        frame: &serde_json::Value,
    ) -> (usize, String, Option<Vec<SeenDevice>>) {
        let p = &self.peers[idx];
        let v = tokio::time::timeout(PEER_WAIT, self.ask(p, frame)).await;
        let devices = match v {
            Ok(Ok(v)) => match serde_json::from_value::<MailboxFrame>(v) {
                Ok(MailboxFrame::Seen { devices, .. }) => Some(devices),
                _ => None,
            },
            Ok(Err(e)) => {
                tracing::debug!(peer = %&p.id_hex[..8], "presence peer: {e:#}");
                None
            }
            Err(_) => {
                tracing::debug!(peer = %&p.id_hex[..8], "presence peer: no answer in time");
                None
            }
        };
        (idx, p.url_text.clone(), devices)
    }

    /// Forwards a contact's lookup (`hops: 1`). Uses the 15 s positive/negative cache first,
    /// then queries the remembered home peer alone before falling back to the remaining peers.
    /// A negative (empty) result is cached only when every asked peer answered cleanly.
    pub async fn lookup(
        self: &Arc<Self>,
        mailbox: &str,
        at_ms: i64,
        pass_pub: &str,
        sig: &str,
    ) -> Vec<SeenDevice> {
        let now = Instant::now();
        let cache_key = format!("{}|{}", mailbox, pass_pub.trim().to_lowercase());
        if let Some(hit) = self
            .cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_lookup(&cache_key, now)
        {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return hit;
        }
        let frame = match serde_json::to_value(MailboxFrame::Lookup {
            mailbox: mailbox.to_string(),
            at_ms,
            pass_pub: pass_pub.to_string(),
            sig: sig.to_string(),
            hops: 1,
        }) {
            Ok(f) => f,
            Err(_) => return Vec::new(),
        };

        // Home-relay targeting: ask the remembered peer first (1 RPC instead of N-1).
        let hinted = self
            .cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_home(mailbox, now)
            .filter(|idx| *idx < self.peers.len());
        let mut all_answered = true;
        if let Some(idx) = hinted {
            match self.lookup_peer(idx, &frame).await {
                (_, url, Some(devices)) if !devices.is_empty() => {
                    let out: Vec<SeenDevice> = devices
                        .into_iter()
                        .map(|mut d| {
                            d.relay = url.clone();
                            d
                        })
                        .collect();
                    self.home_hits.fetch_add(1, Ordering::Relaxed);
                    self.cache.lock().unwrap_or_else(|p| p.into_inner()).put_lookup(
                        cache_key,
                        out.clone(),
                        Instant::now(),
                    );
                    return out;
                }
                (_, _, None) => all_answered = false,
                (_, _, Some(_)) => {}
            }
        }

        self.broadcasts.fetch_add(1, Ordering::Relaxed);
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..self.peers.len() {
            if Some(i) == hinted {
                continue;
            }
            let me = self.clone();
            let frame = frame.clone();
            tasks.spawn(async move { me.lookup_peer(i, &frame).await });
        }
        let t0 = Instant::now();
        let mut out = Vec::new();
        let mut answered = 0usize;
        let mut found_home: Option<usize> = None;
        while let Some(r) = tasks.join_next().await {
            match r {
                Ok((idx, url, Some(devices))) => {
                    answered += 1;
                    if !devices.is_empty() && found_home.is_none() {
                        found_home = Some(idx);
                    }
                    tracing::debug!(mailbox = %&mailbox[..8.min(mailbox.len())], peer = %url, online = devices.len(), "presence lookup forwarded");
                    out.extend(devices.into_iter().map(|mut d| {
                        d.relay = url.clone();
                        d
                    }));
                }
                Ok((_, _, None)) | Err(_) => {
                    all_answered = false;
                }
            }
        }
        let done_now = Instant::now();
        {
            let mut c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(idx) = found_home {
                c.put_home(mailbox.to_string(), idx, done_now);
            }
            if should_cache_lookup(&out, all_answered) {
                c.put_lookup(cache_key, out.clone(), done_now);
            }
        }
        tracing::debug!(
            mailbox = %&mailbox[..8.min(mailbox.len())],
            peers = self.peers.len(),
            answered,
            online = out.len(),
            ms = t0.elapsed().as_millis() as u64,
            "presence lookup through the mesh"
        );
        out
    }

    /// Keeps peer sessions open: a ping every 25 s (or, when `idle_close_secs > 0`, opens
    /// sessions lazily on demand and closes sessions idle past `idle_close_secs`).
    pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(PEER_PING);
            loop {
                t.tick().await;
                let idle_close_ms = me.idle_close_secs.load(Ordering::Relaxed).saturating_mul(1_000) as i64;
                let now = now_ms();
                for p in &me.peers {
                    let mut slot = p.session.lock().await;
                    if idle_close_ms > 0 {
                        if slot.is_none() {
                            continue;
                        }
                        let last = p.last_used_ms.load(Ordering::Relaxed);
                        if should_close_idle_peer(now, last, idle_close_ms) {
                            if let Some(s) = slot.take() {
                                s.conn.close(0u32.into(), b"idle");
                            }
                            continue;
                        }
                    } else if slot.is_none() {
                        match me.open(p).await {
                            Ok(s) => *slot = Some(s),
                            Err(e) => {
                                tracing::debug!(peer = %&p.id_hex[..8], "presence peer down: {e:#}");
                                continue;
                            }
                        }
                    }
                    if let Some(s) = slot.as_mut()
                        && s.ping().await.is_err()
                    {
                        *slot = None;
                    }
                }
            }
        })
    }
}

fn should_close_idle_peer(now_ms: i64, last_used_ms: i64, idle_close_ms: i64) -> bool {
    idle_close_ms > 0 && now_ms.saturating_sub(last_used_ms) >= idle_close_ms
}

/// Merges answers: one entry per device, the most recently heard first.
pub fn merge(mut all: Vec<SeenDevice>) -> Vec<SeenDevice> {
    all.sort_by_key(|d| std::cmp::Reverse(d.last_seen_ms));
    let mut seen = HashSet::new();
    all.retain(|d| seen.insert(d.device.clone()));
    all
}

/// Only cache an empty (negative) result when every asked peer answered cleanly;
/// positive results are always safe to cache even if another peer timed out.
fn should_cache_lookup(devices: &[SeenDevice], all_answered: bool) -> bool {
    !devices.is_empty() || all_answered
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(d: &str, at: i64, relay: &str) -> SeenDevice {
        SeenDevice {
            device: d.into(),
            endpoint: "e".into(),
            last_seen_ms: at,
            caps: Vec::new(),
            home: String::new(),
            relay: relay.into(),
        }
    }

    #[test]
    fn merge_keeps_the_freshest_entry_of_each_device() {
        let m = merge(vec![dev("a", 10, "n0"), dev("b", 30, "n0"), dev("a", 20, "n1")]);
        assert_eq!(m.len(), 2);
        assert_eq!((m[0].device.as_str(), m[0].relay.as_str()), ("b", "n0"));
        assert_eq!((m[1].device.as_str(), m[1].relay.as_str()), ("a", "n1"));
    }

    #[test]
    fn peer_urls_drop_the_relay_path_iroh_adds_itself() {
        use crate::endpoint::peer_relay_url;
        assert_eq!(
            peer_relay_url("https://n1.example.com/relay")
                .unwrap()
                .to_string(),
            "https://n1.example.com/"
        );
        assert_eq!(
            peer_relay_url("https://n1.example.com/relay/")
                .unwrap()
                .to_string(),
            "https://n1.example.com/"
        );
        assert_eq!(
            peer_relay_url("https://n1.example.com/").unwrap().to_string(),
            "https://n1.example.com/"
        );
        assert_eq!(
            peer_relay_url("http://127.0.0.1:3340").unwrap().to_string(),
            "http://127.0.0.1:3340/"
        );
        assert_eq!(
            peer_relay_url("https://x.example/a/relay").unwrap().to_string(),
            "https://x.example/a/"
        );
    }

    #[test]
    fn this_relay_is_left_out_of_its_own_peers() {
        let key = SecretKey::from_bytes(&[7; 32]);
        let me = mhex::encode(key.public().as_bytes());
        let other = mhex::encode(SecretKey::from_bytes(&[8; 32]).public().as_bytes());
        assert!(PresenceMesh::new(&[format!("{me}@https://n0.example/relay")], &key).is_none());
        let m = PresenceMesh::new(
            &[
                format!("{me}@https://n0.example/relay"),
                format!("{other}@https://n1.example/relay"),
            ],
            &key,
        )
        .unwrap();
        assert_eq!(m.peer_ids(), HashSet::from([other]));
    }

    #[test]
    fn idle_peer_close_respects_window() {
        assert!(!should_close_idle_peer(100_000, 100_000, 0));
        assert!(!should_close_idle_peer(100_000, 50_000, 60_000));
        assert!(should_close_idle_peer(110_000, 50_000, 60_000));
        assert!(should_close_idle_peer(200_000, 50_000, 60_000));
    }

    #[test]
    fn mesh_cache_handles_positive_negative_and_home_hints() {
        let mut c = MeshCache::default();
        let t0 = Instant::now();
        // Negative cache hit within 15 s, miss after 15 s.
        c.put_lookup("box1|pass1".into(), Vec::new(), t0);
        assert_eq!(
            c.get_lookup("box1|pass1", t0 + Duration::from_secs(10)),
            Some(Vec::new())
        );
        assert_eq!(c.get_lookup("box1|pass1", t0 + Duration::from_secs(16)), None);

        // Positive cache hit + home hint within 5 min, miss after 5 min.
        let dev = SeenDevice {
            device: "d1".into(),
            endpoint: "a".into(),
            relay: "https://n1.example/relay".into(),
            last_seen_ms: 100,
            caps: Vec::new(),
            home: String::new(),
        };
        c.put_lookup("box2|pass2".into(), vec![dev.clone()], t0);
        c.put_home("box2".into(), 1, t0);
        assert_eq!(
            c.get_lookup("box2|pass2", t0 + Duration::from_secs(5))
                .map(|v| v.len()),
            Some(1)
        );
        assert_eq!(c.get_home("box2", t0 + Duration::from_secs(60)), Some(1));
        assert_eq!(c.get_home("box2", t0 + Duration::from_secs(301)), None);

        // Partial timeout must NOT cache an empty negative, but still caches positive results.
        assert!(!should_cache_lookup(&[], false));
        assert!(should_cache_lookup(&[], true));
        assert!(should_cache_lookup(&[dev], false));

        // Local announce invalidates cached lookups and home hints for that mailbox.
        let key = SecretKey::from_bytes(&[7; 32]);
        let other = mhex::encode(SecretKey::from_bytes(&[8; 32]).public().as_bytes());
        let mesh = PresenceMesh::new(&[format!("{other}@https://n1.example/relay")], &key).unwrap();
        {
            let mut mc = mesh.cache.lock().unwrap();
            mc.put_lookup("box1|pass1".into(), Vec::new(), t0);
            mc.put_lookup("box2|pass2".into(), Vec::new(), t0);
            mc.put_home("box1".into(), 0, t0);
        }
        mesh.invalidate("box1");
        let mc = mesh.cache.lock().unwrap();
        assert_eq!(mc.get_lookup("box1|pass1", t0), None);
        assert_eq!(mc.get_home("box1", t0), None);
        assert!(mc.get_lookup("box2|pass2", t0).is_some());
    }
}
