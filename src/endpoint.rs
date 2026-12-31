//! The relay's own iroh endpoint and the open ImCloud relay protocol (`imcloud/relay/1`).
//!
//! With `[endpoint] enabled = true` the relay also runs an iroh endpoint of its own, reached
//! through the relay itself. Clients find it in `GET /imcloud/v1/caps` (`endpoint_id`, `alpn`,
//! `relay_url`) and open one QUIC connection to it. Version 1 carries a **keep-alive** session:
//! iroh closes a connection to a relay that isn't the client's home after 60 s without outgoing
//! traffic, so a client that relies on this relay alone pings about every 25 s to keep it open.
//! Later versions add the mailbox and local assist on the same connection, so a client keeps one
//! connection, not several. See `PROTOCOL.md`.
//!
//! Framing: one bidirectional stream per session, each frame a 4-byte big-endian length then a
//! JSON object with a `t` field, at most [`MAX_FRAME`] bytes. An unknown `t` is answered with an
//! `error` frame (`code: "unknown"`) and the session goes on, so newer clients can probe for
//! features.

use std::{
    collections::HashSet,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use iroh::{Endpoint, RelayMap, RelayMode, RelayUrl, SecretKey, endpoint::presets};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Notify, Semaphore},
    task::JoinHandle,
};
use veasna_mailbox::{
    Mailboxes, Presence, PutOutcome, Refusal, hex as mhex,
    proto::{self, MailItem, MailboxFrame, PutItem},
    stamp::SeedSigner,
};

use crate::{
    access::RelayAccess,
    config::EndpointSection,
    rendezvous::{MAX_WAIT_MS as RDV_MAX_WAIT_MS, RENDEZVOUS_VERSION, RdvFrame, Rendezvous},
    reputation::{RepService, RepSession},
};

/// ALPN of the ImCloud relay protocol, version 1.
pub const ALPN: &[u8] = b"imcloud/relay/1";
/// Newest protocol version this relay speaks (2 adds the mailbox, 3 rendezvous slots; each
/// answered only when on).
pub const VERSION: u32 = 3;
/// Largest frame (length prefix not counted).
pub const MAX_FRAME: usize = 16 * 1024;
/// How often clients should ping (seconds); below iroh's 60 s relay inactivity timeout.
pub const PING_SECS: u64 = 25;

/// One frame of the protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Frame {
    /// Client → relay, first frame: the highest version the client speaks.
    ///
    /// `trace`: this device takes part in a test period, so a relay with `[endpoint.trace]` on may
    /// write down what this session does with each envelope. Without it nothing is written.
    Hello {
        v: u32,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        trace: bool,
    },
    /// Relay → client: the version used, the features on, how often to ping and when an idle
    /// session is closed.
    Welcome {
        v: u32,
        features: Vec<String>,
        ping_secs: u64,
        idle_secs: u64,
        /// Version 2: 32 random bytes (hex) a device signs to register its mailbox in this session.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        challenge: Option<String>,
        /// Optional load hint (Phase 1.10): `0` = normal, `1` = elevated, `2` = critical
        /// (absent = `0`). Older clients ignore unknown fields.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        load: Option<u8>,
    },
    /// Client → relay: keep-alive; `n` is echoed.
    Ping {
        n: u64,
    },
    Pong {
        n: u64,
    },
    /// Relay → client: a frame it didn't take. The session stays open.
    Error {
        code: String,
        message: String,
    },
}

/// Features on (listed in `welcome` and in the generated caps). `mailbox` needs version 2;
/// `assist` marks a local assist relay (visitors' mailboxes, an hour each); `rendezvous` needs
/// version 3.
pub fn features(mailbox: bool, assist: bool, rendezvous: bool) -> Vec<String> {
    let mut f = vec!["keepalive".to_string()];
    if mailbox {
        f.push("mailbox".into());
        f.push("intro".into());
        f.push("presence".into());
        f.push("presence_beat".into());
        f.push("presence_status".into());
        f.push("delegate".into());
        f.push("signed_settings".into());
        if assist {
            f.push("assist".into());
        }
    }
    if rendezvous {
        f.push("rendezvous".into());
    }
    f
}

/// The newest version a relay with these features answers.
fn top_version(mailbox: bool, rendezvous: bool, shake: bool) -> u32 {
    if rendezvous {
        RENDEZVOUS_VERSION
    } else if mailbox || shake {
        proto::MAILBOX_VERSION
    } else {
        1
    }
}

/// The JSON served at `/imcloud/v1/caps` when no `caps_json` file is configured.
pub fn caps_json(endpoint_id_hex: &str, relay_url: &str, features: &[String]) -> Vec<u8> {
    let has = |n: &str| features.iter().any(|f| f == n);
    serde_json::to_vec(&serde_json::json!({
        "v": top_version(has("mailbox"), has("rendezvous"), has("shake")),
        "features": features,
        "endpoint_id": endpoint_id_hex,
        "alpn": String::from_utf8_lossy(ALPN),
        "relay_url": relay_url,
    }))
    .unwrap_or_default()
}

/// Writes one frame.
pub async fn write_frame(send: &mut iroh::endpoint::SendStream, f: &Frame) -> Result<()> {
    let body = serde_json::to_vec(f)?;
    if body.len() > MAX_FRAME {
        bail!("frame too large");
    }
    send.write_all(&(body.len() as u32).to_be_bytes()).await?;
    send.write_all(&body).await?;
    Ok(())
}

/// Writes any serialisable frame (up to `max` bytes).
pub async fn write_json<T: Serialize>(
    send: &mut iroh::endpoint::SendStream,
    f: &T,
    max: usize,
) -> Result<()> {
    let body = serde_json::to_vec(f)?;
    if body.len() > max {
        bail!("frame too large");
    }
    send.write_all(&(body.len() as u32).to_be_bytes()).await?;
    send.write_all(&body).await?;
    Ok(())
}

/// Reads one frame as JSON (`None` when the peer finished the stream).
pub async fn read_value(recv: &mut iroh::endpoint::RecvStream) -> Result<Option<serde_json::Value>> {
    read_value_max(recv, MAX_FRAME).await
}

/// Reads one frame of at most `max` bytes as JSON.
pub async fn read_value_max(
    recv: &mut iroh::endpoint::RecvStream,
    max: usize,
) -> Result<Option<serde_json::Value>> {
    let mut len = [0u8; 4];
    if recv.read_exact(&mut len).await.is_err() {
        return Ok(None);
    }
    let n = u32::from_be_bytes(len) as usize;
    if n > max {
        bail!("frame too large");
    }
    let mut body = vec![0u8; n];
    recv.read_exact(&mut body).await.context("frame body")?;
    Ok(Some(serde_json::from_slice(&body).context("frame is not JSON")?))
}

/// Reads one frame this version knows.
pub async fn read_frame(recv: &mut iroh::endpoint::RecvStream) -> Result<Option<Frame>> {
    match read_value(recv).await? {
        Some(v) => Ok(Some(serde_json::from_value(v).context("unknown frame")?)),
        None => Ok(None),
    }
}

/// The relay's endpoint while it runs.
pub struct EndpointHandle {
    pub endpoint: Endpoint,
    /// The relay URL clients reach the endpoint through (`[endpoint] public_url`).
    pub public_url: String,
    /// The secured mailbox, when `[endpoint.mailbox] enabled`.
    pub mailbox: Option<Arc<MailboxService>>,
    /// Rendezvous slots, when `[endpoint.rendezvous] enabled`.
    pub rendezvous: Option<Arc<Rendezvous>>,
    /// Ephemeral cross-network shake matching, when `[endpoint.shake] enabled`.
    pub shake: Option<Arc<crate::shake::ShakeHub>>,
    /// The reputation ledger, when `[endpoint.reputation] enabled`.
    pub reputation: Option<Arc<RepService>>,
    /// Relay admin, when `[endpoint.admin] enabled` (the default).
    pub admin: Option<Arc<crate::admin::AdminService>>,
    /// P2P sticker packs, when `[endpoint.stickers] enabled` (the default) with the mailbox.
    pub stickers: Option<Arc<crate::stickers::StickerService>>,
    /// Open sessions are the permits taken from this semaphore of `max_sessions`.
    pub sessions: Arc<Semaphore>,
    pub max_sessions: usize,
    /// Active session counts by tier, `watch` count, and endpoint handshake rate.
    pub session_tracker: Arc<crate::subsystem_stats::SessionTracker>,
    rep_tasks: Vec<JoinHandle<()>>,
    task: JoinHandle<()>,
    saver: Option<JoinHandle<()>>,
}

impl EndpointHandle {
    /// The endpoint id as 64 lowercase hex characters.
    pub fn id_hex(&self) -> String {
        hex(self.endpoint.id().as_bytes())
    }

    /// The features this endpoint offers.
    pub fn features(&self) -> Vec<String> {
        let mut f = features(
            self.mailbox.is_some(),
            self.mailbox.as_ref().is_some_and(|m| m.assist),
            self.rendezvous.is_some(),
        );
        if self.reputation.is_some() {
            f.push("reputation".into());
        }
        if self.mailbox.as_ref().is_some_and(|m| m.mesh.is_some()) {
            f.push("presence_mesh".into());
        }
        if self.stickers.is_some() {
            f.push("stickers".into());
        }
        if self.shake.is_some() {
            f.push("shake".into());
        }
        f
    }

    pub async fn shutdown(self) {
        self.task.abort();
        if let Some(s) = self.saver {
            s.abort();
        }
        for t in self.rep_tasks {
            t.abort();
        }
        if let Some(m) = &self.mailbox {
            m.save();
            if let Some(w) = &m.wake {
                w.save_all();
            }
        }
        // The sessions go on until their connections are closed, so what they took meanwhile is saved
        // after that: an older version deletes mail that the saved index doesn't know.
        if tokio::time::timeout(CLOSE_WAIT, self.endpoint.close())
            .await
            .is_err()
        {
            tracing::warn!("some connections did not close in time");
        }
        if let Some(m) = &self.mailbox {
            m.save();
            // Nobody leaves mail any more: the envelope files reach the disk and no journal stays.
            let flush = m.flush.clone();
            let _ = tokio::task::spawn_blocking(move || flush.tidy(true)).await;
            if let Some(w) = &m.wake {
                w.save_all();
            }
        }
        if let Some(r) = &self.reputation {
            r.shutdown();
        }
        if let Some(s) = &self.stickers {
            s.save();
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Reads the endpoint key, creating it (64 hex characters, mode 0600) when missing.
pub fn load_or_create_key(path: &Path) -> Result<SecretKey> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let t = text.trim();
            if t.len() != 64 {
                bail!("{}: expected 64 hex characters", path.display());
            }
            let mut b = [0u8; 32];
            for (i, chunk) in t.as_bytes().chunks(2).enumerate() {
                let s = std::str::from_utf8(chunk)?;
                b[i] = u8::from_str_radix(s, 16).with_context(|| format!("{}: not hex", path.display()))?;
            }
            Ok(SecretKey::from_bytes(&b))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
            }
            write_private(path, &hex(&key.to_bytes()))?;
            tracing::info!("created endpoint key {}", path.display());
            Ok(key)
        }
        Err(e) => Err(anyhow!("cannot read {}: {e}", path.display())),
    }
}

#[cfg(unix)]
pub(crate) fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn write_private(path: &Path, text: &str) -> Result<()> {
    std::fs::write(path, text).with_context(|| format!("cannot create {}", path.display()))
}

/// The iroh relay URL for a relay written as apps see it: `https://host/relay` (the path the
/// relay serves on) becomes `https://host/`, since iroh adds `/relay` itself when it dials. Other
/// URLs are taken as they are.
pub fn peer_relay_url(raw: &str) -> Option<RelayUrl> {
    let t = raw.trim().trim_end_matches('/');
    let base = match t.rsplit_once('/') {
        Some((parent, last))
            if last.eq_ignore_ascii_case("relay")
                && parent.contains("://")
                && parent.split("://").nth(1).is_some_and(|h| !h.is_empty()) =>
        {
            format!("{parent}/")
        }
        _ => t.to_string(),
    };
    base.parse().ok()
}

/// The endpoint this relay calls its peer relays from: their relays only, no IP transports.
async fn peer_client(key: &SecretKey, urls: &[RelayUrl]) -> Result<Endpoint> {
    let map = RelayMap::empty();
    for u in urls {
        map.insert(u.clone(), Arc::new(iroh_relay::RelayConfig::new(u.clone(), None)));
    }
    Endpoint::builder(presets::Minimal)
        .secret_key(key.clone())
        .relay_mode(RelayMode::Custom(map))
        .clear_ip_transports()
        .bind()
        .await
        .map_err(|e| anyhow!("cannot start the peer client endpoint: {e}"))
}

/// Starts the endpoint. `local_relay` is a URL of this relay the endpoint can reach (loopback);
/// clients reach it through `cfg.public_url`, since a relay forwards by endpoint id whichever
/// URL each side used.
pub async fn spawn(
    cfg: &EndpointSection,
    local_relay: RelayUrl,
    access: Arc<RelayAccess>,
    hub: Arc<crate::stats::StatsHub>,
    reload: crate::admin::ReloadTriggers,
    stickers: Option<Arc<crate::stickers::StickerService>>,
    guard: Arc<crate::guardrails::MemoryGuard>,
) -> Result<EndpointHandle> {
    let key = load_or_create_key(&cfg.secret_key_file)?;
    access.allow_own(key.public());
    let mailbox = if cfg.mailbox.enabled {
        let mut m = MailboxService::open_with(
            &cfg.mailbox,
            &key,
            cfg.public_url.as_deref().unwrap_or_default(),
            &cfg.presence.peers,
        )?;
        m.set_status_cache_max(guard.status_cache_max_entries());
        m.set_guard(guard.clone());
        if let Some(mesh) = &m.mesh {
            mesh.set_idle_close_secs(cfg.presence.idle_close_peer_secs);
        }
        m.set_max_forwarded_lookups_per_min(cfg.presence.max_forwarded_lookups_per_min);
        m.trace = crate::trace::Trace::open(&cfg.trace, &hex(key.public().as_bytes()));
        m.wake = crate::wake::WakeHub::open(&cfg.wake, &cfg.mailbox.state_file, &key);
        let back = m.lock().take_recovered();
        if let Some(w) = &m.wake {
            w.came_back(&back);
        }
        Some(Arc::new(m))
    } else {
        None
    };
    let rendezvous = cfg
        .rendezvous
        .enabled
        .then(|| Arc::new(Rendezvous::new(&cfg.rendezvous)));
    // Without client addresses everyone would share one per-IP limit, so one person could block
    // shake for the whole relay.
    let shake_usable = access.trusts_forwarded();
    if cfg.shake.enabled && !shake_usable {
        tracing::warn!(
            "shake: not offered, because this relay doesn't know its clients' addresses; use the \
             built-in front ([files] enabled) or set [access] trust_forwarded_for behind your own proxy"
        );
    }
    let shake = (cfg.shake.enabled && shake_usable).then(|| Arc::new(crate::shake::ShakeHub::new()));
    let reputation = (mailbox.is_some() && cfg.reputation.enabled)
        .then(|| Arc::new(RepService::open(&cfg.reputation, &key)));
    // One client endpoint for every call to a peer relay (presence mesh and reputation sync).
    // It carries this relay's key, so two of them would each hold a connection to the peer's
    // relay under the same endpoint id and knock each other off it (veasna-relay#47).
    let mesh = mailbox.as_ref().and_then(|m| m.mesh.clone());
    let mut peer_urls: Vec<RelayUrl> = mesh.as_ref().map(|m| m.peer_urls()).unwrap_or_default();
    if let Some(r) = &reputation {
        peer_urls.extend(r.peer_urls());
    }
    let peer_client = if peer_urls.is_empty() {
        None
    } else {
        match peer_client(&key, &peer_urls).await {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!("peer relays off: {e:#}");
                None
            }
        }
    };
    let mut rep_tasks = match (&reputation, &peer_client) {
        (Some(r), client) => r.spawn(client.clone()),
        _ => Vec::new(),
    };
    if let (Some(mesh), Some(client)) = (mesh, &peer_client) {
        mesh.set_client(client.clone());
        rep_tasks.push(mesh.spawn());
    }
    if let Some(w) = mailbox.as_ref().and_then(|m| m.wake.as_ref()) {
        rep_tasks.push(w.spawn());
    }
    let map = RelayMap::empty();
    map.insert(
        local_relay.clone(),
        Arc::new(iroh_relay::RelayConfig::new(local_relay, None)),
    );
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Custom(map))
        .clear_ip_transports()
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .map_err(|e| anyhow!("cannot start the relay's endpoint: {e}"))?;
    let admin = if cfg.admin.enabled {
        match crate::admin::AdminService::open(
            &cfg.admin,
            access.clone(),
            mailbox.clone(),
            hub,
            reload,
            hex(endpoint.id().as_bytes()),
            cfg.public_url.clone().unwrap_or_default(),
        ) {
            Ok(a) => Some(Arc::new(a)),
            Err(e) => {
                tracing::warn!("relay admin off: {e:#}");
                None
            }
        }
    } else {
        None
    };
    let ep = endpoint.clone();
    let idle_policy = IdlePolicy::from_cfg(cfg);
    let advertise_load_hint = cfg.advertise_load_hint;
    let redirect_unregistered_when_busy = cfg.redirect_unregistered_when_busy;
    let self_id_hex = hex(endpoint.id().as_bytes());
    let redirect_urls = Arc::new(signed_redirect_urls(cfg, &self_id_hex));
    let max_sessions = guard.caps().max_sessions.max(1);
    let sessions = Arc::new(Semaphore::new(max_sessions));
    let sessions_out = sessions.clone();
    let session_tracker = Arc::new(crate::subsystem_stats::SessionTracker::new());
    let session_tracker_out = session_tracker.clone();
    let ad = admin.clone();
    let mb = mailbox.clone();
    let rdv = rendezvous.clone();
    let shk = shake.clone();
    let rp = reputation.clone();
    // Sticker packs ride on the mailbox: the publisher proves who they are by registering.
    let stickers = if mailbox.is_some() { stickers } else { None };
    if let Some(s) = &stickers {
        rep_tasks.push(s.spawn());
    }
    let st = stickers.clone();
    let next_session = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let task = tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let access = access.clone();
            let sessions = sessions.clone();
            let session_tracker = session_tracker.clone();
            let guard = guard.clone();
            let redirect_urls = redirect_urls.clone();
            let mb = mb.clone();
            let rdv = rdv.clone();
            let shk = shk.clone();
            let rp = rp.clone();
            let st = st.clone();
            let ad = ad.clone();
            let id = next_session.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let peer = conn.remote_id();
                if !access.is_listed_ok(&peer) {
                    conn.close(1u32.into(), b"not permitted on this relay");
                    return;
                }
                let Ok(_permit) = sessions.try_acquire() else {
                    conn.close(2u32.into(), b"too many sessions");
                    return;
                };
                let tier = if access.is_tier0(&peer) {
                    crate::subsystem_stats::SessionTier::Tier0
                } else {
                    crate::subsystem_stats::SessionTier::Tier2
                };
                let _session_guard = session_tracker.enter(tier);
                let ctx = SessionCtx {
                    id,
                    tier,
                    mailbox: mb.as_ref(),
                    rendezvous: rdv.as_deref(),
                    shake: shk.as_deref(),
                    reputation: rp.as_deref(),
                    stickers: st.as_deref(),
                    admin: ad.as_deref(),
                    session_tracker: &session_tracker,
                    guard: &guard,
                    advertise_load_hint,
                    redirect_unregistered_when_busy,
                    redirect_urls: &redirect_urls,
                    client_ip: access.client_ip(&peer),
                };
                if let Err(e) = serve_session(&conn, idle_policy, &ctx).await {
                    tracing::debug!(endpoint = %peer.fmt_short(), "session ended: {e:#}");
                }
                if let Some(r) = &rdv {
                    r.session_ended(id);
                }
                if let Some(m) = &mb {
                    m.session_ended(id);
                }
                conn.close(0u32.into(), b"bye");
            });
        }
    });
    let saver = mailbox.clone().map(|m| {
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(30));
            loop {
                let early = tokio::select! {
                    _ = t.tick() => false,
                    () = m.new_mailbox.notified() => true,
                };
                let m = m.clone();
                let work = move || {
                    if early {
                        m.save();
                    } else {
                        m.prune_and_save();
                        m.flush.tidy(false);
                    }
                };
                if let Err(e) = tokio::task::spawn_blocking(work).await {
                    tracing::warn!("mailbox upkeep task failed: {e}");
                }
                if early {
                    // However many mailboxes are new, they wait for one save together.
                    tokio::time::sleep(NEW_MAILBOX_SAVE_GAP).await;
                }
            }
        })
    });
    tracing::info!(
        endpoint_id = %hex(endpoint.id().as_bytes()),
        mailbox = mailbox.is_some(),
        rendezvous = rendezvous.is_some(),
        shake = shake.is_some(),
        reputation = reputation.is_some(),
        stickers = stickers.is_some(),
        "ImCloud relay endpoint on (imcloud/relay/1)"
    );
    Ok(EndpointHandle {
        endpoint,
        public_url: cfg.public_url.clone().unwrap_or_default(),
        mailbox,
        rendezvous,
        shake,
        reputation,
        admin,
        stickers,
        sessions: sessions_out,
        max_sessions,
        session_tracker: session_tracker_out,
        rep_tasks,
        task,
        saver,
    })
}

/// New mailboxes are saved at once, but at most this often.
const NEW_MAILBOX_SAVE_GAP: Duration = Duration::from_secs(5);

/// The first mail for a mailbox that isn't saved yet waits this long for others like it, then one save
/// serves them all: at most ten such saves a second, however many people register and get mail.
const FIRST_MAIL_SAVE_WAIT: Duration = Duration::from_millis(100);

/// How long a stop waits for the connections to close.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// An address as limits count it: one IPv6 line has a whole /64.
fn network_of(ip: std::net::IpAddr) -> String {
    match ip.to_canonical() {
        std::net::IpAddr::V6(v) => {
            let s = v.segments();
            format!("{:x}:{:x}:{:x}:{:x}", s[0], s[1], s[2], s[3])
        }
        v4 => v4.to_string(),
    }
}

/// Limits of the questions beyond an endpoint's own limit ([`MailboxService::allow_extra`]).
struct Extra {
    name: &'static str,
    mailbox: u32,
    endpoint: u32,
    ip: u32,
}

/// The questions a delegate may ask beyond its own limits (`[endpoint.mailbox.delegate_limits]`).
struct DelegateExtra {
    status: Extra,
    lookups: Extra,
    real_use_ms: i64,
}

impl DelegateExtra {
    fn new(c: &crate::config::DelegateLimits) -> Self {
        Self {
            status: Extra {
                name: "xstatus",
                mailbox: c.status_per_mailbox,
                endpoint: c
                    .max_status
                    .saturating_sub(veasna_mailbox::status::STATUS_PER_MINUTE),
                ip: c.max_extra_status_per_address,
            },
            lookups: Extra {
                name: "xlookup",
                mailbox: c.lookups_per_mailbox,
                endpoint: c
                    .max_lookups
                    .saturating_sub(veasna_mailbox::presence::LOOKUPS_PER_MINUTE),
                ip: c.max_extra_lookups_per_address,
            },
            real_use_ms: i64::from(c.real_use_days.max(1)) * 86_400_000,
        }
    }
}

/// The secured mailbox of this relay (`veasna-mailbox`), shared by all sessions.
pub struct MailboxService {
    store: Mutex<Mailboxes>,
    /// Who is online here (nokor #22), in memory only.
    presence: Mutex<Presence>,
    /// Woken whenever mail is accepted, so waiting owners get it at once.
    new_mail: Notify,
    /// Woken when a mailbox registers for the first time: it is saved at once, because after a crash
    /// mail is only kept for mailboxes in the saved index.
    new_mailbox: Notify,
    signer: SeedSigner,
    relay_id: [u8; 32],
    pub assist: bool,
    extra: DelegateExtra,
    db: crate::mailbox_db::MailboxDb,
    save_lock: Mutex<()>,
    /// New mailboxes that aren't in the saved index yet, each with the number of its registration.
    /// Changed only while `store` is locked, or after a save.
    unsaved: Mutex<std::collections::HashMap<String, u64>>,
    /// Accepted mail is on the disk before its sender is told.
    flush: Arc<crate::mail_flush::MailFlush>,
    /// Held by the one session that saves before a first mail; the others wait and share it.
    first_mail: tokio::sync::Mutex<()>,
    /// New mailboxes since the start.
    registrations: std::sync::atomic::AtomicU64,
    /// This relay's public URL (answers name it as `relay` for devices online here).
    public_url: String,
    /// The presence mesh (`[endpoint.presence] peers`), when another relay is listed.
    pub mesh: Option<Arc<crate::presence_mesh::PresenceMesh>>,
    /// The mesh peers' endpoint ids: their forwarded lookups skip the per-endpoint budget.
    mesh_peers: HashSet<String>,
    /// Counters since start, for admins' stats.
    pub counters: MailCounters,
    /// `[endpoint.trace]`, when on.
    trace: Option<crate::trace::Trace>,
    /// Goes up when a person removed a device: sessions look whether they are that device's.
    removals: std::sync::atomic::AtomicU64,
    /// `[endpoint.wake]`, when on: wakes sleeping phones through a gateway.
    wake: Option<Arc<crate::wake::WakeHub>>,
    /// Online status without sessions (`presence_beat`, nokor #155), in memory only.
    beats: Mutex<veasna_mailbox::status::Beats>,
    /// Escalating blocks for senders that flood beats or status questions.
    penalty: Mutex<veasna_mailbox::status::Penalty>,
    /// `presence_status` mesh answers, 30 s per (mailbox, asker's pass).
    status_cache: Mutex<std::collections::HashMap<String, (i64, veasna_mailbox::status::StatusAnswer)>>,
    /// Maximum entries kept in `status_cache`.
    status_cache_max: usize,
    /// Optional memory guardrail (sheds presence_mesh forwarding at Critical pressure).
    guard: Option<Arc<crate::guardrails::MemoryGuard>>,
    /// Global forwarded-lookup budget per minute from peer relays (0 = unlimited).
    max_forwarded_lookups_per_min: u32,
    /// `(minute_bucket, count)` for forwarded lookups from peer relays.
    forwarded_lookup_window: Mutex<(i64, u32)>,
    /// When the "nearly full" warning was last logged (ms).
    full_warned_ms: std::sync::atomic::AtomicI64,
}

/// From this share of `max_mailboxes` the relay warns: at the limit new people are refused.
const NEARLY_FULL_PERCENT: usize = 80;
const FULL_WARN_EVERY_MS: i64 = 3_600_000;

fn nearly_full(mailboxes: usize, max: usize) -> bool {
    mailboxes.saturating_mul(100) >= max.saturating_mul(NEARLY_FULL_PERCENT)
}

/// Strikes an hour (refused or over-budget beats, status questions over budget) before a sender
/// is blocked: an hour, then a day, then a week.
const STATUS_STRIKES_PER_HOUR: u32 = 600;
/// How long a mesh relay keeps a peer's status answer.
const STATUS_CACHE_MS: i64 = 30_000;

/// Mailbox counters since start (admins' stats; counts only).
#[derive(Debug, Default)]
pub struct MailCounters {
    pub put: std::sync::atomic::AtomicU64,
    pub fetched: std::sync::atomic::AtomicU64,
    pub lookups_rate_limited: std::sync::atomic::AtomicU64,
    refused: Mutex<std::collections::BTreeMap<String, u64>>,
}

impl MailCounters {
    fn refused(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<String, u64>> {
        self.refused.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn note_refusal(&self, reason: &str) {
        *self.refused().entry(reason.to_string()).or_insert(0) += 1;
    }

    /// Refusals by reason.
    pub fn refused_by_reason(&self) -> std::collections::BTreeMap<String, u64> {
        self.refused().clone()
    }

    pub fn refused_total(&self) -> u64 {
        self.refused().values().sum()
    }
}

impl MailboxService {
    /// Sets the cap on `status_cache` entries (default 4,096).
    pub fn set_status_cache_max(&mut self, max_entries: usize) {
        self.status_cache_max = max_entries.max(64);
    }

    /// Attaches the shared memory guardrail.
    pub fn set_guard(&mut self, guard: Arc<crate::guardrails::MemoryGuard>) {
        self.guard = Some(guard);
    }

    /// Sets the global per-minute budget for forwarded lookups received from peer relays (0 = off).
    pub fn set_max_forwarded_lookups_per_min(&mut self, limit: u32) {
        self.max_forwarded_lookups_per_min = limit;
    }

    fn allow_forwarded_lookup(&self, now_ms: i64) -> bool {
        if self.max_forwarded_lookups_per_min == 0 {
            return true;
        }
        let minute = now_ms / 60_000;
        let mut w = self
            .forwarded_lookup_window
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if w.0 != minute {
            *w = (minute, 0);
        }
        if w.1 >= self.max_forwarded_lookups_per_min {
            return false;
        }
        w.1 += 1;
        true
    }

    fn should_shed_mesh(&self) -> bool {
        self.guard
            .as_ref()
            .is_some_and(|g| g.should_shed(crate::guardrails::ShedFeature::PresenceMesh))
    }

    /// Cumulative redb write commits and rolling per-second rate.
    pub fn fsync_stats(&self) -> (u64, f64) {
        self.db.fsync_stats()
    }

    /// Entry counts and estimated heap bytes across mailbox maps and caches.
    pub fn mem_stats(&self) -> crate::subsystem_stats::MailboxMemStats {
        let totals = self.totals();
        let status_cache_entries = self.status_cache.lock().unwrap_or_else(|p| p.into_inner()).len();
        let (presence_entries, presence_bytes) = self
            .presence
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .mem_estimate();
        let (beats_entries, beats_bytes) = self
            .beats
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .mem_estimate();
        let (penalty_entries, penalty_bytes) = self
            .penalty
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .mem_estimate();
        let estimated_bytes = (totals.mailboxes as u64)
            .saturating_mul(512)
            .saturating_add((totals.mail as u64).saturating_mul(256))
            .saturating_add((status_cache_entries as u64).saturating_mul(256))
            .saturating_add(presence_bytes)
            .saturating_add(beats_bytes)
            .saturating_add(penalty_bytes);
        crate::subsystem_stats::MailboxMemStats {
            mailboxes: totals.mailboxes,
            mail: totals.mail,
            mail_bytes: totals.bytes as u64,
            status_cache_entries,
            presence_entries,
            beats_entries,
            penalty_entries,
            estimated_bytes,
        }
    }

    /// Opens the store from its snapshot (or empty). Stamps are signed with the endpoint's key.
    pub fn open(cfg: &crate::config::MailboxSection, key: &SecretKey) -> Result<Self> {
        Self::open_with(cfg, key, "", &[])
    }

    /// [`Self::open`] with this relay's public URL and its presence peers (`presence_mesh`).
    ///
    /// Fails when the database can't be opened (another relay still has it, a damaged file).
    /// Going on with an empty index would make `with_spool` delete every envelope on disk.
    pub fn open_with(
        cfg: &crate::config::MailboxSection,
        key: &SecretKey,
        public_url: &str,
        presence_peers: &[String],
    ) -> Result<Self> {
        let limits = cfg.limits();
        let (db, mut store) =
            crate::mailbox_db::MailboxDb::open(&cfg.state_file, limits).with_context(|| {
                format!(
                    "mailbox: cannot open the database for {}; not starting, so no mail is lost",
                    cfg.state_file.display()
                )
            })?;
        store.intro_issuers = cfg.intro_issuers.iter().filter_map(|k| mhex::key32(k)).collect();
        // Before the folder is read: what a power cut took from it comes back from the journal.
        let (flush, did) = crate::mail_flush::MailFlush::open(&cfg.mail_dir(), |id| store.had_mail(id));
        if did.restored > 0 {
            tracing::info!(
                files = did.restored,
                "mailbox envelopes: written back from the journal"
            );
        }
        // Envelopes on disk, only their index in memory (nokor-im/nokor#236).
        match store.open_spool(cfg.mail_dir(), now_ms()) {
            Ok(did) if did != Default::default() => {
                tracing::info!(
                    moved = did.moved,
                    recovered = did.recovered,
                    deleted = did.deleted,
                    missing = did.missing,
                    dir = %cfg.mail_dir().display(),
                    "mailbox envelopes: the files and the index agree again"
                );
                if did.unreadable > 0 {
                    tracing::warn!(
                        files = did.unreadable,
                        dir = %cfg.mail_dir().display(),
                        "mailbox: envelope files that can't be read; they are kept, and the next start tries \
                         again. Check the folder's owner and rights, and the disk"
                    );
                }
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(
                "mailbox: cannot use {} ({e}); envelopes stay in memory",
                cfg.mail_dir().display()
            ),
        }
        // Saved before anybody is served: numbers given out after this start must never come again.
        let delta = store.take_delta();
        if let Err(e) = db.apply(&delta) {
            tracing::warn!(
                "mailbox: failed to persist spool updates to {}: {e}",
                db.path().display()
            );
            store.mark_all_dirty();
        }
        tracing::info!(
            mailboxes = store.mailbox_count(),
            mail = store.mail_count(),
            assist = cfg.assist,
            "mailbox on"
        );
        let mesh = crate::presence_mesh::PresenceMesh::new(presence_peers, key);
        Ok(MailboxService {
            store: Mutex::new(store),
            presence: Mutex::new(Presence::new()),
            new_mail: Notify::new(),
            new_mailbox: Notify::new(),
            signer: SeedSigner(key.to_bytes()),
            relay_id: *key.public().as_bytes(),
            assist: cfg.assist,
            extra: DelegateExtra::new(&cfg.delegate_limits),
            db,
            save_lock: Mutex::new(()),
            unsaved: Mutex::new(Default::default()),
            flush: Arc::new(flush),
            first_mail: tokio::sync::Mutex::new(()),
            registrations: Default::default(),
            public_url: public_url.to_string(),
            mesh_peers: mesh.as_ref().map(|m| m.peer_ids()).unwrap_or_default(),
            mesh,
            counters: MailCounters::default(),
            trace: None,
            removals: std::sync::atomic::AtomicU64::new(0),
            wake: None,
            beats: Mutex::new(Default::default()),
            penalty: Mutex::new(Default::default()),
            status_cache: Mutex::new(std::collections::HashMap::new()),
            status_cache_max: 4096,
            guard: None,
            max_forwarded_lookups_per_min: 0,
            forwarded_lookup_window: Mutex::new((0, 0)),
            full_warned_ms: std::sync::atomic::AtomicI64::new(0),
        })
    }

    /// Sets a registered owner's reputation level (their mailbox's limits follow it).
    fn set_level(&self, tag: &str, level: u8) {
        self.lock().levels.insert(tag.trim().to_lowercase(), level);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Mailboxes> {
        self.store.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn presence(&self) -> std::sync::MutexGuard<'_, Presence> {
        self.presence.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Mailboxes with a device online here now.
    pub fn online_mailboxes(&self) -> usize {
        self.presence().online_mailboxes()
    }

    /// Devices online here now (each counted once).
    pub fn online_devices(&self) -> usize {
        self.presence().online_devices(now_ms())
    }

    /// A session ended: its devices are no longer online here.
    pub fn session_ended(&self, session: u64) {
        self.presence().withdraw_session(session);
        if let Some(w) = &self.wake {
            w.rules().session_ended(session);
        }
    }

    fn beats(&self) -> std::sync::MutexGuard<'_, veasna_mailbox::status::Beats> {
        self.beats.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn penalty(&self) -> std::sync::MutexGuard<'_, veasna_mailbox::status::Penalty> {
        self.penalty.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Devices with a live beat (status pages).
    pub fn beating_devices(&self) -> usize {
        self.beats().live_devices(now_ms())
    }

    /// Whether this sender (endpoint, and IP when known) is blocked for flooding.
    fn flood_blocked(&self, sender: &str, ip: Option<std::net::IpAddr>, now: i64) -> bool {
        let p = self.penalty();
        p.blocked(&format!("ep:{sender}"), now) || ip.is_some_and(|ip| p.blocked(&format!("ip:{ip}"), now))
    }

    /// One strike against the sender (and its IP); logs when it gets blocked.
    fn strike(&self, sender: &str, ip: Option<std::net::IpAddr>, n: u32, now: i64) {
        let mut p = self.penalty();
        for _ in 0..n {
            if p.strike(&format!("ep:{sender}"), STATUS_STRIKES_PER_HOUR, now) {
                tracing::info!(peer = %&sender[..8.min(sender.len())], "presence: sender blocked for flooding");
            }
            if let Some(ip) = ip {
                p.strike(&format!("ip:{ip}"), STATUS_STRIKES_PER_HOUR * 4, now);
            }
        }
    }

    /// Takes beats (`presence_beat`). `via`: the forwarder's endpoint for a `beats` batch, empty
    /// for a device's own `beat`. Each beat's device must have registered its mailbox here in
    /// the last 14 days. Nothing is passed on.
    fn take_beats(
        &self,
        items: &[veasna_mailbox::status::Beat],
        via: &str,
        sender: &str,
        ip: Option<std::net::IpAddr>,
    ) -> serde_json::Value {
        use veasna_mailbox::status::{BATCHES_PER_MINUTE, BeatResult, MAX_BATCH};
        let now = now_ms();
        if self.flood_blocked(sender, ip, now) {
            self.counters.note_refusal("presence_blocked");
            return err("blocked", "too many presence frames; try again later");
        }
        if items.len() > MAX_BATCH
            || (!via.is_empty()
                && !self
                    .beats()
                    .allow(&format!("batch:{sender}"), BATCHES_PER_MINUTE, now))
        {
            self.strike(sender, ip, 10, now);
            return err("rate_limited", "too many beats; send at most one batch a minute");
        }
        let mut results = Vec::with_capacity(items.len());
        let mut strikes = 0u32;
        for b in items {
            let ok_dev = self.lock().may_beat(&b.mailbox, &b.device, now);
            let r = if ok_dev {
                self.beats().apply(b, via, now)
            } else {
                BeatResult::Refused
            };
            if r == BeatResult::Ok && b.state != veasna_mailbox::status::BeatState::Offline {
                self.lock().note_online(&b.mailbox, now);
            }
            if r != BeatResult::Ok {
                strikes += 1;
            }
            results.push(r);
        }
        if strikes > 0 {
            self.strike(sender, ip, strikes, now);
        }
        serde_json::to_value(MailboxFrame::BeatOk { results }).unwrap_or_default()
    }

    /// The status of one person as this relay knows it, for an asker this relay may answer:
    /// `own` (a mailbox registered in this session), a valid contact pass, or anyone for a
    /// `public` mailbox. Everything else, and an unknown mailbox, is `recently`.
    fn status_local(
        &self,
        a: &veasna_mailbox::status::StatusAsk,
        own: bool,
        now: i64,
    ) -> veasna_mailbox::status::StatusAnswer {
        use veasna_mailbox::status::{PersonState, StatusAnswer, Visibility};
        let tag = a.mailbox.trim().to_lowercase();
        let hidden = StatusAnswer {
            mailbox: tag.clone(),
            state: PersonState::Recently,
            last_seen_ms: 0,
        };
        let (vis, last_online, passes_ok) = {
            let s = self.lock();
            let Some(b) = s.mailbox(&tag) else {
                return hidden;
            };
            let pass = a.pass_pub.trim().to_lowercase();
            (
                b.visibility,
                b.last_online_ms,
                !pass.is_empty() && b.passes.contains(&pass),
            )
        };
        let allowed = own
            || match vis {
                Visibility::Public => true,
                Visibility::None => false,
                Visibility::Contacts => {
                    passes_ok
                        && (now - a.at_ms).abs() <= veasna_mailbox::presence::LOOKUP_SKEW_MS
                        && match (
                            mhex::decode_array::<32>(&tag),
                            mhex::decode_array::<32>(a.pass_pub.trim()),
                            mhex::decode_array::<64>(a.sig.trim()),
                        ) {
                            (Some(t), Some(pk), Some(sig)) => {
                                veasna_mailbox::presence::verify_lookup(&pk, &t, a.at_ms, &sig)
                            }
                            _ => false,
                        }
                }
            };
        if !allowed {
            return hidden;
        }
        // A device holding a session counts as online, unless its own latest beat says it is
        // away (an idle desktop keeps its session) or went offline.
        let session_state = {
            let seen = self.presence().seen(&tag, now);
            let beats = self.beats();
            seen.iter()
                .map(|d| match beats.device_state(&tag, &d.device, now) {
                    Some(veasna_mailbox::status::BeatState::Away) => PersonState::Away,
                    Some(veasna_mailbox::status::BeatState::Offline) => PersonState::Offline,
                    _ => PersonState::Online,
                })
                .fold(PersonState::Offline, |a, b| {
                    let r = |s: PersonState| match s {
                        PersonState::Online => 3,
                        PersonState::Away => 2,
                        PersonState::Offline => 1,
                        PersonState::Recently => 0,
                    };
                    if r(b) > r(a) { b } else { a }
                })
        };
        let (beat_state, beat_last) = self.beats().state(&tag, now);
        if session_state == PersonState::Away && beat_state != PersonState::Online {
            return StatusAnswer {
                mailbox: tag,
                state: PersonState::Away,
                last_seen_ms: beat_last.max(last_online.min(beat_last.max(1))),
            };
        }
        let session_online = session_state == PersonState::Online;
        if session_online {
            self.lock().note_online(&tag, now);
            return StatusAnswer {
                mailbox: tag,
                state: PersonState::Online,
                last_seen_ms: now,
            };
        }
        let last = beat_last.max(last_online);
        StatusAnswer {
            mailbox: tag,
            state: beat_state,
            last_seen_ms: last,
        }
    }

    /// Takes one question from the share of a delegated mailbox, once the asking endpoint's own limit
    /// is spent.
    fn allow_extra(
        &self,
        x: &Extra,
        delegated: &HashSet<String>,
        sender: &str,
        ip: Option<std::net::IpAddr>,
        now: i64,
    ) -> bool {
        // Without an address, everybody shares one limit.
        let ip = ip.map_or("?".into(), network_of);
        let real: Vec<&String> = {
            let s = self.lock();
            delegated
                .iter()
                .filter(|t| s.in_real_use(t, self.extra.real_use_ms, now))
                .collect()
        };
        let mut b = self.beats();
        !real.is_empty()
            && b.allow(&format!("{}:ep:{sender}", x.name), x.endpoint, now)
            && b.allow(&format!("{}:ip:{ip}", x.name), x.ip, now)
            && real
                .iter()
                .any(|t| b.allow(&format!("{}:box:{t}", x.name), x.mailbox, now))
    }

    /// What this endpoint may ask a minute with these mailboxes delegated to it.
    fn limits_with(&self, delegated: &HashSet<String>) -> (u32, u32) {
        let now = now_ms();
        let s = self.lock();
        let n = delegated
            .iter()
            .filter(|t| s.in_real_use(t, self.extra.real_use_ms, now))
            .count() as u32;
        let more = |x: &Extra| n.saturating_mul(x.mailbox).min(x.endpoint).min(x.ip);
        (
            veasna_mailbox::status::STATUS_PER_MINUTE + more(&self.extra.status),
            veasna_mailbox::presence::LOOKUPS_PER_MINUTE + more(&self.extra.lookups),
        )
    }

    /// Answers a `status` frame. A mesh relay asks its peers (`hops: 1`, never further) about
    /// people it has no better answer for, keeping each peer answer 30 s.
    async fn status(
        &self,
        items: Vec<veasna_mailbox::status::StatusAsk>,
        hops: u8,
        own: &HashSet<String>,
        delegated: &HashSet<String>,
        sender: &str,
        ip: Option<std::net::IpAddr>,
    ) -> serde_json::Value {
        use veasna_mailbox::status::{MAX_STATUS, PersonState, STATUS_PER_MINUTE};
        let now = now_ms();
        if self.flood_blocked(sender, ip, now) {
            return err("blocked", "too many presence frames; try again later");
        }
        let from_peer = self.mesh_peers.contains(&sender.to_lowercase());
        if items.len() > MAX_STATUS {
            self.strike(sender, ip, 10, now);
            return err("invalid", "at most 64 people a frame");
        }
        if !from_peer {
            for _ in 0..items.len() {
                let base = self
                    .beats()
                    .allow(&format!("status:{sender}"), STATUS_PER_MINUTE, now);
                if !base && !self.allow_extra(&self.extra.status, delegated, sender, ip, now) {
                    self.strike(sender, ip, 1, now);
                    return err("rate_limited", "too many status questions; try again in a minute");
                }
            }
        }
        // The per-pass budget of presence lookups applies here too.
        for a in &items {
            let pass = a.pass_pub.trim().to_lowercase();
            if !pass.is_empty() && !self.presence().allow(&format!("pass:{pass}"), now) {
                return err("rate_limited", "too many status questions; try again in a minute");
            }
        }
        let mut answers: Vec<_> = items
            .iter()
            .map(|a| self.status_local(a, own.contains(&a.mailbox.trim().to_lowercase()), now))
            .collect();
        if hops == 0
            && let Some(mesh) = self.mesh.clone()
        {
            let mut ask = Vec::new();
            for (i, a) in items.iter().enumerate() {
                if answers[i].state == PersonState::Online {
                    continue;
                }
                let key = format!(
                    "{}|{}",
                    a.mailbox.trim().to_lowercase(),
                    a.pass_pub.trim().to_lowercase()
                );
                let cached = {
                    let c = self.status_cache.lock().unwrap_or_else(|p| p.into_inner());
                    c.get(&key)
                        .filter(|(t, _)| now - *t < STATUS_CACHE_MS)
                        .map(|(_, v)| v.clone())
                };
                match cached {
                    Some(v) => answers[i] = PersonState::best(answers[i].clone(), v),
                    None => ask.push((i, key, a.clone())),
                }
            }
            if !ask.is_empty() && !self.should_shed_mesh() {
                let frames: Vec<_> = ask.iter().map(|(_, _, a)| a.clone()).collect();
                let got = mesh.status(&frames).await;
                let mut c = self.status_cache.lock().unwrap_or_else(|p| p.into_inner());
                c.retain(|_, (t, _)| now - *t < STATUS_CACHE_MS);
                for (i, key, a) in ask {
                    let v = got
                        .iter()
                        .filter(|g| g.mailbox == a.mailbox.trim().to_lowercase())
                        .cloned()
                        .fold(
                            veasna_mailbox::status::StatusAnswer {
                                mailbox: a.mailbox.trim().to_lowercase(),
                                state: PersonState::Recently,
                                last_seen_ms: 0,
                            },
                            PersonState::best,
                        );
                    if c.len() < self.status_cache_max {
                        c.insert(key, (now, v.clone()));
                    }
                    answers[i] = PersonState::best(answers[i].clone(), v);
                }
            }
        }
        serde_json::to_value(MailboxFrame::StatusList { items: answers }).unwrap_or_default()
    }

    /// Answers a presence lookup. `own`: the mailbox was registered in this session (no pass
    /// needed). Contacts sign with their pass; a stranger, a bad signature or an unknown mailbox
    /// all get the same empty answer.
    #[allow(clippy::too_many_arguments)]
    fn lookup(
        &self,
        mailbox: &str,
        at_ms: i64,
        pass_pub: &str,
        sig: &str,
        own: bool,
        asker: &str,
        delegated: &HashSet<String>,
        ip: Option<std::net::IpAddr>,
    ) -> serde_json::Value {
        let now = now_ms();
        let tag = mailbox.trim().to_lowercase();
        let empty = || {
            serde_json::to_value(MailboxFrame::Seen {
                mailbox: tag.clone(),
                devices: Vec::new(),
            })
            .unwrap_or_default()
        };
        let is_mesh_peer = self.mesh_peers.contains(&asker.to_lowercase());
        if is_mesh_peer {
            if !self.allow_forwarded_lookup(now) {
                self.counters
                    .lookups_rate_limited
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return err(
                    "rate_limited",
                    "too many forwarded lookups; try again in a minute",
                );
            }
        } else if !self.presence().allow(&format!("ep:{asker}"), now)
            && !self.allow_extra(&self.extra.lookups, delegated, asker, ip, now)
        {
            self.counters
                .lookups_rate_limited
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return err("rate_limited", "too many lookups; try again in a minute");
        }
        if !own {
            let pass = pass_pub.trim().to_lowercase();
            if !self.presence().allow(&format!("pass:{pass}"), now) {
                self.counters
                    .lookups_rate_limited
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return err("rate_limited", "too many lookups; try again in a minute");
            }
            let (Some(tag_b), Some(pk), Some(sig)) = (
                mhex::decode_array::<32>(&tag),
                mhex::decode_array::<32>(&pass),
                mhex::decode_array::<64>(sig.trim()),
            ) else {
                return empty();
            };
            if (now - at_ms).abs() > veasna_mailbox::presence::LOOKUP_SKEW_MS
                || !veasna_mailbox::presence::verify_lookup(&pk, &tag_b, at_ms, &sig)
                || !self
                    .lock()
                    .mailbox(&tag)
                    .is_some_and(|b| b.passes.contains(&pass))
            {
                return empty();
            }
        }
        let mut devices = self.presence().seen(&tag, now);
        if self.mesh.is_some() {
            for d in &mut devices {
                d.relay = self.public_url.clone();
            }
        }
        serde_json::to_value(MailboxFrame::Seen {
            devices,
            mailbox: tag,
        })
        .unwrap_or_default()
    }

    /// `presence_mesh`: a contact's lookup answered here is also asked of the presence peers
    /// (`hops: 1`), and the answers merged. Own lookups and forwarded ones stay local.
    async fn lookup_mesh(
        &self,
        local: serde_json::Value,
        mailbox: &str,
        at_ms: i64,
        pass_pub: &str,
        sig: &str,
    ) -> serde_json::Value {
        let Some(mesh) = self.mesh.clone() else {
            return local;
        };
        let Ok(MailboxFrame::Seen {
            mailbox: tag,
            devices,
        }) = serde_json::from_value::<MailboxFrame>(local.clone())
        else {
            return local;
        };
        let mut all = devices;
        if !self.should_shed_mesh() {
            all.extend(mesh.lookup(&tag, at_ms, pass_pub, sig).await);
        }
        let _ = mailbox;
        serde_json::to_value(MailboxFrame::Seen {
            mailbox: tag,
            devices: crate::presence_mesh::merge(all),
        })
        .unwrap_or(local)
    }

    /// Mailboxes and envelopes held.
    pub fn counts(&self) -> (usize, usize) {
        let s = self.lock();
        (s.mailbox_count(), s.mail_count())
    }

    /// Logs, at most once an hour, that new people will soon be refused a mailbox.
    fn warn_when_nearly_full(&self, now: i64) {
        use std::sync::atomic::Ordering::Relaxed;
        let t = self.lock().totals();
        if nearly_full(t.mailboxes, t.max_mailboxes)
            && now - self.full_warned_ms.load(Relaxed) >= FULL_WARN_EVERY_MS
        {
            self.full_warned_ms.store(now, Relaxed);
            tracing::warn!(
                mailboxes = t.mailboxes,
                max_mailboxes = t.max_mailboxes,
                "mailboxes nearly full: at the limit new people get none here"
            );
        }
    }

    fn prune_and_save(&self) {
        {
            let mut store = self.lock();
            store.prune(now_ms());
            store.retry_unread();
        }
        self.warn_when_nearly_full(now_ms());
        self.presence().prune(now_ms());
        self.beats().prune(now_ms());
        self.penalty().prune(now_ms());
        self.status_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, (t, _)| now_ms() - *t < STATUS_CACHE_MS);
        self.save();
    }

    /// Persists only changed mailbox records to `redb` without holding the store lock during disk
    /// I/O (veasna-relay#60).
    pub fn save(&self) {
        let _guard = self.save_lock.lock().unwrap_or_else(|p| p.into_inner());
        let (delta, new) = {
            let mut s = self.lock();
            if !s.is_dirty() {
                return;
            }
            (s.take_delta(), self.unsaved().clone())
        };
        if let Err(e) = self.db.apply(&delta) {
            tracing::warn!("cannot save {}: {e}", self.db.path().display());
            self.lock().mark_all_dirty();
            return;
        }
        // One that was dropped and registered again meanwhile has another number and stays.
        self.unsaved().retain(|tag, n| new.get(tag) != Some(n));
    }

    fn unsaved(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, u64>> {
        self.unsaved.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn any_unsaved(&self, tags: &[String]) -> bool {
        let new = self.unsaved();
        !new.is_empty() && tags.iter().any(|t| new.contains_key(t))
    }

    /// Mail is kept over a crash only for mailboxes in the saved index, so a new mailbox is saved
    /// before its first mail is accepted. Mail for all other mailboxes doesn't wait.
    async fn save_new_mailboxes(self: &Arc<Self>, envelopes: &[serde_json::Value]) {
        let tags: Vec<String> = envelopes
            .iter()
            .take(proto::MAX_PUT)
            .filter_map(|e| e.get("mailbox_tag")?.as_str().and_then(mhex::key32))
            .collect();
        if !self.any_unsaved(&tags) {
            return;
        }
        let _one = self.first_mail.lock().await;
        // Saved by another session while this one waited?
        if !self.any_unsaved(&tags) {
            return;
        }
        tokio::time::sleep(FIRST_MAIL_SAVE_WAIT).await;
        let me = self.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || me.save()).await {
            tracing::warn!("mailbox save failed: {e}");
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn register(
        &self,
        cert: &str,
        sig: &str,
        pq_key: &str,
        pq_sig: &str,
        passes: Option<&[String]>,
        visitor: bool,
        challenge: &[u8; 32],
    ) -> std::result::Result<MailboxFrame, &'static str> {
        let now = now_ms();
        let raw = mhex::decode(cert).ok_or("cert is not hex")?;
        let c =
            veasna_mailbox::verify_device_cert(&raw, now).ok_or("invalid or expired device certificate")?;
        let sig = mhex::decode_array::<64>(sig).ok_or("bad signature")?;
        let msg = proto::register_msg(&self.relay_id, challenge);
        if !veasna_mailbox::ed::verify(&c.device_sign_pub, &msg, &sig) {
            return Err("bad signature");
        }
        // Optional ML-DSA-65 signature (ImCloud Issue #230): checked when sent, pinned per device.
        let pq = if pq_key.trim().is_empty() {
            None
        } else {
            let pk = mhex::decode(pq_key.trim()).ok_or("bad post-quantum key")?;
            let s = mhex::decode(pq_sig.trim()).ok_or("bad post-quantum signature")?;
            if !veasna_mailbox::pq::verify(&pk, &msg, veasna_mailbox::pq::REGISTER_CTX, &s) {
                return Err("bad post-quantum signature");
            }
            Some(pq_key.trim())
        };
        let mut store = self.lock();
        let r = store
            .register_pq(&c, pq, passes, visitor || self.assist, now)
            .map_err(|e| match e {
                Refusal::PostQuantum => "this device registered with a post-quantum key before; sign with it",
                Refusal::Blocked => "this account may not use this relay's mailbox",
                Refusal::Removed => "this device was removed by its owner",
                _ => "this relay holds as many mailboxes as it can",
            })?;
        if r.new {
            let n = self
                .registrations
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.unsaved().insert(r.mailbox_hex.clone(), n);
        }
        drop(store);
        if r.new {
            self.new_mailbox.notify_one();
        }
        Ok(MailboxFrame::Registered {
            mailbox: r.mailbox_hex,
            root: r.root_pub_hex,
            expires_after_ms: r.expires_after_ms,
            secured: r.secured,
            passes: r.passes,
        })
    }

    /// Puts accepted mail on the disk before the sender hears "stored". When the disk doesn't take it,
    /// the sender is told that it wasn't stored, and leaves it again later or elsewhere.
    ///
    /// `duplicate` also tells a sender that the mail is here, so it waits for the disk too: the first
    /// copy may still be on its way there, or have failed.
    async fn flush_accepted(&self, items: &mut [PutItem]) {
        let here = |i: &PutItem| i.ok || i.reason == Refusal::Duplicate.as_str();
        let files = {
            let s = self.lock();
            items
                .iter()
                .filter(|i| here(i))
                .filter_map(|i| s.mail_file(&i.id))
                .collect()
        };
        if self.flush.flush(files).await {
            return;
        }
        for i in items.iter_mut().filter(|i| here(i)) {
            i.ok = false;
            i.reason = Refusal::Full.as_str().into();
            i.stamp = None;
        }
    }

    fn put(
        &self,
        envelopes: Vec<serde_json::Value>,
        passes: Vec<veasna_mailbox::MailPass>,
        intros: Vec<veasna_mailbox::MailIntro>,
        sender: &str,
        sender_level: Option<u8>,
        traced: bool,
    ) -> Vec<PutItem> {
        let now = now_ms();
        let passes: std::collections::HashMap<String, veasna_mailbox::MailPass> = passes
            .into_iter()
            .take(proto::MAX_PUT)
            .map(|p| (p.id.trim().to_lowercase(), p))
            .collect();
        let intros: std::collections::HashMap<String, veasna_mailbox::MailIntro> = intros
            .into_iter()
            .take(proto::MAX_PUT)
            .map(|i| (i.id.trim().to_lowercase(), i))
            .collect();
        let mut out = Vec::new();
        let mut any = false;
        let mut may_wake = Vec::new();
        {
            let mut s = self.lock();
            for e in envelopes.into_iter().take(proto::MAX_PUT) {
                let id = e
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_lowercase();
                // Wake-ups: only mail a person sees, under a contact's pass.
                let text = |k: &str| e.get(k).and_then(|v| v.as_str()).unwrap_or("");
                let wake_for = (self.wake.is_some()
                    && passes.contains_key(&id)
                    && text("kind") == veasna_mailbox::wake::MESSAGE_KIND)
                    .then(|| text("mailbox_tag").trim().to_lowercase());
                // Still not saved: the disk doesn't take it, as when an envelope can't be written.
                let tag = e
                    .get("mailbox_tag")
                    .and_then(|v| v.as_str())
                    .and_then(mhex::key32);
                let outcome = if tag.is_some_and(|t| self.any_unsaved(&[t])) {
                    PutOutcome::Refused(Refusal::Full)
                } else {
                    s.put_from(
                        e,
                        passes.get(&id),
                        intros.get(&id),
                        sender,
                        sender_level,
                        Some(&self.signer),
                        now,
                    )
                };
                let item = match outcome {
                    PutOutcome::Accepted { stamp } => {
                        any = true;
                        if let Some(tag) = wake_for {
                            let seq = s.last_seq(&tag);
                            may_wake.push((id.clone(), tag, seq));
                        }
                        self.counters
                            .put
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        PutItem {
                            id,
                            ok: true,
                            reason: String::new(),
                            stamp,
                        }
                    }
                    PutOutcome::Refused(r) => {
                        self.counters.note_refusal(r.as_str());
                        PutItem {
                            id,
                            ok: false,
                            reason: r.as_str().into(),
                            stamp: None,
                        }
                    }
                };
                if let Some(t) = self.trace.as_ref().filter(|_| traced) {
                    t.put(&item.id, sender, &item.reason);
                }
                out.push(item);
            }
        }
        if any {
            self.new_mail.notify_waiters();
        }
        // After the store is free again: wakes never hold up mail.
        for (id, tag, seq) in may_wake {
            let (Some(w), Some(pass)) = (&self.wake, passes.get(&id)) else {
                continue;
            };
            let pk = pass.pass_pub_hex.trim().to_lowercase();
            // The store also takes mail with a bad signature, through the request inbox: check it
            // here, so nobody wakes under someone else's pass.
            if w.rules().wants(&tag, &pk) && pass.valid_for(&id).is_some() {
                w.took_mail(&tag, &pk, veasna_mailbox::wake::MESSAGE_KIND, seq);
            }
        }
        out
    }

    /// Wake-ups: the person's own device (not a delegate) has the mail up to `since_seq`.
    fn note_fetched(&self, own_dev: &OwnDevices, mailbox: &str, since_seq: u64) {
        let tag = mailbox.trim().to_lowercase();
        if let (Some(w), Some(dev)) = (&self.wake, own_dev.get(&tag)) {
            w.rules().fetched(&tag, &hex(dev), since_seq);
        }
    }

    /// `stamp`: add the `fetched` transit stamp (the owner's own session). A delegate's fetch
    /// adds none; its acknowledgement does, since a delegate acknowledges only mail a device of
    /// the person already got from it. So a sender's `fetched` keeps meaning "a device has it".
    fn fetch(
        &self,
        mailbox: &str,
        since_seq: u64,
        ack: &[String],
        stamp: bool,
        reader: Option<&str>,
    ) -> std::result::Result<MailboxFrame, &'static str> {
        let signer: Option<&dyn veasna_mailbox::StampSigner> = if stamp { Some(&self.signer) } else { None };
        let now = now_ms();
        let mut store = self.lock();
        if !stamp && !ack.is_empty() {
            // A delegate acknowledges what the person's device already got from it.
            store.stamp_fetched(mailbox, ack, &self.signer, now);
        }
        let (mail, next) = store
            .fetch(mailbox, since_seq, proto::MAX_FETCH, ack, signer, now)
            .map_err(|_| "not a registered mailbox")?;
        self.counters
            .fetched
            .fetch_add(mail.len() as u64, std::sync::atomic::Ordering::Relaxed);
        let items = mail
            .into_iter()
            .map(|m| MailItem {
                seq: m.seq,
                envelope: m.envelope,
                stamps: m.stamps,
            })
            .collect::<Vec<_>>();
        if let (Some(t), Some(reader)) = (&self.trace, reader) {
            t.mail("acked", ack.iter().map(String::as_str), reader);
            let ids = items.iter().filter_map(|i| i.envelope.get("id")?.as_str());
            t.mail("fetch", ids, reader);
        }
        Ok(MailboxFrame::Mail {
            mailbox: mailbox.trim().to_lowercase(),
            items,
            next_seq: next,
        })
    }
}

/// What relay admins see and do (PROTOCOL.md `admin`). Each change is saved at once.
impl MailboxService {
    pub fn totals(&self) -> veasna_mailbox::admin::MailboxTotals {
        self.lock().totals()
    }

    pub fn usage(&self) -> Vec<veasna_mailbox::admin::MailboxUsage> {
        self.lock().usage()
    }

    /// Deletes a mailbox's mail: (envelopes, bytes).
    /// Checks delegations shown by `shown_by` (the session's endpoint) and returns one result
    /// each; the mailboxes taken go into `delegated`.
    fn delegate(
        &self,
        items: Vec<veasna_mailbox::delegate::Delegation>,
        shown_by: &[u8; 32],
        delegated: &mut HashSet<String>,
        (helped, session): (&mut HashSet<(String, String)>, u64),
    ) -> Vec<veasna_mailbox::delegate::DelegateResult> {
        use veasna_mailbox::delegate::{
            DelegateRefusal, DelegateResult, MAX_PER_FRAME, MAX_PER_SESSION, check_token,
        };
        let now = now_ms();
        let relay_id = veasna_mailbox::StampSigner::holder_public(&self.signer);
        let mut out = Vec::new();
        for d in items.into_iter().take(MAX_PER_FRAME) {
            let r = check_token(&d, &relay_id, shown_by, now).and_then(|tag| {
                if self.lock().may_delegate(&tag, &d.device, d.issued_ms, now) {
                    Ok(tag)
                } else {
                    Err(DelegateRefusal::NotRegistered)
                }
            });
            out.push(match r {
                Ok(tag) if delegated.len() < MAX_PER_SESSION || delegated.contains(&tag) => {
                    delegated.insert(tag.clone());
                    if let Some(w) = self.wake.as_ref().filter(|_| helped.len() < MAX_HELPED) {
                        let device = d.device.trim().to_lowercase();
                        w.rules().helped(&tag, &device, session);
                        helped.insert((tag.clone(), device));
                    }
                    DelegateResult {
                        mailbox: tag,
                        ok: true,
                        reason: String::new(),
                    }
                }
                Ok(tag) => DelegateResult {
                    mailbox: tag,
                    ok: false,
                    reason: "full".into(),
                },
                Err(e) => {
                    self.counters.note_refusal(&format!("delegate_{}", e.as_str()));
                    DelegateResult {
                        mailbox: d.mailbox.trim().to_lowercase(),
                        ok: false,
                        reason: e.as_str().into(),
                    }
                }
            });
        }
        out
    }

    /// Takes settings documents that devices signed, handed over by any session: one result each.
    fn signed_settings(
        &self,
        items: &[veasna_mailbox::settings::SignedSettings],
        sender: &str,
        ip: Option<std::net::IpAddr>,
    ) -> Vec<veasna_mailbox::settings::SettingsResult> {
        use veasna_mailbox::settings::{SettingsResult, check};
        let now = now_ms();
        let relay_id = veasna_mailbox::StampSigner::holder_public(&self.signer);
        let one = |item| {
            let s = check(item, &relay_id, now).map_err(|e| (e, 0))?;
            let r = self.take_settings(&s, now);
            let held = self.lock().settings_at(&s.tag, &s.device);
            r.map(|()| held).map_err(|e| (e, held))
        };
        let mut out = Vec::new();
        for item in items {
            let (result, at_ms) = match one(item) {
                Ok(at) => ("ok", at),
                Err((e, at)) => {
                    self.counters.note_refusal(&format!("settings_{}", e.as_str()));
                    if e.is_abuse() {
                        self.strike(sender, ip, 1, now);
                    }
                    (e.as_str(), at)
                }
            };
            out.push(SettingsResult {
                result: result.into(),
                now_ms: now,
                at_ms,
            });
        }
        out
    }

    fn take_settings(
        &self,
        s: &veasna_mailbox::settings::Checked,
        now: i64,
    ) -> std::result::Result<(), veasna_mailbox::settings::SettingsRefusal> {
        use veasna_mailbox::{settings, wake::WakeSet};
        if !self
            .beats()
            .allow(&format!("settings:{}", s.tag), settings::PER_MINUTE, now)
        {
            return Err(settings::SettingsRefusal::Busy);
        }
        let new_wake = self.lock().take_settings(s, now)?;
        if !s.removed.is_empty() {
            self.removals.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            for d in &s.removed {
                if let Some(w) = &self.wake {
                    w.set(
                        d,
                        WakeSet {
                            mailbox: s.tag.clone(),
                            ..WakeSet::default()
                        },
                    );
                }
            }
        }
        let Some(ask) = s.doc.wake.as_ref().filter(|_| new_wake) else {
            return Ok(());
        };
        let ask = WakeSet {
            mailbox: s.tag.clone(),
            gateway: ask.gateway.clone(),
            code: ask.code.clone(),
            passes: ask.passes.clone(),
        };
        let off = ask.code.trim().is_empty();
        let on = self
            .wake
            .as_ref()
            .is_some_and(|w| w.set(&s.device, ask)["on"] == true);
        if on || off {
            Ok(())
        } else {
            Err(settings::SettingsRefusal::Wake)
        }
    }

    /// The mailboxes among `items` that have mail after their `since_seq`.
    fn ready(&self, items: &[veasna_mailbox::delegate::WatchItem]) -> Vec<String> {
        let s = self.lock();
        items
            .iter()
            .filter(|i| s.last_seq(&i.mailbox) > i.since_seq)
            .map(|i| i.mailbox.trim().to_lowercase())
            .collect()
    }

    pub fn admin_clear(&self, tag: &str) -> (usize, usize) {
        let r = self.lock().clear_mailbox(tag);
        self.save();
        r
    }

    /// Drops a registration with its mail: (dropped, envelopes, bytes).
    pub fn admin_drop(&self, tag: &str) -> (bool, usize, usize) {
        let (gone, n, bytes) = {
            let mut s = self.lock();
            let (n, bytes) = s.clear_mailbox(tag);
            (s.drop_mailbox(tag), n, bytes)
        };
        self.save();
        (gone, n, bytes)
    }

    /// Blocks an account root (drops its mailbox). False: not a key.
    pub fn admin_block_root(&self, root: &str) -> bool {
        let ok = self.lock().block_root(root);
        self.save();
        ok
    }

    pub fn admin_unblock_root(&self, root: &str) -> bool {
        let ok = self.lock().unblock_root(root);
        self.save();
        ok
    }

    pub fn blocked_roots(&self) -> Vec<String> {
        self.lock().blocked_roots()
    }

    /// Drops expired mail and lapsed registrations now: (mailboxes, envelopes) dropped.
    pub fn admin_prune(&self) -> (usize, usize) {
        let before = self.counts();
        self.prune_and_save();
        let after = self.counts();
        (before.0.saturating_sub(after.0), before.1.saturating_sub(after.1))
    }
}

impl MailboxService {
    /// Answers an intro frame for `mailbox`, which this session registered.
    fn intro(&self, f: MailboxFrame) -> serde_json::Value {
        let now = now_ms();
        let mut s = self.lock();
        let out = match f {
            MailboxFrame::IntroTicket { mailbox, h } => match s.issue_ticket(&mailbox, &h, &self.signer, now)
            {
                Ok(ticket) => Ok(MailboxFrame::IntroTicketOk {
                    ticket,
                    open: s.open_tickets(&mailbox, now),
                }),
                Err(Refusal::IntroLimit) => Err((
                    "intro_limit",
                    "intros are waiting with 3 people: wait for an answer or a week",
                )),
                Err(_) => Err(("refused", "not a registered mailbox or a bad hash")),
            },
            MailboxFrame::IntroOpen { mailbox } => Ok(MailboxFrame::IntroOpenList {
                open: s.open_tickets(&mailbox, now),
            }),
            MailboxFrame::IntroRelease { mailbox, releases } => {
                s.release_tickets(&mailbox, &releases, now);
                Ok(MailboxFrame::IntroOpenList {
                    open: s.open_tickets(&mailbox, now),
                })
            }
            MailboxFrame::IntroDone { mailbox, keys } => Ok(MailboxFrame::IntroDoneOk {
                cleared: s.intro_done(&mailbox, &keys),
            }),
            _ => Err(("unexpected", "not an intro frame")),
        };
        match out {
            Ok(f) => serde_json::to_value(f).unwrap_or_default(),
            Err((c, m)) => err(c, m),
        }
    }
}

fn err(code: &str, message: &str) -> serde_json::Value {
    serde_json::to_value(Frame::Error {
        code: code.into(),
        message: message.into(),
    })
    .unwrap_or_default()
}

/// What a session works with.
/// Default retry delay advertised in `busy` redirect error frames (ms).
const BUSY_RETRY_MS: u64 = 5_000;
/// Maximum number of alternative signed relay URLs included in a `busy` redirect frame.
const MAX_REDIRECT_URLS: usize = 4;

fn pressure_load_code(level: crate::guardrails::PressureLevel) -> u8 {
    match level {
        crate::guardrails::PressureLevel::Normal => 0,
        crate::guardrails::PressureLevel::Elevated => 1,
        crate::guardrails::PressureLevel::Critical => 2,
    }
}

/// Builds the list of alternative relay URLs for `busy` redirects strictly from the configured
/// signed relay list (`reputation.relays`) cross-referenced with configured peer URLs
/// (`reputation.peers` / `presence.peers`), excluding this relay. Never accepts free text.
fn signed_redirect_urls(cfg: &EndpointSection, self_id_hex: &str) -> Vec<String> {
    let signed_ids: HashSet<String> = cfg
        .reputation
        .relays
        .iter()
        .map(|id| id.trim().to_lowercase())
        .filter(|id| !id.is_empty() && id != self_id_hex)
        .collect();
    if signed_ids.is_empty() {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in cfg.reputation.peers.iter().chain(cfg.presence.peers.iter()) {
        let Some((id, url)) = entry.split_once('@') else {
            continue;
        };
        let id = id.trim().to_lowercase();
        let url = url.trim();
        if !signed_ids.contains(&id) || peer_relay_url(url).is_none() {
            continue;
        }
        if seen.insert(url.to_string()) {
            out.push(url.to_string());
            if out.len() >= MAX_REDIRECT_URLS {
                break;
            }
        }
    }
    out
}

fn busy_redirect_frame(retry_ms: u64, try_urls: &[String]) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "t": "error",
        "code": "busy",
        "message": "this relay is busy: try another relay",
        "retry_ms": retry_ms,
    });
    if !try_urls.is_empty() {
        obj["try"] = serde_json::json!(try_urls);
    }
    obj
}

/// Minimum idle timeout for Tier 0/1 (listed or registered/delegated) sessions:
/// `2 * PING_SECS + 10 s` (60 s) so one lost mobile ping never cuts a healthy session
/// or triggers a reconnect storm under memory pressure.
const REGISTERED_IDLE_FLOOR_SECS: u64 = PING_SECS * 2 + 10;

#[derive(Debug, Clone, Copy)]
struct IdlePolicy {
    base: Duration,
    adaptive: bool,
    tier0: Duration,
    tier2: Duration,
}

impl IdlePolicy {
    fn from_cfg(cfg: &EndpointSection) -> Self {
        let base = Duration::from_secs(cfg.idle_timeout_secs.max(PING_SECS + 5));
        let tier0 = Duration::from_secs(cfg.tier0_idle_timeout_secs.max(REGISTERED_IDLE_FLOOR_SECS))
            .min(base.max(Duration::from_secs(REGISTERED_IDLE_FLOOR_SECS)));
        let tier2 = Duration::from_secs(cfg.tier2_idle_timeout_secs.max(5)).min(base);
        Self {
            base,
            adaptive: cfg.adaptive_idle_timeouts,
            tier0,
            tier2,
        }
    }

    fn effective(
        &self,
        tier: crate::subsystem_stats::SessionTier,
        pressure: crate::guardrails::PressureLevel,
    ) -> Duration {
        use crate::{guardrails::PressureLevel, subsystem_stats::SessionTier};
        if !self.adaptive {
            return self.base;
        }
        match tier {
            // Registered / listed sessions never tighten below REGISTERED_IDLE_FLOOR_SECS
            // (60 s), even under memory pressure, to prevent reconnect storms.
            SessionTier::Tier0 | SessionTier::Tier1 => self.tier0,
            // Only unregistered Tier 2 sessions tighten aggressively under memory pressure.
            SessionTier::Tier2 => match pressure {
                PressureLevel::Normal => self.tier2,
                PressureLevel::Elevated => Duration::from_secs((self.tier2.as_secs() / 2).max(5)),
                PressureLevel::Critical => Duration::from_secs(5),
            },
        }
    }
}

struct SessionCtx<'a> {
    /// Unique per session (rendezvous sides are bound to it).
    id: u64,
    tier: crate::subsystem_stats::SessionTier,
    mailbox: Option<&'a Arc<MailboxService>>,
    rendezvous: Option<&'a Rendezvous>,
    shake: Option<&'a crate::shake::ShakeHub>,
    reputation: Option<&'a RepService>,
    stickers: Option<&'a crate::stickers::StickerService>,
    admin: Option<&'a crate::admin::AdminService>,
    session_tracker: &'a Arc<crate::subsystem_stats::SessionTracker>,
    guard: &'a Arc<crate::guardrails::MemoryGuard>,
    advertise_load_hint: bool,
    redirect_unregistered_when_busy: bool,
    redirect_urls: &'a [String],
    /// Where the client connected from, when the relay knows (trusted front).
    client_ip: Option<std::net::IpAddr>,
}

/// The device that registered each mailbox of a session.
type OwnDevices = std::collections::HashMap<String, [u8; 32]>;

/// `wake_set` frames a session may send. An app sends one at its start and one when its contacts or its
/// code change; each is compared with all others here.
const MAX_WAKE_SETS: u32 = 20;
const WAKE_SETS_PER: Duration = Duration::from_secs(600);

/// Most devices a session may speak for in `wake_got`.
const MAX_HELPED: usize = 4 * veasna_mailbox::delegate::MAX_PER_SESSION;

/// Answers `wake_got`: what devices got from the delegate that reads for them. `helped`: those whose
/// delegation it showed; others are left out.
fn wake_got(
    mailbox: Option<&MailboxService>,
    helped: &HashSet<(String, String)>,
    v: serde_json::Value,
) -> serde_json::Value {
    use veasna_mailbox::wake::{MAX_GOT, WakeGot};
    let Some((mb, w)) = mailbox.and_then(|m| Some((m, m.wake.as_ref()?))) else {
        return err("forbidden", "no wake-ups here");
    };
    let got = match serde_json::from_value::<WakeGot>(v) {
        Ok(g) if g.items.len() <= MAX_GOT => g,
        _ => return err("invalid", "bad wake_got frame"),
    };
    // Nobody has mail that hasn't come yet.
    let newest = mb.lock().newest_seq();
    let mut taken = 0;
    for i in got.items {
        let key = (i.mailbox.trim().to_lowercase(), i.device.trim().to_lowercase());
        if helped.contains(&key) {
            w.rules().got(&key.0, &key.1, i.seq.min(newest));
            taken += 1;
        }
    }
    serde_json::json!({"t": "wake_got_ok", "taken": taken})
}

/// Answers `wake_set` (wake-ups, `[endpoint.wake]`). `sent`: how many since when, in this session.
fn wake_frame(
    mailbox: Option<&MailboxService>,
    own_dev: &OwnDevices,
    sent: &mut (u32, std::time::Instant),
    v: serde_json::Value,
) -> serde_json::Value {
    if sent.1.elapsed() >= WAKE_SETS_PER {
        *sent = (0, std::time::Instant::now());
    }
    sent.0 += 1;
    if sent.0 > MAX_WAKE_SETS {
        return err("rate_limited", "too many wake_set frames; try again later");
    }
    let Ok(ask) = serde_json::from_value::<veasna_mailbox::wake::WakeSet>(v) else {
        return err("invalid", "bad wake_set frame");
    };
    let dev = own_dev.get(&ask.mailbox.trim().to_lowercase());
    match (mailbox.and_then(|m| m.wake.as_ref()), dev) {
        (Some(w), Some(dev)) => w.set(&hex(dev), ask),
        _ => err("forbidden", "register this mailbox in this session first"),
    }
}

/// Answers one rendezvous frame (a `rdv_wait` waits for the other side, up to its `wait_ms`).
async fn rendezvous_frame(
    r: &Rendezvous,
    ctx: &SessionCtx<'_>,
    sender: &str,
    f: RdvFrame,
) -> serde_json::Value {
    let mut clients = vec![format!("id:{sender}")];
    if let Some(ip) = ctx.client_ip {
        clients.push(format!("ip:{ip}"));
    }
    let out = match f {
        RdvFrame::RdvOpen {} => r.open(ctx.id, &clients),
        RdvFrame::RdvJoin { slot } => r.join(ctx.id, slot, &clients),
        RdvFrame::RdvSend { slot, data } => r.send(ctx.id, slot, data),
        RdvFrame::RdvClose { slot, reason } => r.close(ctx.id, slot, &reason),
        RdvFrame::RdvWait {
            slot,
            wait_ms,
            joined: known,
        } => {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms.min(RDV_MAX_WAIT_MS));
            loop {
                let woke = r.changed.notified();
                tokio::pin!(woke);
                woke.as_mut().enable();
                let f = r.take(ctx.id, slot);
                // Answer at once with messages, a close, or a join the client hasn't seen yet.
                let news = match &f {
                    Ok(RdvFrame::RdvData {
                        items,
                        closed,
                        joined,
                        ..
                    }) => !items.is_empty() || closed.is_some() || (*joined && !known),
                    _ => true,
                };
                if news || tokio::time::Instant::now() >= deadline {
                    break f;
                }
                let _ = tokio::time::timeout_at(deadline, woke).await;
            }
        }
        _ => return err("unexpected", "not a client frame"),
    };
    match out {
        Ok(f) => serde_json::to_value(f).unwrap_or_default(),
        Err(e) => err(e.0, e.1),
    }
}

/// Formats a [`crate::shake::ShakeMatches`] response as the `shake_matches` wire frame.
fn shake_matches_json(m: crate::shake::ShakeMatches) -> serde_json::Value {
    let mut val = serde_json::to_value(m).unwrap_or_default();
    if let Some(obj) = val.as_object_mut() {
        obj.insert("t".into(), serde_json::Value::String("shake_matches".into()));
    }
    val
}

/// Answers one `shake` or `shake_wait` frame (PROTOCOL §9.9).
async fn shake_frame(
    hub: &crate::shake::ShakeHub,
    ctx: &SessionCtx<'_>,
    sender: &str,
    challenge: &[u8; 32],
    v: &serde_json::Value,
) -> serde_json::Value {
    let conn_key = format!("sess:{}", ctx.id);
    match v.get("t").and_then(|t| t.as_str()) {
        Some("shake") => {
            let Ok(req) = serde_json::from_value::<crate::shake::ShakeRequest>(v.clone()) else {
                return err("invalid", "bad shake frame");
            };
            let ip_key = ctx
                .client_ip
                .map(crate::shake::ip_rate_key)
                .unwrap_or_else(|| "unknown".into());
            match hub.shake(sender, challenge, &conn_key, &ip_key, req, now_ms()) {
                Ok(m) => shake_matches_json(m),
                Err(e) => err(e.0, e.1),
            }
        }
        Some("shake_wait") => {
            let wait_ms = v
                .get("wait_ms")
                .and_then(|w| w.as_u64())
                .unwrap_or(crate::shake::SHAKE_WINDOW_MS as u64);
            match hub.shake_wait(sender, &conn_key, wait_ms, now_ms).await {
                Ok(m) => shake_matches_json(m),
                Err(e) => err(e.0, e.1),
            }
        }
        _ => err("unknown", "unknown frame"),
    }
}

async fn serve_session(
    conn: &iroh::endpoint::Connection,
    idle_policy: IdlePolicy,
    ctx: &SessionCtx<'_>,
) -> Result<()> {
    let mailbox = ctx.mailbox;
    let open_idle = idle_policy.effective(ctx.tier, ctx.guard.pressure());
    let (mut send, mut recv) = tokio::time::timeout(open_idle, conn.accept_bi())
        .await
        .context("no stream")??;
    let sender = hex(conn.remote_id().as_bytes());
    // Random per session; a registration signature is bound to it and to this relay.
    let challenge: [u8; 32] = SecretKey::generate().to_bytes();
    let mut version = 1u32;
    // This device said in its `hello` that it takes part in the trace.
    let mut traced = false;
    let mut own: HashSet<String> = HashSet::new();
    // The device that registered each of `own` (presence announces it).
    let mut own_dev = OwnDevices::new();
    let mut wake_sets = (0, std::time::Instant::now());
    let mut removals_seen = 0;
    let mut announced = false;
    // `delegate`: mailboxes another device let this endpoint watch (fetch, wait, ack only).
    let mut delegated: HashSet<String> = HashSet::new();
    // The devices that let it, by mailbox (`wake_got`).
    let mut helped: HashSet<(String, String)> = HashSet::new();
    let endpoint_id: [u8; 32] = *conn.remote_id().as_bytes();
    let mut rs = RepSession {
        peer: sender.clone(),
        ip: ctx.client_ip,
        challenge,
        ..Default::default()
    };
    // Reputation level of the identities registered in this session (sets the relay file size).
    let mut level: Option<u8> = None;
    // People whose mailbox this session registered: they may publish sticker packs.
    let mut sticker_roots: Vec<[u8; 32]> = Vec::new();
    loop {
        let max = if version >= proto::MAILBOX_VERSION {
            match level.and_then(veasna_mailbox::reputation::Level::from_u8) {
                Some(l) if l > veasna_mailbox::reputation::Level::New => {
                    proto::MAX_FRAME_V2.max(veasna_mailbox::envelope_bytes_for(l) + 64 * 1024)
                }
                _ => proto::MAX_FRAME_V2,
            }
        } else {
            MAX_FRAME
        };
        let effective_tier = if ctx.tier == crate::subsystem_stats::SessionTier::Tier0 {
            crate::subsystem_stats::SessionTier::Tier0
        } else if !own.is_empty() || !delegated.is_empty() {
            crate::subsystem_stats::SessionTier::Tier1
        } else {
            crate::subsystem_stats::SessionTier::Tier2
        };
        let read_idle = idle_policy.effective(effective_tier, ctx.guard.pressure());
        let v = match tokio::time::timeout(read_idle, read_value_max(&mut recv, max)).await {
            Err(_) => bail!("idle"),
            Ok(r) => match r? {
                Some(v) => v,
                None => return Ok(()),
            },
        };
        // A device its person removed has no session here any more.
        if let Some(mb) = mailbox.filter(|_| !own_dev.is_empty()) {
            let n = mb.removals.load(std::sync::atomic::Ordering::Relaxed);
            if n != std::mem::replace(&mut removals_seen, n) {
                let gone = |(m, d): (&String, &[u8; 32])| mb.lock().is_removed(m, &hex(d));
                if own_dev.iter().any(gone) {
                    bail!("this device was removed by its owner");
                }
            }
        }
        // Presence (nokor #22): a session that announced is alive while it talks.
        if announced && let Some(mb) = mailbox {
            let now = now_ms();
            mb.presence().touch(ctx.id, now);
            // "Last seen" (nokor #155): written at most once a minute per mailbox.
            for m in own_dev.keys() {
                mb.lock().note_online(m, now);
            }
        }
        let reply: serde_json::Value = match serde_json::from_value::<Frame>(v.clone()) {
            Ok(Frame::Hello { v: asked, trace }) => {
                // Phase 1.10: never refuse an already-registered or Tier 0 session; only new
                // unregistered sessions get `busy` + signed-list redirect under Critical pressure.
                let is_registered = ctx.tier == crate::subsystem_stats::SessionTier::Tier0
                    || !own.is_empty()
                    || !delegated.is_empty();
                let pressure = ctx.guard.pressure();
                if ctx.redirect_unregistered_when_busy
                    && !is_registered
                    && pressure == crate::guardrails::PressureLevel::Critical
                {
                    busy_redirect_frame(BUSY_RETRY_MS, ctx.redirect_urls)
                } else {
                    traced = trace;
                    let top = top_version(mailbox.is_some(), ctx.rendezvous.is_some(), ctx.shake.is_some())
                        .min(VERSION);
                    version = asked.clamp(1, top);
                    let mut f = features(
                        mailbox.is_some() && version >= proto::MAILBOX_VERSION,
                        mailbox.is_some_and(|m| m.assist),
                        ctx.rendezvous.is_some() && version >= RENDEZVOUS_VERSION,
                    );
                    if ctx.reputation.is_some() && version >= proto::MAILBOX_VERSION {
                        f.push("reputation".into());
                    }
                    if mailbox.is_some_and(|m| m.mesh.is_some()) && version >= proto::MAILBOX_VERSION {
                        f.push("presence_mesh".into());
                    }
                    if ctx.stickers.is_some() && version >= proto::MAILBOX_VERSION {
                        f.push("stickers".into());
                    }
                    if ctx.shake.is_some() && version >= proto::MAILBOX_VERSION {
                        f.push("shake".into());
                    }
                    if mailbox.is_some_and(|m| m.wake.is_some()) && version >= proto::MAILBOX_VERSION {
                        f.push(veasna_mailbox::wake::FEATURE.into());
                        f.push(veasna_mailbox::wake::GOT_FEATURE.into());
                    }
                    serde_json::to_value(Frame::Welcome {
                        v: version,
                        features: f,
                        ping_secs: PING_SECS,
                        idle_secs: idle_policy
                            .effective(effective_tier, crate::guardrails::PressureLevel::Normal)
                            .as_secs(),
                        challenge: (version >= proto::MAILBOX_VERSION).then(|| hex(&challenge)),
                        load: ctx.advertise_load_hint.then(|| pressure_load_code(pressure)),
                    })?
                }
            }
            Ok(Frame::Ping { n }) => serde_json::to_value(Frame::Pong { n })?,
            Ok(_) => err("unexpected", "not a client frame"),
            // Relay admin (PROTOCOL.md `admin`): any version; the caller's endpoint key is checked.
            Err(_) if ctx.admin.is_some() && veasna_mailbox::admin::is_admin_frame(&v) => ctx
                .admin
                .unwrap_or_else(|| unreachable!())
                .handle(&v, &sender, ctx.client_ip),
            Err(_)
                if ctx.reputation.is_some()
                    && version >= proto::MAILBOX_VERSION
                    && RepService::parse(&v).is_some() =>
            {
                let f = RepService::parse(&v).unwrap_or_else(|| unreachable!());
                ctx.reputation
                    .unwrap_or_else(|| unreachable!())
                    .handle(f, &mut rs)
            }
            Err(_)
                if ctx.stickers.is_some()
                    && version >= proto::MAILBOX_VERSION
                    && crate::stickers::StickerFrame::parse(&v).is_some() =>
            {
                if ctx.guard.should_shed(crate::guardrails::ShedFeature::Stickers) {
                    err("overloaded", "relay busy")
                } else {
                    let f = crate::stickers::StickerFrame::parse(&v).unwrap_or_else(|| unreachable!());
                    ctx.stickers
                        .unwrap_or_else(|| unreachable!())
                        .handle(f, &sticker_roots)
                }
            }
            Err(_)
                if ctx.shake.is_some()
                    && version >= proto::MAILBOX_VERSION
                    && matches!(v.get("t").and_then(|t| t.as_str()), Some("shake" | "shake_wait")) =>
            {
                if ctx.guard.should_shed(crate::guardrails::ShedFeature::Shake) {
                    err("overloaded", "relay busy")
                } else {
                    shake_frame(
                        ctx.shake.unwrap_or_else(|| unreachable!()),
                        ctx,
                        &sender,
                        &challenge,
                        &v,
                    )
                    .await
                }
            }
            Err(_)
                if mailbox.is_some_and(|m| m.wake.is_some())
                    && version >= proto::MAILBOX_VERSION
                    && v.get("t").and_then(|t| t.as_str()) == Some("wake_set") =>
            {
                wake_frame(mailbox.map(|m| &**m), &own_dev, &mut wake_sets, v)
            }
            Err(_)
                if mailbox.is_some_and(|m| m.wake.is_some())
                    && version >= proto::MAILBOX_VERSION
                    && v.get("t").and_then(|t| t.as_str()) == Some("wake_got") =>
            {
                wake_got(mailbox.map(|m| &**m), &helped, v)
            }
            Err(_)
                if ctx.rendezvous.is_some()
                    && version >= RENDEZVOUS_VERSION
                    && v.get("t")
                        .and_then(|t| t.as_str())
                        .is_some_and(|t| t.starts_with("rdv_")) =>
            {
                match serde_json::from_value::<RdvFrame>(v.clone()) {
                    Ok(f) => {
                        rendezvous_frame(ctx.rendezvous.unwrap_or_else(|| unreachable!()), ctx, &sender, f)
                            .await
                    }
                    Err(_) => err("invalid", "bad rendezvous frame"),
                }
            }
            Err(_) => match (
                mailbox,
                version >= proto::MAILBOX_VERSION,
                serde_json::from_value::<MailboxFrame>(v.clone()),
            ) {
                (Some(mb), true, Ok(f)) => match f {
                    MailboxFrame::Register {
                        cert,
                        sig,
                        passes,
                        visitor,
                        pq_key,
                        pq_sig,
                        visibility,
                        revoke_delegates,
                    } => match mb.register(
                        &cert,
                        &sig,
                        &pq_key,
                        &pq_sig,
                        passes.as_deref(),
                        visitor,
                        &challenge,
                    ) {
                        Ok(r) => {
                            if let MailboxFrame::Registered { mailbox, root, .. } = &r {
                                own.insert(mailbox.clone());
                                if revoke_delegates {
                                    mb.lock().revoke_delegations(mailbox, now_ms());
                                }
                                if !visibility.trim().is_empty() {
                                    mb.lock().set_visibility(
                                        mailbox,
                                        veasna_mailbox::status::Visibility::parse(&visibility),
                                    );
                                }
                                if let Some(c) = mhex::decode(&cert)
                                    .and_then(|raw| veasna_mailbox::verify_device_cert(&raw, now_ms()))
                                {
                                    own_dev.insert(mailbox.clone(), c.device_sign_pub);
                                    if let Some(w) = &mb.wake {
                                        w.rules().online(mailbox, &hex(&c.device_sign_pub), ctx.id);
                                    }
                                    if !sticker_roots.contains(&c.root_pub) {
                                        sticker_roots.push(c.root_pub);
                                    }
                                }
                                if let (Some(rp), Some(root)) =
                                    (ctx.reputation, mhex::decode_array::<32>(root))
                                {
                                    let l = rp.on_register(&root);
                                    mb.set_level(mailbox, l);
                                    // Badge holders' mailboxes hold more (storage only: the
                                    // per-hour limits stay). The badge is the owner-signed
                                    // certificate the ledger checked, newest one deciding, so
                                    // a badge taken back takes the larger quota back too.
                                    mb.lock().set_badge(mailbox, rp.has_badge(&root));
                                    level = Some(level.map_or(l, |x| x.max(l)));
                                    let device = mhex::decode(&cert)
                                        .and_then(|raw| veasna_mailbox::verify_device_cert(&raw, now_ms()))
                                        .map(|c| c.device_sign_pub);
                                    if let Some(d) = device {
                                        rs.own.retain(|(r, _)| *r != root);
                                        rs.own.push((root, d));
                                    }
                                }
                            }
                            serde_json::to_value(r)?
                        }
                        Err(m) => err("refused", m),
                    },
                    MailboxFrame::Put {
                        envelopes,
                        passes,
                        intros,
                    } => {
                        mb.save_new_mailboxes(&envelopes).await;
                        let est_bytes: usize = envelopes.len().saturating_mul(1024);
                        if let Some(_permit) = ctx.guard.try_reserve_inflight(est_bytes) {
                            let mut items = mb.put(envelopes, passes, intros, &sender, level, traced);
                            mb.flush_accepted(&mut items).await;
                            serde_json::to_value(MailboxFrame::PutResult { items })?
                        } else {
                            err("overloaded", "relay busy")
                        }
                    }
                    f @ (MailboxFrame::IntroTicket { .. }
                    | MailboxFrame::IntroOpen { .. }
                    | MailboxFrame::IntroRelease { .. }
                    | MailboxFrame::IntroDone { .. }) => {
                        let m = match &f {
                            MailboxFrame::IntroTicket { mailbox, .. }
                            | MailboxFrame::IntroOpen { mailbox }
                            | MailboxFrame::IntroRelease { mailbox, .. }
                            | MailboxFrame::IntroDone { mailbox, .. } => mailbox.trim().to_lowercase(),
                            _ => String::new(),
                        };
                        if own.contains(&m) {
                            mb.intro(f)
                        } else {
                            err("forbidden", "register this mailbox in this session first")
                        }
                    }
                    MailboxFrame::Fetch {
                        mailbox: m,
                        since_seq,
                        ack,
                    } if own.contains(&m.trim().to_lowercase())
                        || delegated.contains(&m.trim().to_lowercase()) =>
                    {
                        mb.note_fetched(&own_dev, &m, since_seq);
                        match mb.fetch(
                            &m,
                            since_seq,
                            &ack,
                            own.contains(&m.trim().to_lowercase()),
                            traced.then_some(&sender),
                        ) {
                            Ok(f) => serde_json::to_value(f)?,
                            Err(e) => err("refused", e),
                        }
                    }
                    MailboxFrame::Wait {
                        mailbox: m,
                        since_seq,
                        wait_ms,
                    } if own.contains(&m.trim().to_lowercase())
                        || delegated.contains(&m.trim().to_lowercase()) =>
                    {
                        mb.note_fetched(&own_dev, &m, since_seq);
                        let stamp = own.contains(&m.trim().to_lowercase());
                        let deadline = tokio::time::Instant::now()
                            + Duration::from_millis(wait_ms.min(proto::MAX_WAIT_MS));
                        loop {
                            let woke = mb.new_mail.notified();
                            tokio::pin!(woke);
                            woke.as_mut().enable();
                            let f = match mb.fetch(&m, since_seq, &[], stamp, traced.then_some(&sender)) {
                                Ok(f) => f,
                                Err(e) => break err("refused", e),
                            };
                            let has = matches!(&f, MailboxFrame::Mail { items, .. } if !items.is_empty());
                            if has || tokio::time::Instant::now() >= deadline {
                                break serde_json::to_value(f)?;
                            }
                            let _ = tokio::time::timeout_at(deadline, woke).await;
                        }
                    }
                    MailboxFrame::Fetch { .. } | MailboxFrame::Wait { .. } => {
                        err("forbidden", "register this mailbox in this session first")
                    }
                    MailboxFrame::Delegate { delegations } => {
                        // Flood protection as for beats: a blocked sender gets `blocked`, and each
                        // refused delegation is a strike.
                        let now = now_ms();
                        if mb.flood_blocked(&sender, ctx.client_ip, now) {
                            err("blocked", "too many refused frames; try again later")
                        } else {
                            let results =
                                mb.delegate(delegations, &endpoint_id, &mut delegated, (&mut helped, ctx.id));
                            let refused = results.iter().filter(|r| !r.ok).count() as u32;
                            if refused > 0 {
                                mb.strike(&sender, ctx.client_ip, refused, now);
                            }
                            {
                                let (status_per_minute, lookups_per_minute) = mb.limits_with(&delegated);
                                serde_json::to_value(MailboxFrame::Delegated {
                                    results,
                                    status_per_minute,
                                    lookups_per_minute,
                                })?
                            }
                        }
                    }
                    MailboxFrame::SettingsPut { items } => {
                        if mb.flood_blocked(&sender, ctx.client_ip, now_ms()) {
                            err("blocked", "too many refused frames; try again later")
                        } else if items.len() > veasna_mailbox::settings::MAX_PER_FRAME {
                            err("invalid", "at most 8 documents a frame")
                        } else {
                            let results = mb.signed_settings(&items, &sender, ctx.client_ip);
                            serde_json::to_value(MailboxFrame::SettingsOk { results })?
                        }
                    }
                    MailboxFrame::Watch { items, wait_ms } => {
                        let items: Vec<_> = items
                            .into_iter()
                            .take(veasna_mailbox::delegate::MAX_WATCH)
                            .map(|mut i| {
                                i.mailbox = i.mailbox.trim().to_lowercase();
                                i
                            })
                            .collect();
                        if items
                            .iter()
                            .any(|i| !own.contains(&i.mailbox) && !delegated.contains(&i.mailbox))
                        {
                            err(
                                "forbidden",
                                "register or delegate each mailbox in this session first",
                            )
                        } else {
                            let _watch_guard = ctx.session_tracker.enter_watch();
                            let deadline = tokio::time::Instant::now()
                                + Duration::from_millis(wait_ms.min(proto::MAX_WAIT_MS));
                            loop {
                                let woke = mb.new_mail.notified();
                                tokio::pin!(woke);
                                woke.as_mut().enable();
                                let ready = mb.ready(&items);
                                if !ready.is_empty() || tokio::time::Instant::now() >= deadline {
                                    if let Some(t) = mb.trace.as_ref().filter(|_| traced && !ready.is_empty())
                                    {
                                        t.watch_wake(&sender, ready.len());
                                    }
                                    break serde_json::to_value(MailboxFrame::Ready { mailboxes: ready })?;
                                }
                                let _ = tokio::time::timeout_at(deadline, woke).await;
                            }
                        }
                    }
                    MailboxFrame::Announce {
                        mailbox: m,
                        caps,
                        hidden,
                        home,
                    } => {
                        let m = m.trim().to_lowercase();
                        match own_dev.get(&m) {
                            Some(dev) => {
                                let now = now_ms();
                                if hidden {
                                    mb.presence().withdraw(&m, dev);
                                } else {
                                    mb.presence()
                                        .announce(&m, dev, &endpoint_id, &caps, &home, ctx.id, now);
                                    if let Some(mesh) = &mb.mesh {
                                        mesh.invalidate(&m);
                                    }
                                    announced = true;
                                }
                                serde_json::to_value(MailboxFrame::Announced {
                                    mailbox: m,
                                    online: !hidden,
                                    ttl_ms: veasna_mailbox::presence::PRESENCE_TTL_MS,
                                })?
                            }
                            None => err("forbidden", "register this mailbox in this session first"),
                        }
                    }
                    MailboxFrame::Lookup {
                        mailbox: m,
                        at_ms,
                        pass_pub,
                        sig,
                        hops,
                    } => {
                        let is_own = own.contains(&m.trim().to_lowercase());
                        let local = mb.lookup(
                            &m,
                            at_ms,
                            &pass_pub,
                            &sig,
                            is_own,
                            &sender,
                            &delegated,
                            ctx.client_ip,
                        );
                        if hops == 0 && !is_own {
                            mb.lookup_mesh(local, &m, at_ms, &pass_pub, &sig).await
                        } else {
                            if hops > 0 {
                                tracing::debug!(mailbox = %&m[..8.min(m.len())], from = %&sender[..8.min(sender.len())], "presence lookup from a peer relay");
                            }
                            local
                        }
                    }
                    MailboxFrame::Beat { beat } => mb.take_beats(&[beat], "", &sender, ctx.client_ip),
                    MailboxFrame::Beats { items } => {
                        // A forwarder passing several devices' beats on: they are recorded as
                        // reachable through it, not through this relay.
                        let via = sender.clone();
                        mb.take_beats(&items, &via, &sender, ctx.client_ip)
                    }
                    MailboxFrame::Status { items, hops } => {
                        mb.status(items, hops, &own, &delegated, &sender, ctx.client_ip)
                            .await
                    }
                    MailboxFrame::Stamps { ids } => {
                        let stamps = mb.lock().stamps(&ids);
                        serde_json::to_value(MailboxFrame::StampList { stamps })?
                    }
                    _ => err("unexpected", "not a client frame"),
                },
                _ => err(
                    "unknown",
                    &format!(
                        "unknown frame {}",
                        v.get("t").and_then(|t| t.as_str()).unwrap_or("?")
                    ),
                ),
            },
        };
        // A mail answer may carry one envelope as large as the largest a sender may leave.
        let reply_max = max
            .max(proto::MAX_FRAME_V2)
            .max(veasna_mailbox::envelope_bytes_for(veasna_mailbox::reputation::Level::Honoured) + 64 * 1024);
        write_json(&mut send, &reply, reply_max).await?;
    }
}

/// Client side of a session (keep-alive, and on version 2 the mailbox), for apps and tests.
pub struct KeepAlive {
    pub conn: iroh::endpoint::Connection,
    send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
    pub welcome: Frame,
    n: u64,
    max: usize,
}

impl KeepAlive {
    /// Opens a version-1 (keep-alive only) session on an established connection (ALPN [`ALPN`]).
    pub async fn open(conn: iroh::endpoint::Connection) -> Result<Self> {
        Self::open_v(conn, 1).await
    }

    /// Opens a session asking for version `v`; `welcome` says which one the relay picked.
    pub async fn open_v(conn: iroh::endpoint::Connection, v: u32) -> Result<Self> {
        Self::open_hello(conn, Frame::Hello { v, trace: false }).await
    }

    /// Opens a session with this `hello`.
    pub async fn open_hello(conn: iroh::endpoint::Connection, hello: Frame) -> Result<Self> {
        let (mut send, mut recv) = conn.open_bi().await?;
        write_frame(&mut send, &hello).await?;
        let welcome = read_frame(&mut recv)
            .await?
            .ok_or_else(|| anyhow!("closed before welcome"))?;
        let Frame::Welcome { v: agreed, .. } = &welcome else {
            bail!("expected welcome, got {welcome:?}");
        };
        let max = if *agreed >= proto::MAILBOX_VERSION {
            proto::MAX_FRAME_V2
        } else {
            MAX_FRAME
        };
        Ok(Self {
            conn,
            send,
            recv,
            welcome,
            n: 0,
            max,
        })
    }

    /// The registration challenge of a version-2 session.
    pub fn challenge(&self) -> Option<[u8; 32]> {
        match &self.welcome {
            Frame::Welcome {
                challenge: Some(c), ..
            } => mhex::decode_array::<32>(c),
            _ => None,
        }
    }

    /// One ping; returns the round trip.
    pub async fn ping(&mut self) -> Result<Duration> {
        self.n += 1;
        let t0 = std::time::Instant::now();
        write_frame(&mut self.send, &Frame::Ping { n: self.n }).await?;
        match read_frame(&mut self.recv).await? {
            Some(Frame::Pong { n }) if n == self.n => Ok(t0.elapsed()),
            other => Err(anyhow!("expected pong {}, got {other:?}", self.n)),
        }
    }

    /// Sends a raw frame and reads the answer (to probe for features).
    pub async fn request(&mut self, v: &serde_json::Value) -> Result<serde_json::Value> {
        write_json(&mut self.send, v, self.max).await?;
        read_value_max(&mut self.recv, self.max)
            .await?
            .ok_or_else(|| anyhow!("closed"))
    }

    /// Sends a mailbox frame and reads the answer (an `error` frame becomes an error).
    pub async fn mailbox(&mut self, f: &MailboxFrame) -> Result<MailboxFrame> {
        let v = self.request(&serde_json::to_value(f)?).await?;
        if v.get("t").and_then(|t| t.as_str()) == Some("error") {
            bail!(
                "{}: {}",
                v["code"].as_str().unwrap_or("?"),
                v["message"].as_str().unwrap_or("")
            );
        }
        Ok(serde_json::from_value(v)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{guardrails::PressureLevel, subsystem_stats::SessionTier};

    #[test]
    fn limits_grow_only_with_mailboxes_in_real_use_and_end() {
        use veasna_mailbox::{cert::sign_device_cert, verify_device_cert};
        const DAY: i64 = 24 * 3_600_000;
        let dir = tempfile::tempdir().unwrap();
        let cfg = crate::config::MailboxSection {
            state_file: dir.path().join("mailbox.json"),
            ..Default::default()
        };
        let mb = MailboxService::open(&cfg, &SecretKey::generate()).unwrap();
        let now = now_ms();
        // Registers a mailbox `since`, last used `seen`.
        let mailbox = |n: u16, since: i64, seen: i64| {
            let mut root = [7u8; 32];
            root[..2].copy_from_slice(&n.to_be_bytes());
            let cert = sign_device_cert(&root, &[1; 32], &[2; 32], 1, 0, 0);
            let cert = verify_device_cert(&cert, now).unwrap();
            // Used again after two hours, or it would be dropped as never used.
            for at in [since, seen.min(since + 2 * 3_600_000), seen] {
                mb.lock().register(&cert, None, false, at).unwrap();
            }
            mhex::encode(&veasna_mailbox::mailbox_tag(&cert.root_pub))
        };
        let ip = |n: u8| Some(std::net::IpAddr::from([10, 0, 0, n]));
        let take = |boxes: &HashSet<String>, ep: &str, ip, at: i64| {
            (0..5_000)
                .take_while(|_| mb.allow_extra(&mb.extra.status, boxes, ep, ip, at))
                .count() as u32
        };
        // Made up today, or made up long ago and never used again: they give nothing.
        let mut fake: HashSet<String> = (0..200).map(|n| mailbox(n, now - DAY, now)).collect();
        fake.extend((200..250).map(|n| mailbox(n, now - 20 * DAY, now - 20 * DAY)));
        fake.insert("ab".repeat(32));
        assert_eq!(take(&fake, "a", ip(1), now), 0);
        assert_eq!(mb.limits_with(&fake), (120, 60));
        // One share a minute for each real one, whoever asks.
        let two: HashSet<String> = (300..302).map(|n| mailbox(n, now - 8 * DAY, now)).collect();
        assert_eq!(mb.limits_with(&two), (180, 90));
        assert_eq!(take(&two, "a", ip(1), now), 60);
        assert_eq!(
            take(&two, "b", ip(2), now),
            0,
            "the same mailboxes, another endpoint"
        );
        assert_eq!(take(&two, "a", ip(1), now + 60_000), 60);
        // However many there are, an endpoint and an address have an end.
        let many: HashSet<String> = (400..600).map(|n| mailbox(n, now - 8 * DAY, now)).collect();
        assert_eq!(mb.limits_with(&many), (1_200, 600));
        let at = now + 200_000;
        let got: Vec<u32> = ["c", "d", "e"]
            .iter()
            .map(|ep| take(&many, ep, ip(3), at))
            .collect();
        assert_eq!(got, [1_080, 1_080, 0]);
        // The relay's own settings count; with 0 for each mailbox everybody has the same limits.
        let off = crate::config::DelegateLimits {
            status_per_mailbox: 0,
            lookups_per_mailbox: 0,
            ..Default::default()
        };
        let mb = MailboxService {
            extra: DelegateExtra::new(&off),
            ..mb
        };
        assert_eq!(mb.limits_with(&many), (120, 60));
        assert!(!mb.allow_extra(&mb.extra.status, &many, "f", ip(4), at));
        let v6 = |last: u16| std::net::IpAddr::from([0x2001, 0xdb8, 1, 2, 3, 4, 5, last]);
        assert_eq!(network_of(v6(1)), network_of(v6(2)));
    }

    #[test]
    fn welcome_load_hint_omits_when_none_and_serializes_when_some() {
        let base = Frame::Welcome {
            v: 2,
            features: vec!["mailbox".into()],
            ping_secs: 25,
            idle_secs: 90,
            challenge: None,
            load: None,
        };
        let v = serde_json::to_value(&base).unwrap();
        assert!(v.get("load").is_none());

        let loaded = Frame::Welcome {
            v: 2,
            features: vec!["mailbox".into()],
            ping_secs: 25,
            idle_secs: 90,
            challenge: None,
            load: Some(pressure_load_code(PressureLevel::Elevated)),
        };
        let v = serde_json::to_value(&loaded).unwrap();
        assert_eq!(v["load"], 1);
    }

    #[test]
    fn signed_redirect_urls_only_allows_signed_list_and_excludes_self() {
        let self_id = "aa".repeat(32);
        let peer_ok = "bb".repeat(32);
        let peer_unlisted = "cc".repeat(32);
        let mut cfg = EndpointSection::default();
        cfg.reputation.relays = vec![self_id.clone(), peer_ok.clone()];
        cfg.reputation.peers = vec![
            format!("{self_id}@https://self.example/relay"),
            format!("{peer_ok}@https://n0.example/relay"),
            format!("{peer_unlisted}@https://attacker.example/relay"),
        ];
        cfg.presence.peers = vec![format!("{peer_ok}@https://n0.example/relay")];

        let urls = signed_redirect_urls(&cfg, &self_id);
        assert_eq!(urls, vec!["https://n0.example/relay".to_string()]);
    }

    #[test]
    fn busy_redirect_frame_shape_matches_spec() {
        let f_empty = busy_redirect_frame(5_000, &[]);
        assert_eq!(f_empty["t"], "error");
        assert_eq!(f_empty["code"], "busy");
        assert_eq!(f_empty["retry_ms"], 5_000);
        assert!(f_empty.get("try").is_none());

        let f_try = busy_redirect_frame(5_000, &["https://n0.example/relay".into()]);
        assert_eq!(f_try["try"], serde_json::json!(["https://n0.example/relay"]));
    }

    #[test]
    fn idle_policy_off_uses_flat_base_timeout() {
        let cfg = EndpointSection::default();
        let p = IdlePolicy::from_cfg(&cfg);
        for tier in [SessionTier::Tier0, SessionTier::Tier1, SessionTier::Tier2] {
            for level in [
                PressureLevel::Normal,
                PressureLevel::Elevated,
                PressureLevel::Critical,
            ] {
                assert_eq!(p.effective(tier, level), Duration::from_secs(90));
            }
        }
    }

    #[test]
    fn idle_policy_adaptive_scales_by_tier_and_pressure() {
        let cfg = EndpointSection {
            adaptive_idle_timeouts: true,
            ..Default::default()
        };
        let p = IdlePolicy::from_cfg(&cfg);
        // Registered / listed sessions stay at >= 60 s (2 * ping_secs + 10) at every pressure level.
        for level in [
            PressureLevel::Normal,
            PressureLevel::Elevated,
            PressureLevel::Critical,
        ] {
            assert_eq!(p.effective(SessionTier::Tier0, level), Duration::from_secs(60));
            assert_eq!(p.effective(SessionTier::Tier1, level), Duration::from_secs(60));
        }
        // Only unregistered Tier 2 tightens under pressure.
        assert_eq!(
            p.effective(SessionTier::Tier2, PressureLevel::Normal),
            Duration::from_secs(10)
        );
        assert_eq!(
            p.effective(SessionTier::Tier2, PressureLevel::Elevated),
            Duration::from_secs(5)
        );
        assert_eq!(
            p.effective(SessionTier::Tier2, PressureLevel::Critical),
            Duration::from_secs(5)
        );
    }
}
