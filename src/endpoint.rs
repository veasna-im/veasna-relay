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

use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use iroh::{Endpoint, RelayMap, RelayMode, RelayUrl, SecretKey, endpoint::presets};
use serde::{Deserialize, Serialize};
use tokio::{sync::Semaphore, task::JoinHandle};

use crate::{access::RelayAccess, config::EndpointSection};

/// ALPN of the ImCloud relay protocol, version 1.
pub const ALPN: &[u8] = b"imcloud/relay/1";
/// Protocol version answered in `welcome`.
pub const VERSION: u32 = 1;
/// Largest frame (length prefix not counted).
pub const MAX_FRAME: usize = 16 * 1024;
/// How often clients should ping (seconds); below iroh's 60 s relay inactivity timeout.
pub const PING_SECS: u64 = 25;

/// One frame of the protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Frame {
    /// Client → relay, first frame: the highest version the client speaks.
    Hello {
        v: u32,
    },
    /// Relay → client: the version used, the features on, how often to ping and when an idle
    /// session is closed.
    Welcome {
        v: u32,
        features: Vec<String>,
        ping_secs: u64,
        idle_secs: u64,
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

/// Features this version offers (listed in `welcome` and in the generated caps).
pub fn features() -> Vec<String> {
    vec!["keepalive".into()]
}

/// The JSON served at `/imcloud/v1/caps` when no `caps_json` file is configured.
pub fn caps_json(endpoint_id_hex: &str, relay_url: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "features": features(),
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

/// Reads one frame as JSON (`None` when the peer finished the stream).
pub async fn read_value(recv: &mut iroh::endpoint::RecvStream) -> Result<Option<serde_json::Value>> {
    let mut len = [0u8; 4];
    if recv.read_exact(&mut len).await.is_err() {
        return Ok(None);
    }
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_FRAME {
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
    task: JoinHandle<()>,
}

impl EndpointHandle {
    /// The endpoint id as 64 lowercase hex characters.
    pub fn id_hex(&self) -> String {
        hex(self.endpoint.id().as_bytes())
    }

    pub async fn shutdown(self) {
        self.task.abort();
        self.endpoint.close().await;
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
fn write_private(path: &Path, text: &str) -> Result<()> {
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
fn write_private(path: &Path, text: &str) -> Result<()> {
    std::fs::write(path, text).with_context(|| format!("cannot create {}", path.display()))
}

/// Starts the endpoint. `local_relay` is a URL of this relay the endpoint can reach (loopback);
/// clients reach it through `cfg.public_url`, since a relay forwards by endpoint id whichever
/// URL each side used.
pub async fn spawn(
    cfg: &EndpointSection,
    local_relay: RelayUrl,
    access: Arc<RelayAccess>,
) -> Result<EndpointHandle> {
    let key = load_or_create_key(&cfg.secret_key_file)?;
    access.allow_own(key.public());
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
    let ep = endpoint.clone();
    let idle = Duration::from_secs(cfg.idle_timeout_secs.max(PING_SECS + 5));
    let sessions = Arc::new(Semaphore::new(cfg.max_sessions.max(1)));
    let task = tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let access = access.clone();
            let sessions = sessions.clone();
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
                if let Err(e) = serve_session(&conn, idle).await {
                    tracing::debug!(endpoint = %peer.fmt_short(), "session ended: {e:#}");
                }
                conn.close(0u32.into(), b"bye");
            });
        }
    });
    tracing::info!(endpoint_id = %hex(endpoint.id().as_bytes()), "ImCloud relay endpoint on (imcloud/relay/1)");
    Ok(EndpointHandle {
        endpoint,
        public_url: cfg.public_url.clone().unwrap_or_default(),
        task,
    })
}

async fn serve_session(conn: &iroh::endpoint::Connection, idle: Duration) -> Result<()> {
    let (mut send, mut recv) = tokio::time::timeout(idle, conn.accept_bi())
        .await
        .context("no stream")??;
    loop {
        let v = match tokio::time::timeout(idle, read_value(&mut recv)).await {
            Err(_) => bail!("idle"),
            Ok(r) => match r? {
                Some(v) => v,
                None => return Ok(()),
            },
        };
        let reply = match serde_json::from_value::<Frame>(v.clone()) {
            Ok(Frame::Hello { .. }) => Frame::Welcome {
                v: VERSION,
                features: features(),
                ping_secs: PING_SECS,
                idle_secs: idle.as_secs(),
            },
            Ok(Frame::Ping { n }) => Frame::Pong { n },
            Ok(_) => Frame::Error {
                code: "unexpected".into(),
                message: "not a client frame".into(),
            },
            Err(_) => Frame::Error {
                code: "unknown".into(),
                message: format!(
                    "unknown frame {}",
                    v.get("t").and_then(|t| t.as_str()).unwrap_or("?")
                ),
            },
        };
        write_frame(&mut send, &reply).await?;
    }
}

/// Client side of a keep-alive session, for apps and for tests.
pub struct KeepAlive {
    pub conn: iroh::endpoint::Connection,
    send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
    pub welcome: Frame,
    n: u64,
}

impl KeepAlive {
    /// Opens a session on an established connection (ALPN [`ALPN`]) and says hello.
    pub async fn open(conn: iroh::endpoint::Connection) -> Result<Self> {
        let (mut send, mut recv) = conn.open_bi().await?;
        write_frame(&mut send, &Frame::Hello { v: VERSION }).await?;
        let welcome = read_frame(&mut recv)
            .await?
            .ok_or_else(|| anyhow!("closed before welcome"))?;
        if !matches!(welcome, Frame::Welcome { .. }) {
            bail!("expected welcome, got {welcome:?}");
        }
        Ok(Self {
            conn,
            send,
            recv,
            welcome,
            n: 0,
        })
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
        let body = serde_json::to_vec(v)?;
        self.send.write_all(&(body.len() as u32).to_be_bytes()).await?;
        self.send.write_all(&body).await?;
        read_value(&mut self.recv).await?.ok_or_else(|| anyhow!("closed"))
    }
}
