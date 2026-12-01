//! TOML configuration for `veasna-relay`.
//!
//! Every section is optional; see `config.example.toml` for a documented example.

use std::{
    net::{Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::access::AccessMode;

/// Default plain-HTTP port (relay without TLS, captive-portal probe, ACME HTTP challenge).
pub const DEFAULT_HTTP_PORT: u16 = 80;
/// Default HTTPS port.
pub const DEFAULT_HTTPS_PORT: u16 = 443;
/// Default QUIC address-discovery port (same as iroh's default).
pub const DEFAULT_QUIC_PORT: u16 = 7842;
/// Port used by `--dev`.
pub const DEV_HTTP_PORT: u16 = 3340;
/// Default per-connection receive rate limit: 2 MiB/s.
pub const DEFAULT_RX_BYTES_PER_SECOND: u32 = 2 * 1024 * 1024;
/// Default per-connection receive burst: 4 MiB.
pub const DEFAULT_RX_BURST_BYTES: u32 = 4 * 1024 * 1024;

/// Whole configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub relay: RelaySection,
    pub tls: Option<TlsSection>,
    #[serde(default)]
    pub access: AccessSection,
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub status: StatusSection,
}

/// `[relay]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaySection {
    /// Plain HTTP listen address. Without `[tls]` the relay itself is served here.
    #[serde(default = "default_http_bind")]
    pub http_bind: SocketAddr,
}

impl Default for RelaySection {
    fn default() -> Self {
        Self {
            http_bind: default_http_bind(),
        }
    }
}

fn default_http_bind() -> SocketAddr {
    (Ipv6Addr::UNSPECIFIED, DEFAULT_HTTP_PORT).into()
}

/// How the TLS certificate is obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertMode {
    /// Let's Encrypt (or another ACME directory) via TLS-ALPN-01.
    Acme,
    /// A PEM certificate chain and key loaded once at start.
    Manual,
    /// A PEM certificate chain and key re-read periodically (for external renewers such as certbot).
    Reloading,
}

/// `[tls]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSection {
    pub cert_mode: CertMode,
    /// HTTPS listen address. Defaults to port 443 on the same IP as `relay.http_bind`.
    pub https_bind: Option<SocketAddr>,
    /// Host names the certificate is for (ACME needs at least one).
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// ACME account contact e-mail.
    pub contact: Option<String>,
    /// Use the production ACME directory (`false` = staging).
    #[serde(default = "yes")]
    pub acme_production: bool,
    /// Custom ACME directory URL (overrides `acme_production`).
    pub acme_directory: Option<String>,
    /// Directory holding the ACME cache, or `cert.pem` / `key.pem` for manual modes.
    #[serde(default = "default_cert_dir")]
    pub cert_dir: PathBuf,
    /// Explicit certificate chain path (manual / reloading). Defaults to `<cert_dir>/cert.pem`.
    pub cert_path: Option<PathBuf>,
    /// Explicit private key path (manual / reloading). Defaults to `<cert_dir>/key.pem`.
    pub key_path: Option<PathBuf>,
    /// Run the QUIC address-discovery service (helps clients learn their public address).
    #[serde(default = "yes")]
    pub quic_addr_discovery: bool,
    /// QUIC listen address. Defaults to port 7842 on the same IP as `relay.http_bind`.
    pub quic_bind: Option<SocketAddr>,
}

fn yes() -> bool {
    true
}

fn default_cert_dir() -> PathBuf {
    PathBuf::from("/var/lib/veasna-relay/certs")
}

impl TlsSection {
    pub fn cert_path(&self) -> PathBuf {
        self.cert_path
            .clone()
            .unwrap_or_else(|| self.cert_dir.join("cert.pem"))
    }

    pub fn key_path(&self) -> PathBuf {
        self.key_path
            .clone()
            .unwrap_or_else(|| self.cert_dir.join("key.pem"))
    }

    pub fn https_bind(&self, relay: &RelaySection) -> SocketAddr {
        self.https_bind
            .unwrap_or_else(|| SocketAddr::new(relay.http_bind.ip(), DEFAULT_HTTPS_PORT))
    }

    pub fn quic_bind(&self, relay: &RelaySection) -> SocketAddr {
        self.quic_bind
            .unwrap_or_else(|| SocketAddr::new(relay.http_bind.ip(), DEFAULT_QUIC_PORT))
    }
}

/// `[access]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessSection {
    /// `allowlist` (default), `denylist` or `open`.
    #[serde(default)]
    pub mode: AccessMode,
    /// File with one endpoint ID per line; reloaded on change and on SIGHUP.
    pub list_file: Option<PathBuf>,
    /// Endpoint IDs listed inline (merged with `list_file`).
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// How often to check `list_file` for changes, in seconds (0 = only on SIGHUP).
    #[serde(default = "default_reload_secs")]
    pub reload_interval_secs: u64,
    /// Maximum concurrent relay connections in total (0 = unlimited).
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Maximum concurrent relay connections per endpoint ID (0 = unlimited).
    #[serde(default = "default_max_per_endpoint")]
    pub max_connections_per_endpoint: usize,
}

impl Default for AccessSection {
    fn default() -> Self {
        Self {
            mode: AccessMode::default(),
            list_file: None,
            endpoints: Vec::new(),
            reload_interval_secs: default_reload_secs(),
            max_connections: default_max_connections(),
            max_connections_per_endpoint: default_max_per_endpoint(),
        }
    }
}

fn default_reload_secs() -> u64 {
    10
}
fn default_max_connections() -> usize {
    10_000
}
fn default_max_per_endpoint() -> usize {
    4
}

/// `[limits]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    /// Bytes per second accepted from each client connection (0 = unlimited; not allowed in `open` mode).
    #[serde(default = "default_rx_bps")]
    pub client_rx_bytes_per_second: u32,
    /// Burst size for the limit above (0 = iroh-relay's default).
    #[serde(default = "default_rx_burst")]
    pub client_rx_max_burst_bytes: u32,
    /// Size of the endpoint-key cache.
    #[serde(default = "default_key_cache")]
    pub key_cache_capacity: usize,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            client_rx_bytes_per_second: default_rx_bps(),
            client_rx_max_burst_bytes: default_rx_burst(),
            key_cache_capacity: default_key_cache(),
        }
    }
}

fn default_rx_bps() -> u32 {
    DEFAULT_RX_BYTES_PER_SECOND
}
fn default_rx_burst() -> u32 {
    DEFAULT_RX_BURST_BYTES
}
fn default_key_cache() -> usize {
    4096
}

/// `[status]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusSection {
    /// `/healthz` listen address (`""` or omitted = default; set `enabled = false` to turn off).
    #[serde(default = "default_status_bind")]
    pub bind: SocketAddr,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Prometheus metrics listen address (off when omitted).
    pub metrics_bind: Option<SocketAddr>,
}

impl Default for StatusSection {
    fn default() -> Self {
        Self {
            bind: default_status_bind(),
            enabled: true,
            metrics_bind: None,
        }
    }
}

fn default_status_bind() -> SocketAddr {
    ([127, 0, 0, 1], 9091).into()
}

impl Config {
    /// Parses a config from TOML text and validates it.
    pub fn from_toml(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text).context("invalid config file")?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Reads and validates a config file.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read config file {}", path.display()))?;
        Self::from_toml(&text)
    }

    /// Local development settings: plain HTTP on localhost, open access, rate limited.
    pub fn dev() -> Self {
        let mut cfg = Config::default();
        cfg.relay.http_bind = ([127, 0, 0, 1], DEV_HTTP_PORT).into();
        cfg.access.mode = AccessMode::Open;
        cfg
    }

    /// Checks settings that serde cannot.
    pub fn validate(&self) -> Result<()> {
        if self.access.mode == AccessMode::Open && self.limits.client_rx_bytes_per_second == 0 {
            bail!("access.mode = \"open\" needs a client rate limit (limits.client_rx_bytes_per_second > 0)");
        }
        if self.access.mode == AccessMode::Allowlist
            && self.access.list_file.is_none()
            && self.access.endpoints.is_empty()
        {
            bail!(
                "access.mode = \"allowlist\" needs access.list_file or access.endpoints (or use mode = \"open\")"
            );
        }
        if self.limits.client_rx_bytes_per_second == 0 && self.limits.client_rx_max_burst_bytes != 0 {
            bail!("limits.client_rx_max_burst_bytes needs limits.client_rx_bytes_per_second");
        }
        if let Some(tls) = &self.tls {
            match tls.cert_mode {
                CertMode::Acme => {
                    if tls.hostnames.is_empty() {
                        bail!("tls.cert_mode = \"acme\" needs at least one entry in tls.hostnames");
                    }
                    if tls.contact.as_deref().unwrap_or("").trim().is_empty() {
                        bail!("tls.cert_mode = \"acme\" needs tls.contact (an e-mail address)");
                    }
                }
                CertMode::Manual | CertMode::Reloading => {}
            }
            if tls.https_bind(&self.relay) == self.relay.http_bind {
                bail!("tls.https_bind must differ from relay.http_bind");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_needs_an_allowlist() {
        let err = Config::from_toml("").unwrap_err().to_string();
        assert!(err.contains("allowlist"), "{err}");
    }

    #[test]
    fn open_mode_uses_defaults() {
        let cfg = Config::from_toml("[access]\nmode = \"open\"\n").unwrap();
        assert_eq!(cfg.access.mode, AccessMode::Open);
        assert_eq!(cfg.limits.client_rx_bytes_per_second, DEFAULT_RX_BYTES_PER_SECOND);
        assert_eq!(cfg.relay.http_bind.port(), DEFAULT_HTTP_PORT);
        assert!(cfg.tls.is_none());
    }

    #[test]
    fn open_mode_without_rate_limit_is_rejected() {
        let err = Config::from_toml(
            "[access]\nmode = \"open\"\n[limits]\nclient_rx_bytes_per_second = 0\nclient_rx_max_burst_bytes = 0\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("rate limit"), "{err}");
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(Config::from_toml("[access]\nmode = \"open\"\nmodee = 1\n").is_err());
    }

    #[test]
    fn acme_needs_hostname_and_contact() {
        let base = "[access]\nmode = \"open\"\n[tls]\ncert_mode = \"acme\"\n";
        assert!(Config::from_toml(base).is_err());
        let ok = format!("{base}hostnames = [\"relay.example.com\"]\ncontact = \"ops@example.com\"\n");
        let cfg = Config::from_toml(&ok).unwrap();
        let tls = cfg.tls.unwrap();
        assert_eq!(tls.https_bind(&cfg.relay).port(), DEFAULT_HTTPS_PORT);
        assert_eq!(tls.quic_bind(&cfg.relay).port(), DEFAULT_QUIC_PORT);
    }

    #[test]
    fn example_config_parses() {
        let text = include_str!("../config.example.toml");
        Config::from_toml(text).unwrap();
    }

    #[test]
    fn dev_config_is_valid() {
        Config::dev().validate().unwrap();
    }
}
