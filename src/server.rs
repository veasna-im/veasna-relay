//! Builds and runs the iroh relay from a [`Config`].
//!
//! TLS setup follows the `iroh-relay` server binary (MIT OR Apache-2.0, n0-computer/iroh).

use std::{
    net::SocketAddr,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use iroh_relay::server::{
    self as relay, AcmeConfig, CertConfig, ClientRateLimit, DEFAULT_CERT_RELOAD_INTERVAL, Limits, QuicConfig,
    RelayConfig, Server, ServerConfig, reloading_resolver,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::task::JoinHandle;

use crate::{
    access::{ConnectionCaps, EndpointList, RelayAccess},
    config::{CertMode, Config, TlsSection},
    health::{self, HealthState},
    reload::{ListSource, ReloadStats, reload_once, spawn_reloader},
};

/// A running relay plus its helpers.
pub struct RunningRelay {
    server: Server,
    pub access: Arc<RelayAccess>,
    pub reload_stats: Arc<ReloadStats>,
    reloader: Option<JoinHandle<()>>,
    health: Option<(SocketAddr, JoinHandle<()>)>,
}

impl RunningRelay {
    /// Plain HTTP address the relay listens on.
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.server.http_addr()
    }

    /// HTTPS address, when TLS is on.
    pub fn https_addr(&self) -> Option<SocketAddr> {
        self.server.https_addr()
    }

    /// QUIC address-discovery address, when on.
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.server.quic_addr()
    }

    /// `/healthz` address, when on.
    pub fn health_addr(&self) -> Option<SocketAddr> {
        self.health.as_ref().map(|(a, _)| *a)
    }

    /// Waits until the relay stops by itself (an error) or Ctrl-C / SIGTERM arrives.
    pub async fn run_until_shutdown(mut self) -> Result<()> {
        let result = tokio::select! {
            biased;
            _ = shutdown_signal() => {
                tracing::info!("shutting down");
                Ok(())
            }
            res = self.server.join() => match res {
                Ok(Ok(())) => Err(anyhow!("relay server stopped unexpectedly")),
                Ok(Err(e)) => Err(anyhow!("relay server failed: {e}")),
                Err(e) => Err(anyhow!("relay server task panicked: {e}")),
            },
        };
        self.shutdown().await;
        result
    }

    /// Stops the relay and its helpers.
    pub async fn shutdown(mut self) {
        if let Some(h) = self.reloader.take() {
            h.abort();
        }
        if let Some((_, h)) = self.health.take() {
            h.abort();
        }
        if let Err(e) = self.server.shutdown().await {
            tracing::warn!("relay shutdown: {e}");
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Installs `ring` as rustls' process-wide crypto provider (idempotent).
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Starts the relay described by `cfg`.
pub async fn start(cfg: &Config) -> Result<RunningRelay> {
    install_crypto_provider();
    cfg.validate()?;

    // Access list: a bad list at start is fatal (unlike a bad reload, which keeps the old one).
    let source = ListSource {
        file: cfg.access.list_file.clone(),
        inline: cfg.access.endpoints.clone(),
    };
    let list = Arc::new(EndpointList::default());
    let reload_stats = Arc::new(ReloadStats::default());
    let n = reload_once(&source, &list, &reload_stats)?;
    tracing::info!(mode = %cfg.access.mode, entries = n, "access list loaded");

    let access = Arc::new(RelayAccess::new(
        cfg.access.mode,
        list.clone(),
        ConnectionCaps {
            max_total: cfg.access.max_connections,
            max_per_endpoint: cfg.access.max_connections_per_endpoint,
        },
    ));

    let server_config = build_server_config(cfg, access.clone()).await?;
    let server = Server::spawn(server_config)
        .await
        .map_err(|e| anyhow!("failed to start relay: {e}"))?;

    if let Some(a) = server.http_addr() {
        tracing::info!("relay HTTP listening on {a}");
    }
    if let Some(a) = server.https_addr() {
        tracing::info!("relay HTTPS listening on {a}");
    }
    if let Some(a) = server.quic_addr() {
        tracing::info!("QUIC address discovery on {a}");
    }

    let reloader = spawn_reloader(
        source,
        list,
        reload_stats.clone(),
        Duration::from_secs(cfg.access.reload_interval_secs),
    );

    let health = if cfg.status.enabled {
        let state = HealthState {
            access: access.clone(),
            reload: reload_stats.clone(),
            tls: cfg.tls.is_some(),
        };
        let (addr, handle) = health::spawn(cfg.status.bind, state)
            .await
            .with_context(|| format!("cannot start /healthz on {}", cfg.status.bind))?;
        tracing::info!("health endpoint on http://{addr}/healthz");
        Some((addr, handle))
    } else {
        None
    };

    Ok(RunningRelay {
        server,
        access,
        reload_stats,
        reloader,
        health,
    })
}

async fn build_server_config(cfg: &Config, access: Arc<RelayAccess>) -> Result<ServerConfig> {
    let (tls, quic) = match &cfg.tls {
        Some(t) => {
            let cert = load_cert_config(t).await?;
            let quic = t
                .quic_addr_discovery
                .then(|| QuicConfig::new(t.quic_bind(&cfg.relay)));
            (Some(relay::TlsConfig::new(t.https_bind(&cfg.relay), cert)), quic)
        }
        None => (None, None),
    };

    let mut limits = Limits::default();
    if let Some(bps) = NonZeroU32::new(cfg.limits.client_rx_bytes_per_second) {
        let mut rx = ClientRateLimit::new(bps);
        rx.max_burst_bytes = NonZeroU32::new(cfg.limits.client_rx_max_burst_bytes);
        limits.client_rx = Some(rx);
    }

    let mut relay_cfg = RelayConfig::new(cfg.relay.http_bind);
    relay_cfg.tls = tls;
    relay_cfg.limits = limits;
    relay_cfg.key_cache_capacity = Some(cfg.limits.key_cache_capacity);
    relay_cfg.access = access;

    let mut server_cfg = ServerConfig::default();
    server_cfg.relay = Some(relay_cfg);
    server_cfg.quic = quic;
    server_cfg.metrics_addr = cfg.status.metrics_bind;
    Ok(server_cfg)
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("cannot open certificate {}", path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("cannot read certificates from {}", path.display()))?;
    if certs.is_empty() {
        bail!("no certificates in {}", path.display());
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path).with_context(|| format!("cannot read private key {}", path.display()))
}

async fn load_cert_config(tls: &TlsSection) -> Result<CertConfig> {
    let builder =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .context("TLS protocol versions")?
            .with_no_client_auth();
    Ok(match tls.cert_mode {
        CertMode::Manual => {
            let (cert_path, key_path): (PathBuf, PathBuf) = (tls.cert_path(), tls.key_path());
            let (certs, key) = tokio::task::spawn_blocking(move || -> Result<_> {
                Ok((load_certs(&cert_path)?, load_key(&key_path)?))
            })
            .await
            .context("join")??;
            CertConfig::Manual {
                server_config: builder.with_single_cert(certs, key).context("TLS certificate")?,
            }
        }
        CertMode::Reloading => {
            let resolver = reloading_resolver(
                builder.crypto_provider(),
                tls.cert_path(),
                tls.key_path(),
                DEFAULT_CERT_RELOAD_INTERVAL,
            )
            .await
            .map_err(|e| anyhow!("cannot load TLS certificate: {e}"))?;
            CertConfig::Manual {
                server_config: builder.with_cert_resolver(resolver),
            }
        }
        CertMode::Acme => {
            let acme = match &tls.acme_directory {
                Some(url) => AcmeConfig::new(url.clone()),
                None => AcmeConfig::letsencrypt(tls.acme_production),
            };
            let contact: Vec<String> = tls
                .contact
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(|c| format!("mailto:{c}"))
                .into_iter()
                .collect();
            let acme = acme
                .domains(tls.hostnames.clone())
                .contact(contact)
                .cache_path(tls.cert_dir.clone());
            CertConfig::LetsEncrypt {
                acme_config: acme,
                server_config_builder: builder,
            }
        }
    })
}
