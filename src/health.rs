//! A tiny `/healthz` endpoint for load balancers, Docker and monitoring.
//!
//! It reports counters only (never endpoint IDs or addresses) and binds to localhost by default.

use std::{convert::Infallible, net::SocketAddr, sync::Arc};

use anyhow::Result;
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use tokio::{net::TcpListener, task::JoinHandle};

use crate::{
    access::{AccessStats, RelayAccess},
    reload::{ReloadSnapshot, ReloadStats},
};

/// Shared state read by the health and stats handler.
#[derive(Clone)]
pub struct HealthState {
    pub access: Arc<RelayAccess>,
    pub reload: Arc<ReloadStats>,
    pub stats: Arc<crate::stats::StatsHub>,
    pub tls: bool,
    pub quic: bool,
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
    version: &'static str,
    tls: bool,
    quic: bool,
    access: AccessStats,
    list: ReloadSnapshot,
}

impl HealthState {
    fn body(&self) -> String {
        let h = Health {
            status: "ok",
            version: env!("CARGO_PKG_VERSION"),
            tls: self.tls,
            quic: self.quic,
            access: self.access.stats(),
            list: self.reload.snapshot(),
        };
        serde_json::to_string(&h).unwrap_or_else(|_| "{\"status\":\"ok\"}".into())
    }
    fn stats_body(&self) -> (StatusCode, String) {
        match self.stats.now() {
            Some(now) => (
                StatusCode::OK,
                serde_json::to_string(&now).unwrap_or_else(|_| "{}".into()),
            ),
            None => (
                StatusCode::SERVICE_UNAVAILABLE,
                "{\"error\":\"stats not ready\"}".into(),
            ),
        }
    }
}

fn respond(state: &HealthState, req: &Request<Incoming>) -> Response<Full<Bytes>> {
    let (status, ctype, body) = match (req.method(), req.uri().path()) {
        (&Method::GET | &Method::HEAD, "/healthz") => (StatusCode::OK, "application/json", state.body()),
        (&Method::GET | &Method::HEAD, "/stats") => {
            let (st, b) = state.stats_body();
            (st, "application/json", b)
        }
        (&Method::GET | &Method::HEAD, _) => (StatusCode::NOT_FOUND, "text/plain", "not found\n".into()),
        _ => (
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain",
            "method not allowed\n".into(),
        ),
    };
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, header::HeaderValue::from_static(ctype));
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}

/// Binds `addr` and serves `/healthz` until the returned task is aborted.
pub async fn spawn(addr: SocketAddr, state: HealthState) -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("health accept: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let state = state.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let resp = respond(&state, &req);
                    async move { Ok::<_, Infallible>(resp) }
                });
                let conn = http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(std::time::Duration::from_secs(5))
                    .serve_connection(TokioIo::new(stream), svc);
                if let Err(e) = conn.await {
                    tracing::debug!("health connection: {e}");
                }
            });
        }
    });
    Ok((local, handle))
}
