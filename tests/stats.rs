//! Integration tests for localhost `GET /stats` per-subsystem memory estimates,
//! session tier counts, handshake rates, and redb fsync rates.

use std::time::Duration;

use serde_json::Value;
use veasna_relay::{AccessMode, Config};

#[tokio::test]
async fn localhost_stats_reports_subsystems_tiers_and_rates() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = true;
    cfg.status.bind = ([127, 0, 0, 1], 0).into();
    cfg.access.mode = AccessMode::Open;
    cfg.limits.client_rx_bytes_per_second = 10_000_000;
    cfg.endpoint.enabled = true;
    cfg.endpoint.public_url = Some("https://relay.test/relay".into());
    cfg.endpoint.secret_key_file = dir.path().join("endpoint.key");
    cfg.endpoint.mailbox.enabled = true;
    cfg.endpoint.mailbox.state_file = dir.path().join("mailbox.json");
    cfg.access.trust_forwarded_for = true;
    cfg.endpoint.shake.enabled = true;
    cfg.endpoint.rendezvous.enabled = true;
    cfg.endpoint.admin.dir = dir.path().join("admin");

    let running = veasna_relay::start(&cfg).await.expect("start relay");
    let health_addr = running.health_addr().expect("status listener");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let resp = client
        .get(format!("http://{health_addr}/stats"))
        .send()
        .await
        .expect("GET /stats");
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    let body: Value = resp.json().await.expect("stats json");
    assert!(body["subsystems"]["access"]["estimated_bytes"].is_u64());
    assert!(body["subsystems"]["mailbox"]["status_cache_entries"].is_u64());
    assert!(body["subsystems"]["shake"]["entries"].is_u64());
    assert!(body["subsystems"]["rendezvous"]["slots"].is_u64());
    assert!(body["subsystems"]["total_estimated_bytes"].is_u64());
    assert!(body["sessions_by_tier"]["max"].as_u64().unwrap_or(0) > 0);
    assert_eq!(body["sessions_by_tier"]["watching"].as_u64(), Some(0));
    // Initial redb schema initialization counts as at least 1 commit/fsync.
    assert!(body["rates"]["fsyncs_total"].as_u64().unwrap_or(0) >= 1);
    assert!(body["rates"]["handshakes_total"].is_u64());

    running.shutdown().await;
}
