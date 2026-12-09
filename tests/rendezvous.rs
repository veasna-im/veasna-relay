//! Rendezvous slots over the ImCloud relay protocol, version 3: one app opens a slot, another
//! joins it by number, they swap opaque messages through the relay, and the slot then takes no
//! one else. A relay without rendezvous stays at version 2 and doesn't list the feature.

use std::{sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, endpoint::presets,
};
use serde_json::json;
use veasna_relay::{
    AccessMode, Config,
    endpoint::{ALPN, Frame, KeepAlive},
};

async fn client(relay: &RelayUrl) -> Endpoint {
    let map = RelayMap::empty();
    map.insert(
        relay.clone(),
        Arc::new(iroh_relay::RelayConfig::new(relay.clone(), None)),
    );
    Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .relay_mode(RelayMode::Custom(map))
        .clear_ip_transports()
        .bind()
        .await
        .unwrap()
}

fn config(dir: &std::path::Path, rendezvous: bool) -> Config {
    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.access.mode = AccessMode::Open;
    cfg.limits.client_rx_bytes_per_second = 10_000_000;
    cfg.endpoint.enabled = true;
    cfg.endpoint.secret_key_file = dir.join("endpoint.key");
    cfg.endpoint.rendezvous.enabled = rendezvous;
    cfg.endpoint.rendezvous.slots = "450-899".into();
    cfg
}

async fn session(relay: &veasna_relay::RunningRelay, url: &RelayUrl) -> (Endpoint, KeepAlive) {
    let own = relay.endpoint().unwrap();
    tokio::time::timeout(Duration::from_secs(10), own.endpoint.online())
        .await
        .expect("online");
    let c = client(url).await;
    let target = EndpointAddr {
        id: own.endpoint.id(),
        addrs: [TransportAddr::Relay(url.clone())].into(),
    };
    let conn = tokio::time::timeout(Duration::from_secs(15), c.connect(target, ALPN))
        .await
        .unwrap()
        .unwrap();
    let s = KeepAlive::open_v(conn, 3).await.unwrap();
    (c, s)
}

#[tokio::test(flavor = "multi_thread")]
async fn two_apps_meet_in_a_slot() {
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path(), true)).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();

    let (_a, mut alice) = session(&relay, &url).await;
    let Frame::Welcome { v, features, .. } = &alice.welcome else {
        panic!()
    };
    assert_eq!(*v, 3);
    assert!(features.contains(&"rendezvous".to_string()));
    assert!(
        !features.contains(&"mailbox".to_string()),
        "mailbox is off on this relay"
    );

    let opened = alice.request(&json!({"t": "rdv_open"})).await.unwrap();
    assert_eq!(opened["t"], "rdv_slot");
    let slot = opened["slot"].as_u64().unwrap();
    assert!((450..=899).contains(&slot));
    assert_eq!(opened["expires_secs"], 180);

    // Bob joins while Alice waits for him.
    let (_b, mut bob) = session(&relay, &url).await;
    let wait = tokio::spawn(async move {
        let r = alice
            .request(&json!({"t": "rdv_wait", "slot": slot, "wait_ms": 10_000}))
            .await
            .unwrap();
        (alice, r)
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let joined = bob
        .request(&json!({"t": "rdv_join", "slot": slot}))
        .await
        .unwrap();
    assert_eq!(joined, json!({"t": "rdv_joined", "slot": slot}));
    let (mut alice, woke) = tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(woke["t"], "rdv_data");
    assert_eq!(woke["joined"], true);

    // Messages both ways.
    let ok = bob
        .request(&json!({"t": "rdv_send", "slot": slot, "data": "cGFrZS1i"}))
        .await
        .unwrap();
    assert_eq!(ok["t"], "rdv_ok");
    let got = alice
        .request(&json!({"t": "rdv_wait", "slot": slot, "wait_ms": 5_000, "joined": true}))
        .await
        .unwrap();
    assert_eq!(got["items"], json!(["cGFrZS1i"]));
    alice
        .request(&json!({"t": "rdv_send", "slot": slot, "data": "cGFrZS1h"}))
        .await
        .unwrap();
    let got = bob
        .request(&json!({"t": "rdv_wait", "slot": slot, "wait_ms": 5_000, "joined": true}))
        .await
        .unwrap();
    assert_eq!(got["items"], json!(["cGFrZS1h"]));

    // Someone else trying the same number gets nothing, and burns it.
    let (_c, mut carol) = session(&relay, &url).await;
    let refused = carol
        .request(&json!({"t": "rdv_join", "slot": slot}))
        .await
        .unwrap();
    assert_eq!(refused["t"], "error");
    assert_eq!(refused["code"], "no_such_slot");
    let closed = bob
        .request(&json!({"t": "rdv_wait", "slot": slot, "wait_ms": 1_000, "joined": true}))
        .await
        .unwrap();
    assert_eq!(closed["closed"], "second_join");
    // Carol can't read the slot either.
    let refused = carol
        .request(&json!({"t": "rdv_wait", "slot": slot}))
        .await
        .unwrap();
    assert_eq!(refused["code"], "no_such_slot");

    // A slot whose opener leaves is closed for the joiner.
    let opened = alice.request(&json!({"t": "rdv_open"})).await.unwrap();
    let slot2 = opened["slot"].as_u64().unwrap();
    assert_ne!(
        slot2, slot,
        "a used number isn't handed out again while it would be live"
    );
    carol
        .request(&json!({"t": "rdv_join", "slot": slot2}))
        .await
        .unwrap();
    alice.conn.close(0u32.into(), b"bye");
    let left = carol
        .request(&json!({"t": "rdv_wait", "slot": slot2, "wait_ms": 5_000, "joined": true}))
        .await
        .unwrap();
    assert_eq!(left["closed"], "left");

    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_without_rendezvous_stays_at_version_one() {
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path(), false)).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let (_a, mut s) = session(&relay, &url).await;
    let Frame::Welcome { v, features, .. } = &s.welcome else {
        panic!()
    };
    assert_eq!(*v, 1);
    assert_eq!(features, &vec!["keepalive".to_string()]);
    let r = s.request(&json!({"t": "rdv_open"})).await.unwrap();
    assert_eq!(r["code"], "unknown");
    relay.shutdown().await;
}
