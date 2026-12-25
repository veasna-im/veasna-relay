//! The relay's own endpoint and the ImCloud relay protocol (`imcloud/relay/1`): a client finds
//! the endpoint in `/imcloud/v1/caps`, reaches it through the relay, says hello and pings; unknown
//! frames are answered without ending the session; endpoints the relay refuses can't open one.

use std::{sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, endpoint::presets,
};
use veasna_relay::{
    AccessMode, Config,
    endpoint::{ALPN, Frame, KeepAlive, PING_SECS},
};

async fn client(key: SecretKey, relay: &RelayUrl) -> Endpoint {
    let map = RelayMap::empty();
    map.insert(
        relay.clone(),
        Arc::new(iroh_relay::RelayConfig::new(relay.clone(), None)),
    );
    Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Custom(map))
        .clear_ip_transports()
        .bind()
        .await
        .unwrap()
}

fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.split("\r\n\r\n").nth(1).unwrap_or_default().to_string()
}

async fn start(allowed: Vec<String>) -> (veasna_relay::RunningRelay, RelayUrl, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.files.enabled = true;
    cfg.access.mode = AccessMode::Allowlist;
    cfg.access.endpoints = allowed;
    cfg.endpoint.enabled = true;
    cfg.endpoint.secret_key_file = dir.path().join("endpoint.key");
    cfg.endpoint.public_url = Some("https://relay.example.com/relay".into());
    let relay = veasna_relay::start(&cfg).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    (relay, url, dir)
}

#[tokio::test(flavor = "multi_thread")]
async fn keepalive_session_through_the_relay() {
    let key = SecretKey::generate();
    let (relay, url, dir) = start(vec![key.public().to_string()]).await;
    let own = relay.endpoint().unwrap();
    tokio::time::timeout(Duration::from_secs(10), own.endpoint.online())
        .await
        .expect("endpoint on its relay");

    // Caps name the endpoint, the ALPN and the public relay URL.
    let caps: serde_json::Value = serde_json::from_str(
        &tokio::task::spawn_blocking({
            let a = relay.http_addr().unwrap();
            move || http_get(a, "/imcloud/v1/caps")
        })
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(caps["endpoint_id"], own.id_hex());
    assert_eq!(caps["alpn"], "imcloud/relay/1");
    assert_eq!(caps["relay_url"], "https://relay.example.com/relay");
    assert!(
        caps["features"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "keepalive")
    );

    // The same key comes back after a restart.
    let id = own.id_hex();
    let stored = std::fs::read_to_string(dir.path().join("endpoint.key")).unwrap();
    assert_eq!(stored.trim().len(), 64);

    let c = client(key, &url).await;
    let target = EndpointAddr {
        id: own.endpoint.id(),
        addrs: [TransportAddr::Relay(url.clone())].into(),
    };
    let conn = tokio::time::timeout(Duration::from_secs(15), c.connect(target, ALPN))
        .await
        .unwrap()
        .unwrap();
    let mut ka = KeepAlive::open(conn).await.unwrap();
    match &ka.welcome {
        Frame::Welcome {
            v,
            features,
            ping_secs,
            idle_secs,
            challenge,
            load,
        } => {
            assert!(challenge.is_none(), "version 1 gets no challenge");
            assert!(load.is_none(), "load hint is omitted when disabled");
            assert_eq!(*v, 1);
            assert_eq!(features, &vec!["keepalive".to_string()]);
            assert_eq!(*ping_secs, PING_SECS);
            assert!(*idle_secs > PING_SECS);
        }
        other => panic!("{other:?}"),
    }
    for _ in 0..3 {
        ka.ping().await.unwrap();
    }
    // A frame from a later version: answered, and the session goes on.
    let r = ka
        .request(&serde_json::json!({"t": "mailbox_wait", "x": 1}))
        .await
        .unwrap();
    assert_eq!(r["t"], "error");
    assert_eq!(r["code"], "unknown");
    ka.ping().await.unwrap();

    c.close().await;
    relay.shutdown().await;
    // Restart: same endpoint id.
    let (relay2, _, _dir2) = {
        let mut cfg = Config::default();
        cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
        cfg.status.enabled = false;
        cfg.access.mode = AccessMode::Open;
        cfg.limits.client_rx_bytes_per_second = 1_000_000;
        cfg.endpoint.enabled = true;
        cfg.endpoint.secret_key_file = dir.path().join("endpoint.key");
        let r = veasna_relay::start(&cfg).await.unwrap();
        (r, (), ())
    };
    assert_eq!(relay2.endpoint().unwrap().id_hex(), id);
    relay2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_endpoints_get_no_session() {
    // The relay admits nobody but its own endpoint: a stranger can't even reach it.
    let (relay, url, _dir) = start(vec![SecretKey::generate().public().to_string()]).await;
    let own = relay.endpoint().unwrap();
    tokio::time::timeout(Duration::from_secs(10), own.endpoint.online())
        .await
        .expect("own endpoint is always admitted");
    let c = client(SecretKey::generate(), &url).await;
    let target = EndpointAddr {
        id: own.endpoint.id(),
        addrs: [TransportAddr::Relay(url.clone())].into(),
    };
    let r = tokio::time::timeout(Duration::from_secs(4), c.connect(target, ALPN)).await;
    assert!(!matches!(r, Ok(Ok(_))), "stranger connected");
    c.close().await;
    relay.shutdown().await;
}
