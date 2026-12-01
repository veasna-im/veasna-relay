//! Wire-compatibility test: two real iroh 1.5 endpoints (the stack Veasna agents and apps use)
//! talk QUIC to each other through this relay only, with direct IP paths turned off.

use std::{sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, endpoint::presets,
};
use veasna_relay::{AccessMode, Config, RunningRelay};

const ALPN: &[u8] = b"veasna-relay-test/1";

async fn relay_only_endpoint(key: SecretKey, relay: &RelayUrl, accept: bool) -> Endpoint {
    let map = RelayMap::empty();
    map.insert(
        relay.clone(),
        Arc::new(iroh_relay::RelayConfig::new(relay.clone(), None)),
    );
    let mut b = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Custom(map))
        .clear_ip_transports();
    if accept {
        b = b.alpns(vec![ALPN.to_vec()]);
    }
    b.bind().await.unwrap()
}

async fn start(endpoints: Vec<String>) -> (RunningRelay, RelayUrl) {
    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.access.mode = AccessMode::Allowlist;
    cfg.access.endpoints = endpoints;
    let relay = veasna_relay::start(&cfg).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    (relay, url)
}

async fn dial(
    client: &Endpoint,
    server: &Endpoint,
    url: &RelayUrl,
    wait: Duration,
) -> anyhow::Result<Vec<u8>> {
    let target = EndpointAddr {
        id: server.id(),
        addrs: [TransportAddr::Relay(url.clone())].into(),
    };
    let conn = tokio::time::timeout(wait, client.connect(target, ALPN)).await??;
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(b"ping").await?;
    send.finish()?;
    let reply = tokio::time::timeout(wait, recv.read_to_end(64)).await??;
    conn.close(0u32.into(), b"done");
    Ok(reply)
}

fn serve_echo(server: Endpoint) {
    tokio::spawn(async move {
        while let Some(inc) = server.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let data = recv.read_to_end(64).await.unwrap_or_default();
                    let _ = send.write_all(&[b"pong:".as_slice(), &data].concat()).await;
                    let _ = send.finish();
                }
                conn.closed().await;
            });
        }
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn iroh_endpoints_connect_through_the_relay() {
    let s_key = SecretKey::generate();
    let c_key = SecretKey::generate();
    let (relay, url) = start(vec![s_key.public().to_string(), c_key.public().to_string()]).await;

    let server = relay_only_endpoint(s_key, &url, true).await;
    tokio::time::timeout(Duration::from_secs(10), server.online())
        .await
        .expect("server reached relay");
    serve_echo(server.clone());
    let client = relay_only_endpoint(c_key, &url, false).await;

    let reply = dial(&client, &server, &url, Duration::from_secs(15))
        .await
        .unwrap();
    assert_eq!(reply, b"pong:ping");
    assert!(relay.access.stats().allowed_total >= 2);

    client.close().await;
    server.close().await;
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlisted_endpoint_cannot_be_reached_through_the_relay() {
    let s_key = SecretKey::generate();
    let c_key = SecretKey::generate();
    // Only the client is listed: the server can't register with the relay, so nobody can reach it.
    let (relay, url) = start(vec![c_key.public().to_string()]).await;

    let server = relay_only_endpoint(s_key, &url, true).await;
    serve_echo(server.clone());
    let client = relay_only_endpoint(c_key, &url, false).await;

    assert!(
        dial(&client, &server, &url, Duration::from_secs(4))
            .await
            .is_err()
    );
    assert!(relay.access.stats().denied_total >= 1);

    client.close().await;
    server.close().await;
    relay.shutdown().await;
}

/// Checks a deployed relay end to end. Run with
/// `VEASNA_RELAY_TEST_URL=https://relay.example.com/ cargo test --test iroh_endpoint -- --ignored`.
/// The relay must admit two fresh random endpoints (open mode, or a denylist).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a deployed relay: set VEASNA_RELAY_TEST_URL"]
async fn deployed_relay_carries_traffic() {
    let Ok(raw) = std::env::var("VEASNA_RELAY_TEST_URL") else {
        panic!("set VEASNA_RELAY_TEST_URL");
    };
    let url: RelayUrl = raw.parse().expect("relay URL");
    let server = relay_only_endpoint(SecretKey::generate(), &url, true).await;
    tokio::time::timeout(Duration::from_secs(20), server.online())
        .await
        .expect("server endpoint reached the relay");
    serve_echo(server.clone());
    let client = relay_only_endpoint(SecretKey::generate(), &url, false).await;
    let started = std::time::Instant::now();
    let reply = dial(&client, &server, &url, Duration::from_secs(20))
        .await
        .unwrap();
    assert_eq!(reply, b"pong:ping");
    eprintln!("round trip through {url} in {:?}", started.elapsed());
    client.close().await;
    server.close().await;
}
