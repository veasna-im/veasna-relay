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

fn write_test_cert(
    dir: &std::path::Path,
    sans: Vec<String>,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    rustls_pki_types::CertificateDer<'static>,
) {
    let cert = rcgen::generate_simple_self_signed(sans).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    (cert_path, key_path, cert.cert.der().clone())
}

#[tokio::test(flavor = "multi_thread")]
async fn standalone_quic_without_tls_answers_qad_for_iroh_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, cert_der) =
        write_test_cert(dir.path(), vec!["127.0.0.1".into(), "localhost".into()]);

    let key = SecretKey::generate();
    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.bind = ([127, 0, 0, 1], 0).into();
    cfg.access.mode = AccessMode::Allowlist;
    cfg.access.endpoints = vec![key.public().to_string()];
    cfg.quic = Some(veasna_relay::config::QuicSection {
        enabled: true,
        bind: ([127, 0, 0, 1], 0).into(),
        cert_path: Some(cert_path),
        key_path: Some(key_path),
        hostnames: vec!["127.0.0.1".into()],
    });

    // check_config_certs succeeds for the valid cert.
    veasna_relay::cert::check_config_certs(&cfg).unwrap();

    let relay = veasna_relay::start(&cfg).await.unwrap();
    assert!(relay.https_addr().is_none(), "TLS must be off");
    let quic_addr = relay.quic_addr().expect("QUIC must be listening");
    let http_addr = relay.http_addr().expect("HTTP must be listening");

    // Verify /healthz reports tls=false, quic=true.
    let health_addr = relay.health_addr().unwrap();
    let health_json: serde_json::Value = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(health_addr).unwrap();
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(health_json["tls"], false);
    assert_eq!(health_json["quic"], true);

    // Connect an iroh endpoint configured with RelayConfig { quic: Some(...) } and verify
    // it discovers an address via QAD from this relay.
    let url: RelayUrl = format!("http://{http_addr}").parse().unwrap();
    let map = RelayMap::empty();
    map.insert(
        url.clone(),
        Arc::new(iroh_relay::RelayConfig::new(
            url,
            Some(iroh_relay::RelayQuicConfig::new(quic_addr.port())),
        )),
    );
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Custom(map))
        .ca_tls_config(iroh_relay::tls::CaTlsConfig::custom_roots([cert_der]))
        .bind()
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), ep.online())
        .await
        .expect("endpoint came online with standalone QAD relay");

    let addr = ep.addr();
    assert!(
        addr.ip_addrs().next().is_some(),
        "endpoint should have discovered an IP address: {addr:?}"
    );

    // Confirm the relay's QAD server actually handled a connection from this endpoint.
    assert!(
        relay.qad_connections() >= 1,
        "relay QAD server should have handled at least one connection, got {}",
        relay.qad_connections()
    );

    ep.close().await;
    relay.shutdown().await;
}

#[test]
fn bad_quic_certificate_fails_check_config() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, _) = write_test_cert(dir.path(), vec!["wrong.example.com".into()]);

    let mut cfg = Config::default();
    cfg.access.mode = AccessMode::Open;
    cfg.quic = Some(veasna_relay::config::QuicSection {
        enabled: true,
        bind: ([127, 0, 0, 1], 0).into(),
        cert_path: Some(cert_path),
        key_path: Some(key_path),
        hostnames: vec!["relay.example.com".into()],
    });

    let err = veasna_relay::cert::check_config_certs(&cfg)
        .unwrap_err()
        .to_string();
    assert!(err.contains("does not cover hostname"), "{err}");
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
