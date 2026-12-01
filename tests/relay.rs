//! End-to-end tests: start the relay on localhost and connect real iroh relay clients.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

use iroh_base::{EndpointId, RelayUrl, SecretKey};
use iroh_dns::dns::DnsResolver;
use iroh_relay::{
    client::{Client, ClientBuilder, ConnectError},
    protos::{
        handshake,
        relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg},
    },
    tls::{CaTlsConfig, default_provider},
};
use n0_future::{SinkExt, StreamExt};
use veasna_relay::{AccessMode, Config, RunningRelay};

fn test_config(mode: AccessMode) -> Config {
    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.bind = ([127, 0, 0, 1], 0).into();
    cfg.access.mode = mode;
    cfg
}

fn url(relay: &RunningRelay) -> RelayUrl {
    format!("http://{}", relay.http_addr().unwrap()).parse().unwrap()
}

async fn connect(relay: &RunningRelay, key: &SecretKey) -> Result<Client, ConnectError> {
    let tls = CaTlsConfig::default().client_config(default_provider()).unwrap();
    ClientBuilder::new(url(relay), key.clone(), DnsResolver::new())
        .tls_client_config(tls)
        .connect()
        .await
}

fn denied_reason(res: Result<Client, ConnectError>) -> String {
    match res {
        Err(ConnectError::Handshake {
            source: handshake::Error::ServerDeniedAuth { reason, .. },
            ..
        }) => reason,
        Err(e) => panic!("expected a denial, got error {e:?}"),
        Ok(_) => panic!("expected a denial, got a connection"),
    }
}

async fn exchange(from: &mut Client, to: &mut Client, to_id: EndpointId, from_id: EndpointId) {
    let msg = Datagrams::from("hello over the relay");
    for _ in 0..20 {
        from.send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: to_id,
            datagrams: msg.clone(),
        })
        .await
        .unwrap();
        let Ok(Some(res)) = tokio::time::timeout(Duration::from_millis(500), to.next()).await else {
            continue;
        };
        match res.unwrap() {
            RelayToClientMsg::Datagrams {
                remote_endpoint_id,
                datagrams,
            } => {
                assert_eq!(remote_endpoint_id, from_id);
                assert_eq!(datagrams, msg);
                return;
            }
            _ => continue,
        }
    }
    panic!("datagram was not relayed");
}

fn healthz(addr: SocketAddr) -> serde_json::Value {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    let body = out.split("\r\n\r\n").nth(1).unwrap();
    serde_json::from_str(body).unwrap()
}

async fn wait_for(mut cond: impl FnMut() -> bool) {
    for _ in 0..100 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition not reached in time");
}

#[tokio::test]
async fn allowlist_admits_listed_endpoints_and_relays_between_them() {
    let a = SecretKey::generate();
    let b = SecretKey::generate();
    let stranger = SecretKey::generate();
    let mut cfg = test_config(AccessMode::Allowlist);
    cfg.access.endpoints = vec![a.public().to_string(), b.public().to_string()];
    let relay = veasna_relay::start(&cfg).await.unwrap();

    let mut ca = connect(&relay, &a).await.unwrap();
    let mut cb = connect(&relay, &b).await.unwrap();
    exchange(&mut ca, &mut cb, b.public(), a.public()).await;
    exchange(&mut cb, &mut ca, a.public(), b.public()).await;

    let reason = denied_reason(connect(&relay, &stranger).await);
    assert_eq!(reason, "not permitted on this relay");

    let addr = relay.health_addr().unwrap();
    let h = tokio::task::spawn_blocking(move || healthz(addr)).await.unwrap();
    assert_eq!(h["status"], "ok");
    assert_eq!(h["access"]["mode"], "allowlist");
    assert_eq!(h["access"]["list_size"], 2);
    assert_eq!(h["access"]["connections"], 2);
    assert_eq!(h["access"]["denied_total"], 1);
    // Health output never carries endpoint IDs.
    let text = h.to_string();
    for k in [&a, &b, &stranger] {
        assert!(!text.contains(&k.public().to_string()));
    }
    relay.shutdown().await;
}

#[tokio::test]
async fn denylist_blocks_only_listed_endpoints() {
    let bad = SecretKey::generate();
    let good = SecretKey::generate();
    let mut cfg = test_config(AccessMode::Denylist);
    cfg.access.endpoints = vec![bad.public().to_string()];
    let relay = veasna_relay::start(&cfg).await.unwrap();
    denied_reason(connect(&relay, &bad).await);
    connect(&relay, &good).await.unwrap();
    relay.shutdown().await;
}

#[tokio::test]
async fn list_file_changes_are_picked_up_and_bad_files_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("endpoints.txt");
    let a = SecretKey::generate();
    let late = SecretKey::generate();
    std::fs::write(&path, format!("# test list\n{}\n", a.public())).unwrap();

    let mut cfg = test_config(AccessMode::Allowlist);
    cfg.access.list_file = Some(path.clone());
    cfg.access.reload_interval_secs = 1;
    let relay = veasna_relay::start(&cfg).await.unwrap();
    denied_reason(connect(&relay, &late).await);

    // A broken file is ignored: the old list stays.
    std::fs::write(&path, "this is not an endpoint id\n").unwrap();
    let stats = relay.reload_stats.clone();
    wait_for(|| stats.snapshot().reload_failures >= 1).await;
    connect(&relay, &a).await.unwrap();

    // A fixed file is applied.
    std::fs::write(&path, format!("{}\n{}\n", a.public(), late.public())).unwrap();
    let access = relay.access.clone();
    wait_for(|| access.stats().list_size == 2).await;
    connect(&relay, &late).await.unwrap();
    relay.shutdown().await;
}

#[tokio::test]
async fn per_endpoint_connection_cap_is_enforced_and_released() {
    let a = SecretKey::generate();
    let mut cfg = test_config(AccessMode::Open);
    cfg.access.max_connections_per_endpoint = 1;
    let relay = veasna_relay::start(&cfg).await.unwrap();

    let first = connect(&relay, &a).await.unwrap();
    let reason = denied_reason(connect(&relay, &a).await);
    assert_eq!(reason, "relay connection limit reached");

    drop(first);
    let access = relay.access.clone();
    wait_for(|| access.stats().connections == 0).await;
    connect(&relay, &a).await.unwrap();
    relay.shutdown().await;
}

#[tokio::test]
async fn bad_list_at_start_is_fatal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("endpoints.txt");
    std::fs::write(&path, "nope\n").unwrap();
    let mut cfg = test_config(AccessMode::Allowlist);
    cfg.access.list_file = Some(path);
    assert!(veasna_relay::start(&cfg).await.is_err());
}
