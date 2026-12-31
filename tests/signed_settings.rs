//! Signed settings (`signed_settings`): a phone without a session here changes its mailbox's settings
//! with a document it signed, handed over by another endpoint, which gains no right by it.

use std::{sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, endpoint::presets,
};
use veasna_mailbox::{
    MailPass,
    cert::sign_device_cert,
    hex, mailbox_tag, pass_public,
    proto::{MailboxFrame, sign_register},
    settings::{MAX_LIFETIME_MS, SettingsDoc, SignedSettings, sign, sign_notice},
};
use veasna_relay::{
    AccessMode, Config,
    endpoint::{ALPN, Frame, KeepAlive},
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

fn config(dir: &std::path::Path) -> Config {
    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.access.mode = AccessMode::Open;
    cfg.limits.client_rx_bytes_per_second = 10_000_000;
    cfg.endpoint.enabled = true;
    cfg.endpoint.secret_key_file = dir.join("endpoint.key");
    cfg.endpoint.mailbox.enabled = true;
    cfg.endpoint.mailbox.state_file = dir.join("mailbox.json");
    cfg
}

async fn session(
    relay: &veasna_relay::RunningRelay,
    url: &RelayUrl,
    key: SecretKey,
) -> (Endpoint, KeepAlive) {
    session_traced(relay, url, key, false).await
}

async fn session_traced(
    relay: &veasna_relay::RunningRelay,
    url: &RelayUrl,
    key: SecretKey,
    trace: bool,
) -> (Endpoint, KeepAlive) {
    let own = relay.endpoint().unwrap();
    tokio::time::timeout(Duration::from_secs(10), own.endpoint.online())
        .await
        .expect("online");
    let c = client(key, url).await;
    let target = EndpointAddr {
        id: own.endpoint.id(),
        addrs: [TransportAddr::Relay(url.clone())].into(),
    };
    let conn = tokio::time::timeout(Duration::from_secs(15), c.connect(target, ALPN))
        .await
        .unwrap()
        .unwrap();
    let s = KeepAlive::open_hello(conn, Frame::Hello { v: 2, trace })
        .await
        .unwrap();
    (c, s)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

const ROOT: [u8; 32] = [10; 32];

fn cert(device: &[u8; 32]) -> String {
    hex::encode(&sign_device_cert(
        &ROOT,
        &veasna_mailbox::ed::public(device),
        &[12; 32],
        1,
        0,
        0,
    ))
}

fn register(device: &[u8; 32], relay_id: &[u8; 32], challenge: [u8; 32]) -> MailboxFrame {
    MailboxFrame::Register {
        cert: cert(device),
        sig: sign_register(device, relay_id, &challenge),
        passes: Some(vec![]),
        visitor: false,
        pq_key: String::new(),
        pq_sig: String::new(),
        visibility: String::new(),
        revoke_delegates: false,
    }
}

async fn hand_over(carrier: &mut KeepAlive, items: Vec<SignedSettings>) -> Vec<String> {
    let r = carrier
        .mailbox(&MailboxFrame::SettingsPut { items })
        .await
        .unwrap();
    let MailboxFrame::SettingsOk { results } = r else {
        panic!("{r:?}")
    };
    assert!(results.iter().all(|r| r.now_ms > 0));
    results.into_iter().map(|r| r.result).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_carrier_hands_over_what_the_phone_signed_and_gains_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path())).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let relay_id = *relay.endpoint().unwrap().endpoint.id().as_bytes();
    let (phone, tablet) = ([11u8; 32], [21u8; 32]);
    let tag = hex::encode(&mailbox_tag(&veasna_mailbox::ed::public(&ROOT)));
    // Phone and tablet registered once; only the tablet stays.
    let (_p, mut s) = session(&relay, &url, SecretKey::generate()).await;
    s.mailbox(&register(&phone, &relay_id, s.challenge().unwrap()))
        .await
        .unwrap();
    drop(s);
    let (_t, mut tablet_session) = session(&relay, &url, SecretKey::generate()).await;
    let r = register(&tablet, &relay_id, tablet_session.challenge().unwrap());
    tablet_session.mailbox(&r).await.unwrap();

    let (_c, mut carrier) = session(&relay, &url, SecretKey::generate()).await;
    let Frame::Welcome { features, .. } = &carrier.welcome else {
        panic!()
    };
    assert!(features.iter().any(|f| f == "signed_settings"), "{features:?}");
    let doc = |at_ms: i64| SettingsDoc {
        v: 1,
        relay: hex::encode(&relay_id),
        mailbox: tag.clone(),
        cert: cert(&phone),
        at_ms,
        expires_ms: at_ms + MAX_LIFETIME_MS,
        ..Default::default()
    };
    // A new contact may write from now on: mail under the pass counts as a contact's.
    let pass_seed = [30u8; 32];
    let at = now_ms() + 1_000;
    let signed = sign(
        &phone,
        &SettingsDoc {
            passes: Some(vec![hex::encode(&pass_public(&pass_seed))]),
            ..doc(at)
        },
    );
    let mut forged = signed.clone();
    forged.doc = forged
        .doc
        .replace(&hex::encode(&pass_public(&pass_seed)), &"ab".repeat(32));
    assert_eq!(
        hand_over(&mut carrier, vec![forged, signed.clone(), signed]).await,
        ["invalid", "ok", "old"]
    );
    let id = hex::encode(&[1; 32]);
    let put = MailboxFrame::Put {
        envelopes: vec![serde_json::json!({"v": 1, "id": id, "mailbox_tag": tag, "ciphertext": "aa"})],
        passes: vec![MailPass::new(&pass_seed, &id).unwrap()],
        intros: vec![],
    };
    let r = carrier.mailbox(&put).await.unwrap();
    let MailboxFrame::PutResult { items } = r else {
        panic!("{r:?}")
    };
    assert!(items[0].ok, "{items:?}");
    // The carrier still can't read the mailbox.
    let fetch = MailboxFrame::Fetch {
        mailbox: tag.clone(),
        since_seq: 0,
        ack: vec![],
    };
    let r = carrier.mailbox(&fetch).await;
    assert!(
        r.as_ref().is_err_and(|e| e.to_string().contains("forbidden")),
        "{r:?}"
    );
    // No wake-ups on this relay: said so.
    let wake = veasna_mailbox::settings::WakeSetting {
        code: "cd".repeat(32),
        ..Default::default()
    };
    let wake = sign(
        &phone,
        &SettingsDoc {
            wake: Some(wake),
            ..doc(at + 1)
        },
    );
    assert_eq!(hand_over(&mut carrier, vec![wake]).await, ["wake"]);

    // The person removes the tablet: its open session ends.
    assert!(tablet_session.mailbox(&fetch).await.is_ok());
    let notice = sign_notice(&ROOT, &veasna_mailbox::ed::public(&tablet), 1, now_ms());
    let notice = sign(
        &phone,
        &SettingsDoc {
            removed: vec![hex::encode(&notice)],
            ..doc(at + 2)
        },
    );
    assert_eq!(hand_over(&mut carrier, vec![notice]).await, ["ok"]);
    assert!(tablet_session.mailbox(&fetch).await.is_err());
    relay.shutdown().await;
}
