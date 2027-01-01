//! Wake-ups (`[endpoint.wake]`): a contact's message to a phone that is away makes the relay ask the
//! phone's gateway once, signed with the relay's key. Control mail, a forged pass, an address that
//! isn't configured and a relay with the feature off do nothing.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, endpoint::presets,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use veasna_mailbox::{
    MailPass,
    cert::sign_device_cert,
    delegate::sign_delegation,
    derive_pass_seed, hex, mailbox_tag, pass_public,
    proto::{MailboxFrame, sign_register},
    wake::{WakeRequest, wake_msg},
};
use veasna_relay::{
    AccessMode, Config, RunningRelay,
    endpoint::{ALPN, Frame, KeepAlive},
};

const CODE: [u8; 32] = [9; 32];

/// A gateway that says `sent` to everything and keeps what it was asked.
async fn gateway() -> (String, Arc<Mutex<Vec<WakeRequest>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let out = asked.clone();
    tokio::spawn(async move {
        loop {
            let (mut c, _) = l.accept().await.unwrap();
            let mut raw = Vec::new();
            let body = loop {
                let mut buf = [0u8; 4096];
                let n = c.read(&mut buf).await.unwrap();
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).to_string();
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                assert!(head.starts_with("POST /push/v1/wake "), "{head}");
                let len = head
                    .lines()
                    .find_map(|l| {
                        l.to_lowercase()
                            .strip_prefix("content-length: ")
                            .map(str::to_string)
                    })
                    .unwrap();
                if body.len() == len.parse::<usize>().unwrap() {
                    break body.to_string();
                }
            };
            let req: WakeRequest = serde_json::from_str(&body).unwrap();
            let answer = json!({"results": vec!["sent"; req.codes.len()]}).to_string();
            asked.lock().unwrap().push(req);
            let head = format!(
                "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
                answer.len()
            );
            c.write_all((head + &answer).as_bytes()).await.unwrap();
        }
    });
    (url, out)
}

async fn relay(dir: &std::path::Path, gateway: Option<&str>) -> (RunningRelay, RelayUrl) {
    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.access.mode = AccessMode::Open;
    cfg.limits.client_rx_bytes_per_second = 10_000_000;
    cfg.endpoint.enabled = true;
    cfg.endpoint.secret_key_file = dir.join("endpoint.key");
    cfg.endpoint.mailbox.enabled = true;
    cfg.endpoint.mailbox.state_file = dir.join("mailbox.json");
    if let Some(g) = gateway {
        cfg.endpoint.wake.enabled = true;
        cfg.endpoint.wake.gateways = vec![format!("{g}/")];
    }
    cfg.validate().unwrap();
    let relay = veasna_relay::start(&cfg).await.unwrap();
    let url = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    (relay, url)
}

async fn session(relay: &RunningRelay, url: &RelayUrl) -> (Endpoint, KeepAlive) {
    let own = relay.endpoint().unwrap();
    tokio::time::timeout(Duration::from_secs(10), own.endpoint.online())
        .await
        .expect("online");
    let map = RelayMap::empty();
    map.insert(
        url.clone(),
        Arc::new(iroh_relay::RelayConfig::new(url.clone(), None)),
    );
    let c = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .relay_mode(RelayMode::Custom(map))
        .clear_ip_transports()
        .bind()
        .await
        .unwrap();
    let target = EndpointAddr {
        id: own.endpoint.id(),
        addrs: [TransportAddr::Relay(url.clone())].into(),
    };
    let conn = tokio::time::timeout(Duration::from_secs(15), c.connect(target, ALPN))
        .await
        .unwrap()
        .unwrap();
    let hello = Frame::Hello { v: 2, trace: false };
    (c, KeepAlive::open_hello(conn, hello).await.unwrap())
}

const ROOT: [u8; 32] = [10; 32];
const DEVICE: [u8; 32] = [11; 32];

fn tag() -> String {
    hex::encode(&mailbox_tag(&veasna_mailbox::ed::public(&ROOT)))
}

/// The pass Bob gave Alice.
fn pass_seed() -> [u8; 32] {
    derive_pass_seed(&ROOT, &veasna_mailbox::ed::public(&[20; 32]))
}

async fn register(relay: &RunningRelay, phone: &mut KeepAlive) {
    let id = *relay.endpoint().unwrap().endpoint.id().as_bytes();
    let cert = sign_device_cert(&ROOT, &veasna_mailbox::ed::public(&DEVICE), &[12; 32], 1, 0, 0);
    let r = phone
        .mailbox(&MailboxFrame::Register {
            cert: hex::encode(&cert),
            sig: sign_register(&DEVICE, &id, &phone.challenge().unwrap()),
            passes: Some(vec![hex::encode(&pass_public(&pass_seed()))]),
            visitor: false,
            pq_key: String::new(),
            pq_sig: String::new(),
            visibility: String::new(),
            revoke_delegates: false,
        })
        .await
        .unwrap();
    assert!(matches!(r, MailboxFrame::Registered { .. }), "{r:?}");
}

fn wake_set(gateway: &str) -> Value {
    json!({
        "t": "wake_set", "mailbox": tag(), "gateway": gateway, "code": hex::encode(&CODE),
        "passes": [hex::encode(&pass_public(&pass_seed()))],
    })
}

async fn put(alice: &mut KeepAlive, id: u8, kind: &str, pass: MailPass) -> bool {
    let env =
        json!({"v": 1, "id": hex::encode(&[id; 32]), "kind": kind, "mailbox_tag": tag(), "ciphertext": "aa"});
    let r = alice
        .mailbox(&MailboxFrame::Put {
            envelopes: vec![env],
            passes: vec![pass],
            intros: vec![],
        })
        .await
        .unwrap();
    let MailboxFrame::PutResult { items } = r else {
        panic!("{r:?}")
    };
    items[0].ok
}

fn pass_for(id: u8) -> MailPass {
    MailPass::new(&pass_seed(), &hex::encode(&[id; 32])).unwrap()
}

async fn wait_for(asked: &Mutex<Vec<WakeRequest>>, n: usize) {
    let done = async {
        while asked.lock().unwrap().len() < n {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), done)
        .await
        .expect("no wake");
}

/// Longer than the random delay and a round of the sender.
const QUIET: Duration = Duration::from_secs(6);

#[tokio::test(flavor = "multi_thread")]
async fn a_message_to_a_sleeping_phone_asks_its_gateway_once() {
    let dir = tempfile::tempdir().unwrap();
    let (gw, asked) = gateway().await;
    let (r, url) = relay(dir.path(), Some(&gw)).await;
    let relay_id = *r.endpoint().unwrap().endpoint.id().as_bytes();

    let (_p, mut phone) = session(&r, &url).await;
    let Frame::Welcome { features, .. } = &phone.welcome else {
        panic!()
    };
    assert!(features.iter().any(|f| f == "push_wake"), "{features:?}");
    // Not before it proved that the mailbox is its own.
    let e = phone.request(&wake_set(&gw)).await.unwrap();
    assert_eq!(e["code"], "forbidden", "{e}");
    register(&r, &mut phone).await;
    // The relay calls no address but its configured ones.
    let e = phone
        .request(&wake_set("https://elsewhere.example.org"))
        .await
        .unwrap();
    assert_eq!(
        (&e["on"], &e["reason"]),
        (&json!(false), &json!("gateway")),
        "{e}"
    );
    let e = phone.request(&wake_set(&gw)).await.unwrap();
    assert_eq!(e["on"], true, "{e}");
    // Nobody keeps the relay busy with it.
    let mut last = Value::Null;
    for _ in 0..20 {
        last = phone.request(&wake_set(&gw)).await.unwrap();
    }
    assert_eq!(last["code"], "rate_limited", "{last}");
    drop(phone);

    let (_a, mut alice) = session(&r, &url).await;
    // A read mark, and a stranger who names Alice's pass without being able to sign with it.
    assert!(put(&mut alice, 1, "edit", pass_for(1)).await);
    let forged = MailPass {
        sig_hex: "00".repeat(64),
        ..pass_for(2)
    };
    assert!(
        put(&mut alice, 2, "message", forged).await,
        "taken as a request from a stranger"
    );
    tokio::time::sleep(QUIET).await;
    assert_eq!(asked.lock().unwrap().len(), 0);

    assert!(put(&mut alice, 3, "message", pass_for(3)).await);
    assert!(put(&mut alice, 4, "message", pass_for(4)).await);
    wait_for(&asked, 1).await;
    tokio::time::sleep(QUIET).await;
    let got = asked.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "both messages share one wake");
    assert_eq!(got[0].codes, vec![hex::encode(&CODE)]);
    assert_eq!(got[0].relay, hex::encode(&relay_id));
    let msg = wake_msg(&relay_id, got[0].at_ms, &gw, &[CODE]);
    let sig = hex::decode_array::<64>(&got[0].sig).unwrap();
    assert!(veasna_mailbox::ed::verify(&relay_id, &msg, &sig));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (gw, asked) = gateway().await;
    let (r, url) = relay(dir.path(), Some(&gw)).await;
    let (_p, mut phone) = session(&r, &url).await;
    register(&r, &mut phone).await;
    assert_eq!(phone.request(&wake_set(&gw)).await.unwrap()["on"], true);
    drop(phone);
    r.shutdown().await;

    let (r, url) = relay(dir.path(), Some(&gw)).await;
    let (_a, mut alice) = session(&r, &url).await;
    assert!(put(&mut alice, 1, "message", pass_for(1)).await);
    wait_for(&asked, 1).await;
}

/// A phone that has no session here and reads through a delegate: not woken for what it got. What the
/// delegate itself read or acknowledged doesn't count, since another device may have asked for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_delegate_says_which_device_got_the_mail() {
    let dir = tempfile::tempdir().unwrap();
    let (gw, asked) = gateway().await;
    let (r, url) = relay(dir.path(), Some(&gw)).await;
    let relay_id = *r.endpoint().unwrap().endpoint.id().as_bytes();
    let (_p, mut phone) = session(&r, &url).await;
    register(&r, &mut phone).await;
    assert_eq!(phone.request(&wake_set(&gw)).await.unwrap()["on"], true);
    drop(phone);

    let (h, mut helper) = session(&r, &url).await;
    let device = hex::encode(&veasna_mailbox::ed::public(&DEVICE));
    let got =
        |seq: u64| json!({"t": "wake_got", "items": [{"mailbox": tag(), "device": device, "seq": seq}]});
    // Not for a mailbox that wasn't delegated to it.
    let e = helper.request(&got(u64::MAX)).await.unwrap();
    assert_eq!((&e["t"], &e["taken"]), (&json!("wake_got_ok"), &json!(0)), "{e}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let mailbox = mailbox_tag(&veasna_mailbox::ed::public(&ROOT));
    let d = sign_delegation(&DEVICE, &relay_id, &mailbox, h.id().as_bytes(), now, now + 60_000);
    let e = helper
        .mailbox(&MailboxFrame::Delegate { delegations: vec![d] })
        .await
        .unwrap();
    assert!(
        matches!(&e, MailboxFrame::Delegated { results, .. } if results[0].ok),
        "{e:?}"
    );
    // More than there is counts as all there is: the next message still wakes.
    assert_eq!(helper.request(&got(u64::MAX)).await.unwrap()["taken"], 1);

    let (_a, mut alice) = session(&r, &url).await;
    assert!(put(&mut alice, 1, "message", pass_for(1)).await);
    let fetch = |ack: Vec<String>| MailboxFrame::Fetch {
        mailbox: tag(),
        since_seq: 0,
        ack,
    };
    let MailboxFrame::Mail { next_seq, .. } = helper.mailbox(&fetch(vec![])).await.unwrap() else {
        panic!()
    };
    assert_eq!(helper.request(&got(next_seq)).await.unwrap()["taken"], 1);
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(asked.lock().unwrap().len(), 0, "the phone has it");

    assert!(put(&mut alice, 2, "message", pass_for(2)).await);
    helper.mailbox(&fetch(vec![hex::encode(&[2; 32])])).await.unwrap();
    let done = async {
        while asked.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), done)
        .await
        .expect("a wake: nobody said that the phone got the second message");
}

/// The relay stops within the minute between two wakes: the second goes out after the next start.
#[tokio::test(flavor = "multi_thread")]
async fn a_wake_that_is_held_back_survives_a_stop() {
    let dir = tempfile::tempdir().unwrap();
    let (gw, asked) = gateway().await;
    let (r, url) = relay(dir.path(), Some(&gw)).await;
    let (_p, mut phone) = session(&r, &url).await;
    register(&r, &mut phone).await;
    assert_eq!(phone.request(&wake_set(&gw)).await.unwrap()["on"], true);
    drop(phone);
    let (_a, mut alice) = session(&r, &url).await;
    assert!(put(&mut alice, 1, "message", pass_for(1)).await);
    wait_for(&asked, 1).await;
    assert!(put(&mut alice, 2, "message", pass_for(2)).await);
    drop(alice);
    r.shutdown().await;

    let (_r, _) = relay(dir.path(), Some(&gw)).await;
    let done = async {
        while asked.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), done)
        .await
        .expect("the held back wake");
}

/// A message was taken just before a crash: only its file is there. The phone is still woken for it.
#[tokio::test(flavor = "multi_thread")]
async fn mail_that_comes_back_after_a_crash_wakes_the_phone() {
    let dir = tempfile::tempdir().unwrap();
    let (gw, asked) = gateway().await;
    let (r, url) = relay(dir.path(), Some(&gw)).await;
    let (_p, mut phone) = session(&r, &url).await;
    register(&r, &mut phone).await;
    assert_eq!(phone.request(&wake_set(&gw)).await.unwrap()["on"], true);
    drop(phone);
    r.shutdown().await;
    let id = hex::encode(&[1; 32]);
    let mail = dir.path().join("mail").join("01");
    std::fs::create_dir_all(&mail).unwrap();
    let env = json!({"v": 1, "id": id, "kind": "message", "mailbox_tag": tag(), "ciphertext": "aa"});
    std::fs::write(mail.join(format!("{id}.json")), env.to_string()).unwrap();

    let (_r, _) = relay(dir.path(), Some(&gw)).await;
    let done = async {
        while asked.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), done)
        .await
        .expect("a wake for the mail that came back");
}

/// The operator took a gateway off the list: its saved codes aren't used, and they leave the file.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_gateway_is_not_called_again() {
    let dir = tempfile::tempdir().unwrap();
    let (old, asked) = gateway().await;
    let (r, url) = relay(dir.path(), Some(&old)).await;
    let (_p, mut phone) = session(&r, &url).await;
    register(&r, &mut phone).await;
    assert_eq!(phone.request(&wake_set(&old)).await.unwrap()["on"], true);
    drop(phone);
    r.shutdown().await;
    let file = dir.path().join("wake.json");
    let has_code = || {
        std::fs::read_to_string(&file)
            .unwrap()
            .contains(&hex::encode(&CODE))
    };
    assert!(has_code());

    let (new, other) = gateway().await;
    let (r, url) = relay(dir.path(), Some(&new)).await;
    let (_a, mut alice) = session(&r, &url).await;
    assert!(put(&mut alice, 1, "message", pass_for(1)).await);
    tokio::time::sleep(QUIET).await;
    assert_eq!(asked.lock().unwrap().len() + other.lock().unwrap().len(), 0);
    r.shutdown().await;
    assert!(!has_code());
}

/// A power cut can leave half a file: the codes in it are lost, the feature isn't.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_file_is_set_aside() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("wake.json"), "[[\"aa").unwrap();
    let (gw, _) = gateway().await;
    let (r, url) = relay(dir.path(), Some(&gw)).await;
    let (_p, mut phone) = session(&r, &url).await;
    register(&r, &mut phone).await;
    assert_eq!(phone.request(&wake_set(&gw)).await.unwrap()["on"], true);
    assert!(dir.path().join("wake.json.bad").exists());
}

/// Turning wake-ups off again (or going back to a version without them) loses no mail: the mailbox
/// is kept as it always was, and the codes are in a file of their own.
#[tokio::test(flavor = "multi_thread")]
async fn turning_it_off_again_keeps_the_mail() {
    let dir = tempfile::tempdir().unwrap();
    let (gw, asked) = gateway().await;
    let (r, url) = relay(dir.path(), Some(&gw)).await;
    let (_p, mut phone) = session(&r, &url).await;
    register(&r, &mut phone).await;
    assert_eq!(phone.request(&wake_set(&gw)).await.unwrap()["on"], true);
    drop(phone);
    let (_a, mut alice) = session(&r, &url).await;
    assert!(put(&mut alice, 1, "message", pass_for(1)).await);
    wait_for(&asked, 1).await;
    drop(alice);
    r.shutdown().await;
    let codes = std::fs::read_to_string(dir.path().join("wake.json")).unwrap();
    assert!(codes.contains(&hex::encode(&CODE)));
    std::fs::remove_file(dir.path().join("wake.json")).unwrap();

    let (r, url) = relay(dir.path(), None).await;
    let (_p, mut phone) = session(&r, &url).await;
    register(&r, &mut phone).await;
    let fetch = MailboxFrame::Fetch {
        mailbox: tag(),
        since_seq: 0,
        ack: vec![],
    };
    let mail = serde_json::to_string(&phone.mailbox(&fetch).await.unwrap()).unwrap();
    assert!(mail.contains(&hex::encode(&[1; 32])), "{mail}");
    assert!(!dir.path().join("wake.json").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn off_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let (r, url) = relay(dir.path(), None).await;
    let (_p, mut phone) = session(&r, &url).await;
    let Frame::Welcome { features, .. } = &phone.welcome else {
        panic!()
    };
    assert!(!features.iter().any(|f| f == "push_wake"), "{features:?}");
    register(&r, &mut phone).await;
    let e = phone.request(&wake_set("https://im.example.org")).await.unwrap();
    assert_eq!((&e["t"], &e["code"]), (&json!("error"), &json!("unknown")), "{e}");
}

#[test]
fn a_gateway_must_be_a_plain_https_address() {
    let ok = |g: &str| {
        let mut cfg = Config::default();
        cfg.access.mode = AccessMode::Open;
        cfg.limits.client_rx_bytes_per_second = 1;
        cfg.endpoint.enabled = true;
        cfg.endpoint.mailbox.enabled = true;
        cfg.endpoint.wake.enabled = true;
        cfg.endpoint.wake.gateways = vec![g.into()];
        cfg.validate().is_ok()
    };
    assert!(ok("https://im.example.org") && ok("http://127.0.0.1:8080"));
    for bad in [
        "http://im.example.org",
        "https://im.example.org/x",
        "https://u@im.example.org",
        "im.example.org",
        "https://im.example.org/?a=1",
    ] {
        assert!(!ok(bad), "{bad}");
    }
}
