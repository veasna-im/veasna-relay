use super::*;

const TAG: &str = "aa";
const DEV: &str = "d1";
const GW: &str = "https://im.example.org";

fn pass(n: u8) -> String {
    hex::encode(&[n; 32])
}

fn ask(code: u8, passes: &[u8]) -> WakeSet {
    WakeSet {
        mailbox: TAG.into(),
        gateway: GW.into(),
        code: hex::encode(&[code; 32]),
        passes: passes.iter().map(|p| pass(*p)).collect(),
    }
}

fn phone() -> Wakes {
    let mut w = Wakes::default();
    assert!(w.set(TAG, DEV, &ask(7, &[1]), 0));
    w
}

fn message(w: &mut Wakes, seq: u64, now: i64) {
    w.took_mail(TAG, &pass(1), MESSAGE_KIND, seq, 0, now);
}

#[test]
fn a_message_wakes_once() {
    let mut w = phone();
    let t = 10 * MINUTE;
    message(&mut w, 5, t);
    let due = w.take_due(t);
    assert_eq!(due.len(), 1);
    assert_eq!((due[0].seq, due[0].gateway.as_str()), (5, GW));
    w.answered(&due[0], WakeResult::Sent, 0, t);
    // Nobody fetched, and nothing new came: it stays quiet, however long that lasts.
    for h in 0..100 {
        assert!(w.take_due(t + h * 60 * MINUTE).is_empty());
    }
}

#[test]
fn only_messages_of_listed_contacts_wake() {
    let mut w = phone();
    let t = 10 * MINUTE;
    for kind in [
        "edit",
        "delete",
        "reaction",
        "cert",
        "revocation",
        "group_event",
        "",
    ] {
        w.took_mail(TAG, &pass(1), kind, 5, 0, t);
    }
    // A muted contact, or an agent: their pass isn't on the list.
    w.took_mail(TAG, &pass(2), MESSAGE_KIND, 6, 0, t);
    // Someone else's mailbox.
    w.took_mail("bb", &pass(1), MESSAGE_KIND, 7, 0, t);
    assert!(w.take_due(t + MINUTE).is_empty());
}

#[test]
fn a_device_that_is_awake_is_not_woken() {
    let mut w = phone();
    let t = 10 * MINUTE;
    w.online(TAG, DEV, 1);
    message(&mut w, 5, t);
    assert!(w.take_due(t + 1).is_empty());
    w.fetched(TAG, DEV, 5);
    w.session_ended(1);
    assert!(w.take_due(t + ONLINE_GRACE_MS).is_empty());
}

#[test]
fn a_frozen_app_with_an_open_connection_is_woken() {
    let mut w = phone();
    let t = 10 * MINUTE;
    w.online(TAG, DEV, 1);
    w.fetched(TAG, DEV, 4); // its last sign of life, before the mail
    message(&mut w, 5, t);
    assert!(w.take_due(t + ONLINE_GRACE_MS - 1).is_empty());
    assert_eq!(w.take_due(t + ONLINE_GRACE_MS).len(), 1);
}

#[test]
fn unfetched_mail_wakes_ever_more_rarely() {
    let mut w = phone();
    let start = 10 * MINUTE;
    let mut sent = Vec::new();
    // A new message every 10 seconds for a day, and the phone never answers.
    for i in 0..8640i64 {
        let now = start + i * 10_000;
        message(&mut w, i as u64 + 1, now);
        for d in w.take_due(now) {
            w.answered(&d, WakeResult::Sent, 0, now);
            sent.push((now - start) / MINUTE);
        }
    }
    assert_eq!(&sent[..5], &[0, 1, 6, 36, 96]);
    assert!(sent.len() <= 27, "{} wakes", sent.len());
    // The phone fetches: the next message wakes after a minute again.
    let now = start + 86_400_000 + 60 * MINUTE;
    w.fetched(TAG, DEV, 9000);
    message(&mut w, 9001, now);
    assert_eq!(w.take_due(now).len(), 1);
}

#[test]
fn later_and_gone() {
    let mut w = phone();
    let t = 10 * MINUTE;
    message(&mut w, 5, t);
    let d = w.take_due(t).remove(0);
    w.answered(&d, WakeResult::Later, 2 * MINUTE, t);
    assert!(w.take_due(t + MINUTE).is_empty());
    let d = w.take_due(t + 2 * MINUTE).remove(0);
    // Fetched while the wake was on its way: "later" doesn't bring it back.
    w.fetched(TAG, DEV, 5);
    w.answered(&d, WakeResult::Later, 0, t + 2 * MINUTE);
    assert!(w.take_due(t + 60 * MINUTE).is_empty());

    message(&mut w, 6, t + 60 * MINUTE);
    let d = w.take_due(t + 60 * MINUTE).remove(0);
    // An answer about an old code leaves the new one alone.
    assert!(w.set(TAG, DEV, &ask(8, &[1]), t));
    w.answered(&d, WakeResult::Gone, 0, t);
    assert_eq!(w.count(), 1);
    message(&mut w, 7, t + 120 * MINUTE);
    let d = w.take_due(t + 120 * MINUTE).remove(0);
    w.answered(&d, WakeResult::Gone, 0, t);
    assert_eq!(w.count(), 0);
}

#[test]
fn withdrawn_expired_and_restored() {
    let mut w = phone();
    let kept = w.export().unwrap();
    assert!(w.export().is_none(), "nothing changed");
    let mut again = Wakes::restore(kept);
    message(&mut again, 5, 10 * MINUTE);
    assert_eq!(again.take_due(10 * MINUTE).len(), 1);

    let off = WakeSet {
        code: String::new(),
        ..ask(7, &[])
    };
    message(&mut w, 5, 0);
    assert!(w.set(TAG, DEV, &off, 0));
    assert!(w.take_due(MINUTE).is_empty());
    assert_eq!(w.export().unwrap().len(), 0);

    again.prune(KEEP_MS);
    assert_eq!(again.count(), 0);
}

#[test]
fn a_mailbox_has_few_devices_and_bad_codes_are_refused() {
    let mut w = Wakes::default();
    for i in 0..MAX_DEVICES {
        assert!(w.set(TAG, &format!("d{i}"), &ask(i as u8, &[1]), 0));
    }
    assert!(!w.set(TAG, "one more", &ask(7, &[1]), 0));
    assert!(w.set(TAG, "d0", &ask(8, &[1]), 0), "an existing device renews");
    let bad = WakeSet {
        code: "zz".into(),
        ..ask(7, &[1])
    };
    assert!(!w.set("cc", DEV, &bad, 0));
}

/// Two people with two phones each write 100 messages both ways with every app closed. Each fetch
/// answers with a delivery report and a read mark, as the apps do. When the last message is
/// fetched, the wakes stop.
#[test]
fn a_conversation_between_sleeping_phones_settles() {
    let people = ["alice", "bob"];
    let phones = ["one", "two"];
    let mut w = Wakes::default();
    for (n, (p, d)) in people.iter().flat_map(|p| phones.map(|d| (p, d))).enumerate() {
        assert!(w.set(p, d, &ask(n as u8, &[1]), 0));
    }
    let (mut seq, mut wakes, mut now) = (0u64, 0usize, MINUTE);
    let deliver = |w: &mut Wakes, now: i64, seq: &mut u64| {
        let due = w.take_due(now);
        for d in &due {
            w.answered(d, WakeResult::Sent, 0, now);
            let (person, phone) = &d.device;
            w.online(person, phone, 1);
            w.fetched(person, phone, *seq);
            w.session_ended(1);
            // What a woken app sends: a report and a mark to the other person, a copy to its own.
            let other = if person == "alice" { "bob" } else { "alice" };
            for to in [other, person.as_str()] {
                *seq += 1;
                w.took_mail(to, &pass(1), "edit", *seq, 0, now);
            }
        }
        due.len()
    };
    for i in 0..200 {
        now += 1_000;
        seq += 1;
        w.took_mail(people[i % 2], &pass(1), MESSAGE_KIND, seq, 0, now);
        wakes += deliver(&mut w, now, &mut seq);
    }
    for _ in 0..5 {
        now += MINUTE;
        wakes += deliver(&mut w, now, &mut seq);
    }
    assert!(wakes > 0 && wakes <= 4 * 5, "{wakes} wakes for 200 messages");
    for _ in 0..1000 {
        now += MINUTE;
        assert_eq!(deliver(&mut w, now, &mut seq), 0, "a wake without a new message");
    }
}

#[test]
fn the_signature_names_relay_time_gateway_and_codes() {
    let seed = [1u8; 32];
    let code = hex::encode(&[7; 32]);
    let r = sign_request(&seed, 1_000, GW, std::slice::from_ref(&code)).unwrap();
    let relay = hex::decode_array::<32>(&r.relay).unwrap();
    let sig = hex::decode_array::<64>(&r.sig).unwrap();
    assert!(crate::ed::verify(
        &relay,
        &wake_msg(&relay, 1_000, GW, &[[7; 32]]),
        &sig
    ));
    for wrong in [
        wake_msg(&relay, 1_001, GW, &[[7; 32]]),
        wake_msg(&relay, 1_000, "https://other.example.org", &[[7; 32]]),
        wake_msg(&relay, 1_000, GW, &[[8; 32]]),
    ] {
        assert!(!crate::ed::verify(&relay, &wrong, &sig));
    }
    assert!(sign_request(&seed, 1_000, GW, &["no".into()]).is_none());
    // Fixed, so a gateway can test against the same bytes.
    assert_eq!(
        r.relay,
        "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
    );
    assert_eq!(
        r.sig,
        "a81261f6278984e22fa957d07d15b2bdabdb33824587f9b1973df3053f570a3a\
         4a61a700df58e2ff1472a00bb21364a29888765eee221871c1234a59d5e6d10b"
    );
}

/// A phone gives its code in every session: that must not write the file each time.
#[test]
fn the_same_code_again_is_not_saved_again() {
    let mut w = phone();
    assert!(w.export().is_some());
    for i in 1..200 {
        assert!(w.set(TAG, DEV, &ask(7, &[1]), i * MINUTE));
        assert!(w.export().is_none());
    }
    assert!(w.set(TAG, DEV, &ask(7, &[1]), RENEW_MS));
    assert!(w.export().is_some(), "renewed once a day, so it isn't dropped");
    assert!(w.set(TAG, DEV, &ask(7, &[1, 2]), RENEW_MS + 1));
    assert!(w.export().is_some(), "another list of contacts");
}

/// Whoever got hold of a code can't use it for their own mailbox, nor spoil a request to the gateway
/// with the same code twice.
#[test]
fn a_code_belongs_to_one_device() {
    let mut w = phone();
    assert!(!w.set("bb", "d2", &ask(7, &[2]), 0));
    let mut upper = ask(7, &[2]);
    upper.code = upper.code.to_uppercase();
    assert!(!w.set("bb", "d2", &upper, 0));
    assert!(w.set("bb", "d2", &ask(8, &[2]), 0));
    assert!(w.set(TAG, DEV, &ask(7, &[1, 2]), 0), "its own device may");
}

#[test]
fn nobody_can_fill_the_memory() {
    let mut w = Wakes::default();
    let mut big = ask(0, &[]);
    big.passes = vec![pass(1); MAX_WAKE_PASSES + 1];
    big.code = hex::encode(&[9; 32]);
    assert!(!w.set(TAG, DEV, &big, 0), "refused, not cut");
    let mut taken = 0;
    for i in 0..200u8 {
        let mut a = ask(i, &[]);
        a.passes = (0..MAX_WAKE_PASSES)
            .map(|n| {
                let mut p = [i; 32];
                p[..8].copy_from_slice(&(n as u64).to_be_bytes());
                hex::encode(&p)
            })
            .collect();
        taken += usize::from(w.set(&format!("t{i}"), DEV, &a, 0));
    }
    assert_eq!(taken, MAX_ALL_PASSES / MAX_WAKE_PASSES);
}
