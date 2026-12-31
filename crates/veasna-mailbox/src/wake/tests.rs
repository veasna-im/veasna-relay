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
fn mail_that_was_fetched_at_once_wakes_nobody() {
    let mut w = phone();
    let t = 10 * MINUTE;
    w.fetched(TAG, DEV, 5);
    message(&mut w, 5, t);
    assert!(w.take_due(t + MINUTE).is_empty());
    message(&mut w, 6, t);
    assert_eq!(w.take_due(t + MINUTE).len(), 1);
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

/// The phone reads through a delegate only: no wake for what it got, and the pauses stay short.
#[test]
fn a_phone_that_reads_through_a_delegate_is_not_woken_for_it() {
    let mut w = phone();
    let start = 10 * MINUTE;
    w.helped(TAG, DEV, 1);
    for i in 1..=100 {
        let now = start + i * MINUTE;
        message(&mut w, i as u64, now);
        assert!(
            w.take_due(now + ONLINE_GRACE_MS - 1).is_empty(),
            "time to hand it over"
        );
        w.got(TAG, DEV, i as u64);
        assert!(w.take_due(now + ONLINE_GRACE_MS).is_empty());
    }
    // Then it sleeps: woken for the next message, and again after a minute.
    let now = start + 200 * MINUTE;
    for (seq, at) in [(101, now), (102, now + MINUTE)] {
        message(&mut w, seq, at);
        let due = w.take_due(at + ONLINE_GRACE_MS);
        assert_eq!(due.len(), 1, "message {seq}");
        w.answered(&due[0], WakeResult::Sent, 0, at + ONLINE_GRACE_MS);
    }
    // It got them after the wake: the pause is a minute again, not five.
    w.got(TAG, DEV, 102);
    message(&mut w, 103, now + 2 * MINUTE);
    assert_eq!(w.take_due(now + 2 * MINUTE + ONLINE_GRACE_MS).len(), 1);
}

/// Settles: a delegate that says the same again and again doesn't shorten the pauses of a phone that
/// never answers, and what another device got changes nothing for the phone.
#[test]
fn the_same_report_again_does_not_wake_more_often() {
    let mut w = phone();
    let start = 10 * MINUTE;
    w.helped(TAG, DEV, 1);
    w.helped(TAG, "d2", 1);
    w.got(TAG, DEV, 1);
    let mut wakes = 0;
    for i in 0..8640i64 {
        let now = start + i * 10_000;
        message(&mut w, i as u64 + 2, now);
        w.got(TAG, DEV, 1);
        w.got(TAG, "d2", i as u64 + 2);
        for d in w.take_due(now) {
            assert_eq!(d.device.1, DEV);
            w.answered(&d, WakeResult::Sent, 0, now);
            wakes += 1;
        }
    }
    assert!((20..=27).contains(&wakes), "{wakes} wakes in a day");
}

#[test]
fn a_delegate_does_not_keep_an_old_code() {
    let mut w = phone();
    w.helped(TAG, DEV, 1);
    message(&mut w, 5, KEEP_MS - 1);
    w.prune(KEEP_MS);
    assert_eq!(w.count(), 0);
    assert!(w.take_due(KEEP_MS + MINUTE).is_empty());
    w.session_ended(1);
    assert!(w.devices.is_empty());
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

/// The clock is put right by a day: the next wake still comes after a minute, not a day later.
#[test]
fn a_clock_set_back_holds_nothing_up() {
    let mut w = phone();
    let (wrong, right) = (3 * RENEW_MS, 2 * RENEW_MS);
    message(&mut w, 5, wrong);
    let d = w.take_due(wrong).remove(0);
    w.answered(&d, WakeResult::Sent, 0, wrong);
    message(&mut w, 6, wrong + 1);
    assert!(w.take_due(right).is_empty(), "a minute after the last");
    assert_eq!(w.take_due(right + MINUTE).len(), 1);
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
    let mut again = Wakes::restore(kept, 0);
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

/// Four old phones don't keep the new one out; four in use do.
#[test]
fn a_new_phone_takes_the_place_of_an_old_one() {
    let mut w = Wakes::default();
    for i in 0..MAX_DEVICES {
        assert!(w.set(TAG, &format!("d{i}"), &ask(i as u8, &[1]), 0));
    }
    let t = REPLACE_MS;
    for i in [0, 1, 3] {
        assert!(w.set(TAG, &format!("d{i}"), &ask(i as u8, &[1]), t));
    }
    assert!(!w.set(TAG, "new", &ask(9, &[1]), t - 1));
    assert!(w.set(TAG, "new", &ask(9, &[1]), t));
    message(&mut w, 5, t);
    let woken: Vec<String> = w.take_due(t).into_iter().map(|d| d.device.1).collect();
    assert_eq!(woken, ["d0", "d1", "d3", "new"]);
    assert!(!w.set(TAG, "another", &ask(10, &[1]), t), "all four are in use");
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

/// `n` made-up passes, all different.
fn many(code: [u8; 32], n: usize) -> WakeSet {
    let mut a = ask(0, &[]);
    a.code = hex::encode(&code);
    a.passes = (0..n)
        .map(|n| {
            let mut p = code;
            p[..8].copy_from_slice(&(n as u64).to_be_bytes());
            hex::encode(&p)
        })
        .collect();
    a
}

/// Somebody fills the table with made-up codes: a phone still gets in, and a phone that was woken
/// before never loses its place.
#[test]
fn made_up_codes_give_way() {
    let mut w = phone();
    message(&mut w, 5, 10 * MINUTE);
    let d = w.take_due(10 * MINUTE).remove(0);
    w.answered(&d, WakeResult::Sent, 0, 10 * MINUTE);
    let big = MAX_WAKE_PASSES;
    for i in 0..(MAX_ALL_PASSES / big) as u8 {
        w.set(&format!("t{i}"), DEV, &many([i.wrapping_add(100); 32], big), 0);
    }
    assert!(w.set("rest", DEV, &many([99; 32], big - 1), 0), "now it is full");
    let full = w.count();
    assert!(w.set("honest", DEV, &many([50; 32], 40), 0));
    assert_eq!(w.count(), full, "one made room");
    assert!(w.wants(TAG, &pass(1)), "a confirmed one stays");
    assert!(!w.set("late", DEV, &many([51; 32], big), 0), "not for an equal");
    assert_eq!(w.count(), full);
}

/// A registration without contacts takes a place too.
#[test]
fn empty_lists_count() {
    let mut w = Wakes::default();
    for i in 0..MAX_ALL_PASSES as u32 + 5 {
        let mut code = [0; 32];
        code[..4].copy_from_slice(&i.to_be_bytes());
        // Put in directly: `set` compares with all others, which is slow for this many.
        if i < MAX_ALL_PASSES as u32 {
            let reg = WakeReg {
                gateway: GW.into(),
                code: hex::encode(&code),
                passes: HashSet::new(),
                renewed_ms: 0,
                proven: false,
                due_seq: None,
            };
            w.devices.entry((format!("t{i}"), DEV.into())).or_default().reg = Some(reg);
        } else {
            assert!(!w.set(&format!("t{i}"), DEV, &many(code, 0), 0));
        }
    }
}

/// The gateway was down and the relay restarts: the phone is still woken, once.
#[test]
fn a_wake_that_waits_survives_a_restart() {
    let mut w = phone();
    let t = 10 * MINUTE;
    message(&mut w, 5, t);
    w.export();
    let d = w.take_due(t).remove(0);
    w.answered(&d, WakeResult::Later, MINUTE, t);
    let mut again = Wakes::restore(w.export().expect("written down"), t);
    let d = again.take_due(t + MINUTE).remove(0);
    assert_eq!(d.seq, 5);
    again.answered(&d, WakeResult::Sent, 0, t + MINUTE);
    let mut third = Wakes::restore(again.export().expect("no longer waiting"), t);
    assert!(third.take_due(t + 90 * MINUTE).is_empty());

    // Fetched before the gateway came back: nothing is left to do.
    w.fetched(TAG, DEV, 5);
    let mut third = Wakes::restore(w.export().expect("no longer waiting"), t);
    assert!(third.take_due(t + 90 * MINUTE).is_empty());
}

/// A normal stop while a wake is held back, or on its way: the next start sends it.
#[test]
fn a_stop_keeps_every_wake_that_is_due() {
    let t = 10 * MINUTE;
    let after = |regs| {
        let mut again = Wakes::restore(regs, t);
        assert!(again.take_due(t).is_empty(), "a phone may come back first");
        again.take_due(t + ONLINE_GRACE_MS)
    };
    let mut w = phone();
    message(&mut w, 5, t);
    let d = w.take_due(t).remove(0);
    assert_eq!(after(w.export_all())[0].seq, 5, "on its way");
    w.answered(&d, WakeResult::Sent, 0, t);
    assert!(after(w.export_all()).is_empty(), "sent");

    message(&mut w, 6, t + 1);
    assert!(w.take_due(t + 1).is_empty(), "too soon after the last");
    w.mark_dirty();
    assert!(after(w.export().unwrap()).is_empty(), "not while running");
    assert_eq!(after(w.export_all())[0].seq, 6, "held back");
    w.fetched(TAG, DEV, 6);
    assert!(after(w.export_all()).is_empty(), "fetched");
}

#[test]
fn mail_that_came_back_after_a_crash_wakes_once() {
    let mut w = phone();
    let t = 10 * MINUTE;
    w.mail_came_back("bb", 4, t);
    w.mail_came_back(TAG, 5, t);
    w.mail_came_back(TAG, 6, t);
    assert!(w.take_due(t).is_empty(), "the phone may come back first");
    let due = w.take_due(t + ONLINE_GRACE_MS);
    assert_eq!((due.len(), due[0].seq), (1, 6));
}

#[test]
fn mailboxes_with_similar_names_stay_apart() {
    let mut w = Wakes::default();
    for (i, tag) in ["a", "aa", "ab"].iter().enumerate() {
        assert!(w.set(tag, DEV, &ask(i as u8 + 1, &[1]), 0));
    }
    message(&mut w, 5, 10 * MINUTE); // for "aa"
    let due = w.take_due(10 * MINUTE);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].device.0, "aa");
    assert!(!w.wants("b", &pass(1)));
}
