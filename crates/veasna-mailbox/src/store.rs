//! The mailbox store: registrations, limits, mail and stamps, in memory with a JSON snapshot.
//!
//! Rules (the same as ImCloud's mailbox helpers, docs/SPEC.md §6.23.8.5):
//! - A person registers **their own** mailbox with a valid device certificate; the tag is
//!   derived from the certificate's root key, so nobody registers someone else's mailbox.
//! - Mail is accepted only for registered mailboxes. A secured mailbox (the default) takes mail
//!   only under one of its listed passes, except a small request inbox per day.
//! - A registration not used for [`Limits::idle_expiry_ms`] is dropped with its mail; visitor
//!   registrations (local assist in a shop) expire after [`Limits::visitor_expiry_ms`].
//! - Mail is kept at most [`Limits::mail_ttl_ms`], and deleted when the owner acknowledges it.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{
    cert::{DeviceCert, mailbox_tag},
    hex,
    pass::MailPass,
    stamp::{StampEvent, StampSigner, TransitStamp},
};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;

/// Limits of one store. The defaults are those of ImCloud's mailbox helpers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    /// Most registered mailboxes.
    pub max_mailboxes: usize,
    /// A registration not used (registered again or fetched) for this long is dropped.
    pub idle_expiry_ms: i64,
    /// A visitor's registration (local assist) lasts this long after its last use.
    pub visitor_expiry_ms: i64,
    /// Longest time mail is kept.
    pub mail_ttl_ms: i64,
    /// Largest envelope (its JSON).
    pub max_envelope_bytes: usize,
    /// Most mail held for one mailbox, and its bytes.
    pub max_mail_per_mailbox: usize,
    pub max_bytes_per_mailbox: usize,
    /// All mail held, in bytes.
    pub max_total_bytes: usize,
    /// Mail one mailbox may take per hour.
    pub mailbox_per_hour: u32,
    /// Mail one pass may leave in a mailbox per hour.
    pub pass_per_hour: u32,
    /// Request inbox: mail without a valid pass, per mailbox per day, and per sender per mailbox per day.
    pub request_inbox_per_day: u32,
    pub request_inbox_per_sender_per_day: u32,
    /// Most passes one registration may list.
    pub max_passes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_mailboxes: 20_000,
            idle_expiry_ms: 30 * DAY,
            visitor_expiry_ms: HOUR,
            mail_ttl_ms: 7 * DAY,
            max_envelope_bytes: 256 * 1024,
            max_mail_per_mailbox: 2_000,
            max_bytes_per_mailbox: 32 * 1024 * 1024,
            max_total_bytes: 512 * 1024 * 1024,
            mailbox_per_hour: 300,
            pass_per_hour: 300,
            request_inbox_per_day: 60,
            request_inbox_per_sender_per_day: 20,
            max_passes: 4096,
        }
    }
}

/// Why a registration or a put was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The store is full.
    Full,
    /// Not a registered mailbox (or not one this session registered).
    NotRegistered,
    /// No valid pass for a secured mailbox, and its request inbox is used up for today.
    NoPass,
    /// A limit per hour or per day was reached.
    RateLimited,
    /// The envelope is too large or malformed.
    Invalid,
    /// Already held.
    Duplicate,
    /// The device's pinned ML-DSA-65 key didn't sign this registration.
    PostQuantum,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Full => "full",
            Refusal::NotRegistered => "not_registered",
            Refusal::NoPass => "no_pass",
            Refusal::RateLimited => "rate_limited",
            Refusal::Invalid => "invalid",
            Refusal::Duplicate => "duplicate",
            Refusal::PostQuantum => "post_quantum",
        }
    }
}

/// One registered mailbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mailbox {
    pub root_hex: String,
    pub registered_ms: i64,
    pub last_seen_ms: i64,
    /// Takes mail only under a listed pass (plus the request inbox).
    pub secured: bool,
    #[serde(default)]
    pub passes: HashSet<String>,
    /// A visitor's registration (local assist): expires after `visitor_expiry_ms`.
    #[serde(default)]
    pub visitor: bool,
    /// Devices' ML-DSA-65 keys (signing key hex -> ML-DSA key hex), pinned at their first
    /// registration that carried one ([`crate::pq`]).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub pq_keys: HashMap<String, String>,
}

/// One envelope held.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mail {
    pub seq: u64,
    pub id: String,
    pub mailbox: String,
    pub received_ms: i64,
    pub expires_ms: i64,
    pub size: usize,
    /// The envelope as the sender gave it (opaque to the holder apart from `id`, `mailbox_tag`
    /// and `expires_at_ms`).
    pub envelope: serde_json::Value,
    #[serde(default)]
    pub stamps: Vec<TransitStamp>,
}

/// What became of one envelope of a put.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutOutcome {
    Accepted { stamp: Option<TransitStamp> },
    Refused(Refusal),
}

/// The result of a registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    pub mailbox_hex: String,
    pub root_pub_hex: String,
    pub expires_after_ms: i64,
    pub secured: bool,
    /// Passes kept (invalid entries are skipped).
    pub passes: usize,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct Counter {
    start_ms: i64,
    n: u32,
}

/// Fetched mail's stamps are kept this long after the mail is gone, so a sender can still ask.
const STAMP_KEEP_MS: i64 = 7 * DAY;

/// The store.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Mailboxes {
    #[serde(default)]
    pub limits: Limits,
    boxes: HashMap<String, Mailbox>,
    /// mailbox → seq → mail.
    mail: HashMap<String, BTreeMap<u64, Mail>>,
    /// envelope id → mailbox, for duplicates and stamp lookups.
    ids: HashMap<String, String>,
    /// Stamps of mail no longer held: envelope id → (kept until, stamps).
    #[serde(default)]
    old_stamps: HashMap<String, (i64, Vec<TransitStamp>)>,
    counters: HashMap<String, Counter>,
    next_seq: u64,
    total_bytes: usize,
    #[serde(skip)]
    dirty: bool,
}

impl Mailboxes {
    pub fn new(limits: Limits) -> Self {
        Mailboxes {
            limits,
            next_seq: 1,
            ..Default::default()
        }
    }

    /// Restores a snapshot made with [`Mailboxes::snapshot`], under today's limits.
    pub fn restore(json: &[u8], limits: Limits) -> Option<Self> {
        let mut m: Mailboxes = serde_json::from_slice(json).ok()?;
        m.limits = limits;
        m.next_seq = m.next_seq.max(1);
        m.total_bytes = m.mail.values().flat_map(|b| b.values()).map(|x| x.size).sum();
        Some(m)
    }

    pub fn snapshot(&mut self) -> Vec<u8> {
        self.dirty = false;
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Whether anything changed since the last snapshot.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn mailbox_count(&self) -> usize {
        self.boxes.len()
    }

    pub fn mail_count(&self) -> usize {
        self.ids.len()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn mailbox(&self, tag_hex: &str) -> Option<&Mailbox> {
        self.boxes.get(&tag_hex.trim().to_lowercase())
    }

    fn expiry_of(&self, b: &Mailbox) -> i64 {
        if b.visitor {
            self.limits.visitor_expiry_ms
        } else {
            self.limits.idle_expiry_ms
        }
    }

    /// Drops idle registrations (with their mail), expired mail and old counters and stamps.
    pub fn prune(&mut self, now: i64) {
        let gone: Vec<String> = self
            .boxes
            .iter()
            .filter(|(_, b)| b.last_seen_ms + self.expiry_of(b) < now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in gone {
            self.boxes.remove(&k);
            if let Some(mail) = self.mail.remove(&k) {
                for m in mail.into_values() {
                    self.ids.remove(&m.id);
                    self.total_bytes -= m.size;
                }
            }
            self.dirty = true;
        }
        let mut expired = Vec::new();
        for (k, mail) in &self.mail {
            for m in mail.values() {
                if m.expires_ms < now {
                    expired.push((k.clone(), m.seq));
                }
            }
        }
        for (k, seq) in expired {
            self.remove_mail(&k, seq, now);
        }
        self.counters.retain(|_, c| now - c.start_ms < 2 * DAY);
        self.old_stamps.retain(|_, (until, _)| *until >= now);
    }

    fn remove_mail(&mut self, mailbox: &str, seq: u64, now: i64) {
        if let Some(m) = self.mail.get_mut(mailbox).and_then(|b| b.remove(&seq)) {
            self.ids.remove(&m.id);
            self.total_bytes -= m.size;
            if !m.stamps.is_empty() {
                self.old_stamps
                    .insert(m.id.clone(), (now + STAMP_KEEP_MS, m.stamps));
            }
            self.dirty = true;
        }
    }

    /// Registers (or renews) the mailbox of a verified certificate's owner.
    ///
    /// `passes`: `Some` secures the mailbox and makes these public keys (hex) its only passes;
    /// `None` keeps what an earlier registration set (a new mailbox starts secured with no passes,
    /// so it takes only its request inbox until the owner lists passes).
    pub fn register(
        &mut self,
        cert: &DeviceCert,
        passes: Option<&[String]>,
        visitor: bool,
        now: i64,
    ) -> Result<Registered, Refusal> {
        self.register_pq(cert, None, passes, visitor, now)
    }

    /// Like [`Mailboxes::register`], with the device's ML-DSA-65 key whose signature the caller
    /// checked (`None`: no such signature). The first key a device registers with is pinned; a
    /// registration without it (or with another one) is refused from then on.
    pub fn register_pq(
        &mut self,
        cert: &DeviceCert,
        pq_key: Option<&str>,
        passes: Option<&[String]>,
        visitor: bool,
        now: i64,
    ) -> Result<Registered, Refusal> {
        self.prune(now);
        let tag = hex::encode(&mailbox_tag(&cert.root_pub));
        let dev = hex::encode(&cert.device_sign_pub);
        let pq_key = pq_key.map(|k| k.trim().to_lowercase());
        if let Some(pinned) = self.boxes.get(&tag).and_then(|b| b.pq_keys.get(&dev))
            && pq_key.as_deref() != Some(pinned.as_str())
        {
            return Err(Refusal::PostQuantum);
        }
        if !self.boxes.contains_key(&tag) && self.boxes.len() >= self.limits.max_mailboxes {
            return Err(Refusal::Full);
        }
        let max_passes = self.limits.max_passes;
        let b = self.boxes.entry(tag.clone()).or_insert_with(|| Mailbox {
            root_hex: hex::encode(&cert.root_pub),
            registered_ms: now,
            last_seen_ms: now,
            secured: true,
            passes: HashSet::new(),
            visitor,
            pq_keys: HashMap::new(),
        });
        b.last_seen_ms = now;
        if let Some(k) = pq_key
            && b.pq_keys.len() < 64
        {
            b.pq_keys.entry(dev).or_insert(k);
        }
        // A member's own registration outlasts a visitor's; never the other way round.
        b.visitor &= visitor;
        if let Some(list) = passes {
            b.secured = true;
            b.passes = list
                .iter()
                .take(max_passes)
                .filter_map(|p| hex::key32(p))
                .collect();
        }
        let r = Registered {
            mailbox_hex: tag,
            root_pub_hex: b.root_hex.clone(),
            expires_after_ms: if b.visitor {
                self.limits.visitor_expiry_ms
            } else {
                self.limits.idle_expiry_ms
            },
            secured: b.secured,
            passes: b.passes.len(),
        };
        self.dirty = true;
        Ok(r)
    }

    /// Counts one use of `key` in a fixed window; false (nothing counted) at `max`.
    fn consume(&mut self, key: String, window_ms: i64, max: u32, now: i64) -> bool {
        let c = self.counters.entry(key).or_default();
        if now - c.start_ms >= window_ms {
            *c = Counter { start_ms: now, n: 0 };
        }
        if c.n >= max {
            return false;
        }
        c.n += 1;
        self.dirty = true;
        true
    }

    /// Takes one envelope from `sender` (a session key, hex: limits the request inbox per sender).
    /// `pass` is the pass signature that came with it, if any. On success the holder signs a
    /// `held` stamp when `signer` is given.
    pub fn put(
        &mut self,
        envelope: serde_json::Value,
        pass: Option<&MailPass>,
        sender: &str,
        signer: Option<&dyn StampSigner>,
        now: i64,
    ) -> PutOutcome {
        let s = |k: &str| envelope.get(k).and_then(|v| v.as_str()).and_then(hex::key32);
        let (Some(id), Some(tag)) = (s("id"), s("mailbox_tag")) else {
            return PutOutcome::Refused(Refusal::Invalid);
        };
        let size = serde_json::to_vec(&envelope)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        if size > self.limits.max_envelope_bytes {
            return PutOutcome::Refused(Refusal::Invalid);
        }
        let Some(b) = self.boxes.get(&tag) else {
            return PutOutcome::Refused(Refusal::NotRegistered);
        };
        if b.last_seen_ms + self.expiry_of(b) < now {
            return PutOutcome::Refused(Refusal::NotRegistered);
        }
        if self.ids.contains_key(&id) {
            return PutOutcome::Refused(Refusal::Duplicate);
        }
        // Mail its owner already fetched (its `fetched` stamp is kept for a week after it is
        // gone): a late copy, such as an agent handing over mail it couldn't deliver, or a
        // sender's retry, would only be fetched again.
        if self
            .old_stamps
            .get(&id)
            .is_some_and(|(_, st)| st.iter().any(|s| s.ev == StampEvent::Fetched))
        {
            return PutOutcome::Refused(Refusal::Duplicate);
        }
        let secured = b.secured;
        let listed = pass
            .and_then(|p| p.valid_for(&id))
            .map(|pk| hex::encode(&pk))
            .filter(|pk| b.passes.contains(pk));
        let held = self
            .mail
            .get(&tag)
            .map(|m| (m.len(), m.values().map(|x| x.size).sum::<usize>()))
            .unwrap_or((0, 0));
        if held.0 >= self.limits.max_mail_per_mailbox
            || held.1 + size > self.limits.max_bytes_per_mailbox
            || self.total_bytes + size > self.limits.max_total_bytes
        {
            return PutOutcome::Refused(Refusal::Full);
        }
        if secured {
            let ok = match &listed {
                Some(pk) => self.consume(format!("pass:{tag}:{pk}"), HOUR, self.limits.pass_per_hour, now),
                None => {
                    let per_sender = self.limits.request_inbox_per_sender_per_day;
                    let per_box = self.limits.request_inbox_per_day;
                    // Check both before counting either, so a refused put costs nothing.
                    let left = |m: &Self, k: &str, max: u32| {
                        m.counters
                            .get(k)
                            .is_none_or(|c| now - c.start_ms >= DAY || c.n < max)
                    };
                    let ks = format!("req:{tag}:{}", sender.trim().to_lowercase());
                    let kb = format!("req:{tag}");
                    if !left(self, &ks, per_sender) || !left(self, &kb, per_box) {
                        return PutOutcome::Refused(Refusal::NoPass);
                    }
                    self.consume(ks, DAY, per_sender, now) && self.consume(kb, DAY, per_box, now)
                }
            };
            if !ok {
                return PutOutcome::Refused(if listed.is_some() {
                    Refusal::RateLimited
                } else {
                    Refusal::NoPass
                });
            }
        }
        if !self.consume(format!("box:{tag}"), HOUR, self.limits.mailbox_per_hour, now) {
            return PutOutcome::Refused(Refusal::RateLimited);
        }
        let ttl_end = now + self.limits.mail_ttl_ms;
        let expires_ms = match envelope.get("expires_at_ms").and_then(|v| v.as_i64()) {
            Some(e) if e > now => e.min(ttl_end),
            _ => ttl_end,
        };
        let stamp = signer.and_then(|sg| TransitStamp::sign(sg, &id, StampEvent::Held, now));
        let seq = self.next_seq.max(1);
        self.next_seq = seq + 1;
        self.ids.insert(id.clone(), tag.clone());
        self.total_bytes += size;
        self.mail.entry(tag.clone()).or_default().insert(
            seq,
            Mail {
                seq,
                id,
                mailbox: tag,
                received_ms: now,
                expires_ms,
                size,
                envelope,
                stamps: stamp.iter().cloned().collect(),
            },
        );
        self.dirty = true;
        PutOutcome::Accepted { stamp }
    }

    /// Mail for `mailbox` after `since_seq` (oldest first, at most `limit`), after deleting the
    /// envelopes in `ack_ids` the owner already has. Each returned envelope gets a `fetched`
    /// stamp when `signer` is given. Returns the mail and the cursor for the next fetch.
    pub fn fetch(
        &mut self,
        mailbox: &str,
        since_seq: u64,
        limit: usize,
        ack_ids: &[String],
        signer: Option<&dyn StampSigner>,
        now: i64,
    ) -> Result<(Vec<Mail>, u64), Refusal> {
        let tag = hex::key32(mailbox).ok_or(Refusal::Invalid)?;
        let Some(b) = self.boxes.get_mut(&tag) else {
            return Err(Refusal::NotRegistered);
        };
        b.last_seen_ms = now;
        self.dirty = true;
        for a in ack_ids {
            if let Some(id) = hex::key32(a)
                && self.ids.get(&id) == Some(&tag)
            {
                let seq = self
                    .mail
                    .get(&tag)
                    .and_then(|m| m.values().find(|x| x.id == id).map(|x| x.seq));
                if let Some(seq) = seq {
                    self.remove_mail(&tag, seq, now);
                }
            }
        }
        let mut out = Vec::new();
        let mut next = since_seq;
        if let Some(box_mail) = self.mail.get_mut(&tag) {
            for m in box_mail
                .range_mut(since_seq + 1..)
                .map(|(_, m)| m)
                .filter(|m| m.expires_ms >= now)
                .take(limit.max(1))
            {
                if let Some(sg) = signer
                    && !m.stamps.iter().any(|s| s.ev == StampEvent::Fetched)
                    && let Some(st) = TransitStamp::sign(sg, &m.id, StampEvent::Fetched, now)
                {
                    m.stamps.push(st);
                }
                next = next.max(m.seq);
                out.push(m.clone());
            }
        }
        Ok((out, next))
    }

    /// The stamps held for these envelope ids (a sender asking where its mail is).
    pub fn stamps(&self, ids: &[String]) -> Vec<TransitStamp> {
        let mut out = Vec::new();
        for id in ids.iter().filter_map(|i| hex::key32(i)).take(200) {
            if let Some(tag) = self.ids.get(&id)
                && let Some(m) = self.mail.get(tag).and_then(|b| b.values().find(|m| m.id == id))
            {
                out.extend(m.stamps.iter().cloned());
            } else if let Some((_, st)) = self.old_stamps.get(&id) {
                out.extend(st.iter().cloned());
            }
        }
        out
    }

    /// Highest seq held for a mailbox (for waiters).
    pub fn last_seq(&self, mailbox: &str) -> u64 {
        hex::key32(mailbox)
            .and_then(|t| self.mail.get(&t))
            .and_then(|m| m.keys().next_back().copied())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cert::{sign_device_cert, verify_device_cert},
        pass::{derive_pass_seed, pass_public},
        stamp::SeedSigner,
    };

    fn person(seed: u8) -> (DeviceCert, String) {
        let raw = sign_device_cert(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32], 1, 0, 0);
        let c = verify_device_cert(&raw, 0).unwrap();
        let tag = hex::encode(&mailbox_tag(&c.root_pub));
        (c, tag)
    }

    fn env(id: u8, tag: &str) -> serde_json::Value {
        serde_json::json!({ "v": 1, "id": hex::encode(&[id; 32]), "mailbox_tag": tag, "ciphertext": "00" })
    }

    #[test]
    fn secured_mailbox_takes_mail_under_a_pass_and_a_few_requests() {
        let mut m = Mailboxes::new(Limits {
            request_inbox_per_day: 3,
            request_inbox_per_sender_per_day: 2,
            ..Default::default()
        });
        let (bob, tag) = person(10);
        let alice_root = crate::ed::public(&[20; 32]);
        let pass_seed = derive_pass_seed(&[10; 32], &alice_root);
        let r = m
            .register(&bob, Some(&[hex::encode(&pass_public(&pass_seed))]), false, 1000)
            .unwrap();
        assert!(r.secured);
        assert_eq!(r.mailbox_hex, tag);
        let holder = SeedSigner([99; 32]);

        // A contact with a pass.
        let e = env(1, &tag);
        let p = MailPass::new(&pass_seed, &hex::encode(&[1; 32])).unwrap();
        let PutOutcome::Accepted { stamp: Some(st) } = m.put(e.clone(), Some(&p), "s1", Some(&holder), 1000)
        else {
            panic!()
        };
        assert!(st.verify() && st.ev == StampEvent::Held);
        assert_eq!(
            m.put(e, Some(&p), "s1", None, 1000),
            PutOutcome::Refused(Refusal::Duplicate)
        );

        // A pass for another envelope doesn't count: request inbox, 2 per sender, 3 a day in all.
        let bad = MailPass::new(&pass_seed, &hex::encode(&[2; 32])).unwrap();
        assert!(matches!(
            m.put(env(3, &tag), Some(&bad), "s1", None, 1000),
            PutOutcome::Accepted { .. }
        ));
        assert!(matches!(
            m.put(env(4, &tag), None, "s1", None, 1000),
            PutOutcome::Accepted { .. }
        ));
        assert_eq!(
            m.put(env(5, &tag), None, "s1", None, 1000),
            PutOutcome::Refused(Refusal::NoPass)
        );
        assert!(matches!(
            m.put(env(6, &tag), None, "s2", None, 1000),
            PutOutcome::Accepted { .. }
        ));
        assert_eq!(
            m.put(env(7, &tag), None, "s3", None, 1000),
            PutOutcome::Refused(Refusal::NoPass)
        );
        // ... a day later it opens again.
        assert!(matches!(
            m.put(env(8, &tag), None, "s3", None, 1000 + DAY),
            PutOutcome::Accepted { .. }
        ));

        // Unregistered mailbox and junk.
        let (_, other) = person(30);
        assert_eq!(
            m.put(env(9, &other), None, "s1", None, 1000),
            PutOutcome::Refused(Refusal::NotRegistered)
        );
        assert_eq!(
            m.put(serde_json::json!({"id": "x"}), None, "s1", None, 1000),
            PutOutcome::Refused(Refusal::Invalid)
        );

        // Owner fetches (stamped), then acknowledges; stamps stay for the sender.
        let (mail, next) = m.fetch(&tag, 0, 100, &[], Some(&holder), 2000 + DAY).unwrap();
        assert_eq!(mail.len(), 5);
        assert!(
            mail[0]
                .stamps
                .iter()
                .any(|s| s.ev == StampEvent::Fetched && s.verify())
        );
        let (again, _) = m.fetch(&tag, next, 100, &[], None, 2000 + DAY).unwrap();
        assert!(again.is_empty());
        let first = mail[0].id.clone();
        m.fetch(&tag, next, 100, std::slice::from_ref(&first), None, 2000 + DAY)
            .unwrap();
        assert_eq!(m.mail_count(), 4);
        assert_eq!(
            m.stamps(&[first.clone()]).len(),
            2,
            "held + fetched kept after delete"
        );

        // A late copy of mail already collected is a duplicate, not new mail.
        let late = serde_json::json!({ "v": 1, "id": first.clone(), "mailbox_tag": tag, "ciphertext": "00" });
        assert_eq!(
            m.put(late.clone(), Some(&p), "s9", Some(&holder), 3000 + DAY),
            PutOutcome::Refused(Refusal::Duplicate)
        );
        // Once its stamps are gone (a week), the relay can't tell any more.
        m.prune(3000 + 9 * DAY);
        assert!(m.stamps(&[first]).is_empty());
    }

    /// ImCloud Issue #230: a device's ML-DSA-65 key is pinned at its first registration that
    /// carries one; later registrations of that device need the same key. Other devices of the
    /// account (and older clients, until they send one) aren't affected.
    #[test]
    fn post_quantum_keys_are_pinned_per_device() {
        let mut m = Mailboxes::new(Limits::default());
        let (bob, _) = person(10);
        m.register(&bob, None, false, 0).unwrap();
        m.register_pq(&bob, Some("AA11"), None, false, 1).unwrap();
        assert_eq!(m.register(&bob, None, false, 2), Err(Refusal::PostQuantum));
        assert_eq!(
            m.register_pq(&bob, Some("bb22"), None, false, 2),
            Err(Refusal::PostQuantum)
        );
        assert!(m.register_pq(&bob, Some("aa11"), None, false, 3).is_ok());
        let snap = m.snapshot();
        let mut back = Mailboxes::restore(&snap, Limits::default()).unwrap();
        assert_eq!(
            back.register(&bob, None, false, 4),
            Err(Refusal::PostQuantum),
            "kept in snapshots"
        );
    }

    #[test]
    fn registrations_expire_and_snapshots_restore() {
        let mut m = Mailboxes::new(Limits {
            max_mailboxes: 1,
            ..Default::default()
        });
        let (bob, tag) = person(10);
        let (carol, _) = person(40);
        m.register(&bob, None, true, 0).unwrap();
        assert_eq!(m.register(&carol, None, false, 0), Err(Refusal::Full));
        assert!(matches!(
            m.put(env(1, &tag), None, "s", None, 10),
            PutOutcome::Accepted { .. }
        ));
        let snap = m.snapshot();
        let mut back = Mailboxes::restore(
            &snap,
            Limits {
                max_mailboxes: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(back.mail_count(), 1);
        assert_eq!(back.total_bytes(), m.total_bytes());
        // A visitor's registration lasts an hour after its last use; then the mailbox and its mail go.
        back.prune(HOUR + 1);
        assert_eq!(back.mailbox_count(), 0);
        assert_eq!(back.mail_count(), 0);
        assert!(back.register(&carol, None, false, HOUR + 2).is_ok());
    }

    #[test]
    fn member_registration_outlasts_visitor() {
        let mut m = Mailboxes::new(Limits::default());
        let (bob, tag) = person(10);
        m.register(&bob, None, false, 0).unwrap();
        let r = m.register(&bob, None, true, 0).unwrap();
        assert_eq!(
            r.expires_after_ms,
            30 * DAY,
            "a visitor registration doesn't shorten a member's"
        );
        assert!(!m.mailbox(&tag).unwrap().visitor);
    }
}
