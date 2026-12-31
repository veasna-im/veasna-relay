//! Signed settings (`signed_settings` feature): a device changes its mailbox's settings with a
//! document it signed, handed over by anybody.
//!
//! `register` and `wake_set` count only in the device's own session. A device that has no session
//! here (its person's LAN agent fetches the mail, see [`crate::delegate`]) signs the change instead,
//! and the agent hands it over. Whoever carries a document can delay or drop it, but not change it,
//! invent one, or gain any right by it.
//!
//! - **Bound** to one relay, one mailbox and one device, for at most [`MAX_LIFETIME_MS`].
//! - **Never a new mailbox:** taken only for a mailbox that exists here and a device that registered
//!   it here in its own session, or renewed that with such documents, in the last 14 days. A
//!   document renews it up to its own `at_ms` only, so an old one shown again extends nothing.
//! - **The newest counts.** What is set for the whole mailbox is kept with (`at_ms`, device); the
//!   larger pair wins. A device's wake-up has an `at_ms` of its own. A registration in the device's
//!   own session is newer than everything before it, by the relay's clock.
//! - **Removed devices.** A notice signed by the person's root key ends a device's rights here.

use serde::{Deserialize, Serialize};

use crate::{DeviceCert, hex, mailbox_tag, verify_device_cert};

/// Signature domain of a settings document.
pub const SETTINGS_DOMAIN: &[u8] = b"veasna-relay-settings-v1\0";
/// ML-DSA context of the second signature, for a device whose ML-DSA key is pinned here.
pub const SETTINGS_PQ_CTX: &[u8] = b"veasna-relay-settings-pq-v1";
/// Longest a document may count after it was signed.
pub const MAX_LIFETIME_MS: i64 = 14 * 24 * 3_600_000;
/// How far ahead of the relay's clock `at_ms` may be.
pub const MAX_SKEW_MS: i64 = 2 * 60_000;
/// Largest document (4096 passes fit).
pub const MAX_DOC: usize = 384 * 1024;
/// Most documents in one frame, and removal notices in one document.
pub const MAX_PER_FRAME: usize = 8;
pub const MAX_NOTICES: usize = 16;
/// Documents a minute per mailbox.
pub const PER_MINUTE: u32 = 6;
/// How long a removed device is remembered (longer than any certificate lasts), and how many.
pub const REMOVED_KEEP_MS: i64 = 400 * 24 * 3_600_000;
pub const MAX_REMOVED: usize = 256;

/// A signed document as it travels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSettings {
    /// The JSON text of a [`SettingsDoc`], exactly as signed.
    pub doc: String,
    /// Ed25519 by the device over `SETTINGS_DOMAIN ‖ doc` (hex).
    pub sig: String,
    /// ML-DSA-65 by the device over the same bytes with [`SETTINGS_PQ_CTX`] (hex). Needed when the
    /// device registered here with an ML-DSA key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pq_sig: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsDoc {
    /// 1.
    pub v: u32,
    /// The relay's endpoint id (hex).
    pub relay: String,
    /// Mailbox tag (hex).
    pub mailbox: String,
    /// The signing device's certificate (hex).
    pub cert: String,
    pub at_ms: i64,
    pub expires_ms: i64,
    /// For the whole mailbox: the passes that may leave mail, as in `register`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passes: Option<Vec<String>>,
    /// For the whole mailbox: `public`, `contacts` or `none`, as in `register`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    /// For this device: its wake-up, as in `wake_set`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake: Option<WakeSetting>,
    /// Removal notices ([`read_notice`], hex).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeSetting {
    #[serde(default)]
    pub gateway: String,
    /// Empty: no wake-ups.
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub passes: Vec<String>,
}

/// The answer to one document. `now_ms` and `at_ms` (the newest `at_ms` held for what the document
/// sets) let a device with a wrong clock sign again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsResult {
    /// `ok`, or why not ([`SettingsRefusal::as_str`]).
    pub result: String,
    #[serde(default)]
    pub now_ms: i64,
    #[serde(default)]
    pub at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsRefusal {
    /// Malformed, a bad signature, or for another relay.
    Invalid,
    TooLarge,
    Expired,
    /// Signed more than [`MAX_SKEW_MS`] ahead of the relay's clock.
    Future,
    /// Nothing in it is newer than what the relay has.
    Old,
    /// No such mailbox, or the device didn't register it here in 14 days.
    NotRegistered,
    /// The person removed this device.
    Removed,
    /// Too many documents for this mailbox; try again in a minute.
    Busy,
    /// The wake-up wasn't taken (the relay has none, or not this gateway, or a bad code).
    Wake,
}

impl SettingsRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::TooLarge => "too_large",
            Self::Expired => "expired",
            Self::Future => "future",
            Self::Old => "old",
            Self::NotRegistered => "not_registered",
            Self::Removed => "removed",
            Self::Busy => "busy",
            Self::Wake => "wake",
        }
    }

    /// Whether whoever handed it over should have known better (a strike). A wrong clock or an
    /// older document is no fault of the carrier.
    pub fn is_abuse(self) -> bool {
        matches!(
            self,
            Self::Invalid | Self::TooLarge | Self::NotRegistered | Self::Removed | Self::Busy
        )
    }
}

/// A document whose form, times and signature are checked.
#[derive(Debug, Clone)]
pub struct Checked {
    pub doc: SettingsDoc,
    pub cert: DeviceCert,
    /// Hex.
    pub tag: String,
    pub device: String,
    /// Devices named by valid notices of the same person (hex).
    pub removed: Vec<String>,
    msg: Vec<u8>,
    pq_sig: String,
}

fn message(doc: &str) -> Vec<u8> {
    [SETTINGS_DOMAIN, doc.as_bytes()].concat()
}

/// Signs a document with the device's seed, with both keys.
pub fn sign(device_seed: &[u8; 32], doc: &SettingsDoc) -> SignedSettings {
    let doc = serde_json::to_string(doc).unwrap_or_default();
    let msg = message(&doc);
    SignedSettings {
        sig: hex::encode(&crate::ed::sign(device_seed, &msg)),
        pq_sig: crate::pq::sign(device_seed, &msg, SETTINGS_PQ_CTX),
        doc,
    }
}

/// Checks everything that needs no store.
pub fn check(s: &SignedSettings, relay_id: &[u8; 32], now: i64) -> Result<Checked, SettingsRefusal> {
    use SettingsRefusal::{Expired, Future, Invalid, TooLarge};
    if s.doc.len() > MAX_DOC {
        return Err(TooLarge);
    }
    let doc: SettingsDoc = serde_json::from_str(&s.doc).map_err(|_| Invalid)?;
    let raw = hex::decode(doc.cert.trim()).ok_or(Invalid)?;
    let cert = verify_device_cert(&raw, now).ok_or(Invalid)?;
    let tag = mailbox_tag(&cert.root_pub);
    if doc.v != 1
        || hex::decode_array::<32>(doc.relay.trim()).as_ref() != Some(relay_id)
        || hex::decode_array::<32>(doc.mailbox.trim()) != Some(tag)
        || doc.removed.len() > MAX_NOTICES
    {
        return Err(Invalid);
    }
    let sig = hex::decode_array::<64>(s.sig.trim()).ok_or(Invalid)?;
    let msg = message(&s.doc);
    if !crate::ed::verify(&cert.device_sign_pub, &msg, &sig) {
        return Err(Invalid);
    }
    if doc.at_ms > now + MAX_SKEW_MS {
        return Err(Future);
    }
    if doc.expires_ms <= now || doc.expires_ms.saturating_sub(doc.at_ms) > MAX_LIFETIME_MS {
        return Err(Expired);
    }
    let removed = doc
        .removed
        .iter()
        .map(|n| {
            Some(hex::encode(&read_notice(
                &hex::decode(n.trim())?,
                &cert.root_pub,
            )?))
        })
        .collect::<Option<Vec<_>>>()
        .ok_or(Invalid)?;
    Ok(Checked {
        tag: hex::encode(&tag),
        device: hex::encode(&cert.device_sign_pub),
        pq_sig: s.pq_sig.clone(),
        cert,
        doc,
        removed,
        msg,
    })
}

impl Checked {
    /// Whether the ML-DSA key pinned for this device signed the document too.
    pub fn signed_by_pq(&self, key_hex: &str) -> bool {
        let (Some(key), Some(sig)) = (hex::decode(key_hex), hex::decode(self.pq_sig.trim())) else {
            return false;
        };
        crate::pq::verify(&key, &self.msg, SETTINGS_PQ_CTX, &sig)
    }
}

const NOTICE_MAGIC: &[u8; 16] = b"imcloud-drevk-v1";
const NOTICE_BODY: usize = 96;

/// Reads a removal notice of the person with this root key and returns the removed device's key:
/// `magic (16) ‖ root key (32) ‖ device key (32) ‖ sequence (8 BE) ‖ time in ms (8 BE) ‖
/// Ed25519 by the root key (64)`.
pub fn read_notice(raw: &[u8], root: &[u8; 32]) -> Option<[u8; 32]> {
    let (body, sig) = raw.split_at_checked(NOTICE_BODY)?;
    let sig: [u8; 64] = sig.try_into().ok()?;
    (body.starts_with(NOTICE_MAGIC) && body[16..48] == root[..] && crate::ed::verify(root, body, &sig))
        .then(|| body[48..80].try_into().ok())?
}

/// Makes a removal notice (tests and tools).
pub fn sign_notice(root_seed: &[u8; 32], device: &[u8; 32], seq: u64, at_ms: i64) -> Vec<u8> {
    let mut b = NOTICE_MAGIC.to_vec();
    b.extend_from_slice(&crate::ed::public(root_seed));
    b.extend_from_slice(device);
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(&at_ms.to_be_bytes());
    let sig = crate::ed::sign(root_seed, &b);
    b.extend_from_slice(&sig);
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Limits, Mailboxes, Refusal, cert::sign_device_cert, status::Visibility};

    const NOW: i64 = 1_800_000_000_000;
    const DAY: i64 = 24 * 3_600_000;
    const RELAY: [u8; 32] = [9; 32];
    const ROOT: [u8; 32] = [10; 32];
    const PHONE: [u8; 32] = [11; 32];
    const TABLET: [u8; 32] = [12; 32];

    fn cert(device: &[u8; 32]) -> Vec<u8> {
        sign_device_cert(&ROOT, &crate::ed::public(device), &[1; 32], 1, 0, 0)
    }

    fn doc(device: &[u8; 32], at_ms: i64) -> SettingsDoc {
        SettingsDoc {
            v: 1,
            relay: hex::encode(&RELAY),
            mailbox: hex::encode(&mailbox_tag(&crate::ed::public(&ROOT))),
            cert: hex::encode(&cert(device)),
            at_ms,
            expires_ms: at_ms + MAX_LIFETIME_MS,
            ..Default::default()
        }
    }

    fn passes(n: u8) -> Option<Vec<String>> {
        Some(vec![hex::encode(&[n; 32])])
    }

    fn store(devices: &[&[u8; 32]], now: i64) -> Mailboxes {
        let mut m = Mailboxes::new(Limits::default());
        for d in devices {
            let c = verify_device_cert(&cert(d), now).unwrap();
            m.register(&c, Some(&[]), false, now).unwrap();
        }
        m
    }

    fn give(
        m: &mut Mailboxes,
        device: &[u8; 32],
        d: &SettingsDoc,
        now: i64,
    ) -> Result<bool, SettingsRefusal> {
        m.take_settings(&check(&sign(device, d), &RELAY, now)?, now)
    }

    fn mailbox(m: &Mailboxes) -> &crate::store::Mailbox {
        m.mailbox(&doc(&PHONE, 0).mailbox).unwrap()
    }

    #[test]
    fn only_as_signed_for_this_relay_and_in_time() {
        let mut m = store(&[&PHONE], NOW);
        let good = SettingsDoc {
            passes: passes(1),
            visibility: Some("none".into()),
            ..doc(&PHONE, NOW + 1)
        };
        let mut changed = sign(&PHONE, &good);
        changed.doc = changed.doc.replace("none", "public");
        assert_eq!(
            check(&changed, &RELAY, NOW).unwrap_err(),
            SettingsRefusal::Invalid
        );
        assert_eq!(
            check(&sign(&TABLET, &good), &RELAY, NOW).unwrap_err(),
            SettingsRefusal::Invalid
        );
        assert_eq!(
            check(&sign(&PHONE, &good), &[8; 32], NOW).unwrap_err(),
            SettingsRefusal::Invalid
        );
        let other = SettingsDoc {
            mailbox: "ab".repeat(32),
            ..good.clone()
        };
        assert_eq!(give(&mut m, &PHONE, &other, NOW), Err(SettingsRefusal::Invalid));
        assert_eq!(
            give(&mut m, &PHONE, &good, NOW + MAX_LIFETIME_MS + 1),
            Err(SettingsRefusal::Expired)
        );
        let long = SettingsDoc {
            expires_ms: good.expires_ms + 2,
            ..good.clone()
        };
        assert_eq!(give(&mut m, &PHONE, &long, NOW), Err(SettingsRefusal::Expired));
        let big = SignedSettings {
            doc: " ".repeat(MAX_DOC + 1),
            ..sign(&PHONE, &good)
        };
        assert_eq!(check(&big, &RELAY, NOW).unwrap_err(), SettingsRefusal::TooLarge);
        assert!(mailbox(&m).passes.is_empty(), "nothing taken so far");
        give(&mut m, &PHONE, &good, NOW).unwrap();
        assert_eq!(mailbox(&m).passes.len(), 1);
        assert_eq!(mailbox(&m).visibility, Visibility::None);
    }

    #[test]
    fn the_newest_of_several_devices_counts_and_a_wrong_clock_can_catch_up() {
        let mut m = store(&[&PHONE, &TABLET], NOW);
        let set = |d: &[u8; 32], n: u8, at| SettingsDoc {
            passes: passes(n),
            ..doc(d, at)
        };
        give(&mut m, &PHONE, &set(&PHONE, 1, NOW + 1_000), NOW + 1_000).unwrap();
        // The tablet's clock is an hour behind: refused, and told what to be newer than.
        let now = NOW + 60_000;
        assert_eq!(
            give(&mut m, &TABLET, &set(&TABLET, 2, now - 3_600_000), now),
            Err(SettingsRefusal::Old)
        );
        let held = m.settings_at(&doc(&PHONE, 0).mailbox, &hex::encode(&crate::ed::public(&TABLET)));
        assert_eq!(held, NOW + 1_000);
        give(&mut m, &TABLET, &set(&TABLET, 2, held + 1), now).unwrap();
        assert!(mailbox(&m).passes.contains(&hex::encode(&[2; 32])));
        // The phone's earlier document shown again changes nothing.
        assert_eq!(
            give(&mut m, &PHONE, &set(&PHONE, 1, NOW + 1_000), now),
            Err(SettingsRefusal::Old)
        );
        // Far ahead isn't taken, or no other device could ever be newer.
        assert_eq!(
            give(&mut m, &PHONE, &set(&PHONE, 3, now + MAX_SKEW_MS + 1), now),
            Err(SettingsRefusal::Future)
        );
        // Signed at the same moment: the same one wins whatever the order.
        let (a, b) = (set(&PHONE, 4, now), set(&TABLET, 5, now));
        let mut other = m.clone();
        let _ = (give(&mut m, &PHONE, &a, now), give(&mut m, &TABLET, &b, now));
        let _ = (
            give(&mut other, &TABLET, &b, now),
            give(&mut other, &PHONE, &a, now),
        );
        assert_eq!(mailbox(&m).passes, mailbox(&other).passes);
        // A registration in the phone's own session is newer than what was signed before it.
        let c = verify_device_cert(&cert(&PHONE), now).unwrap();
        m.register(&c, Some(&passes(6).unwrap()), false, now + 5_000)
            .unwrap();
        assert_eq!(
            give(&mut m, &TABLET, &set(&TABLET, 7, now + 4_000), now + 6_000),
            Err(SettingsRefusal::Old)
        );
        assert!(mailbox(&m).passes.contains(&hex::encode(&[6; 32])));
    }

    #[test]
    fn a_time_far_ahead_blocks_nobody_for_good() {
        // The relay's own clock was a year ahead when the phone registered and changed something.
        let wrong = NOW + 365 * DAY;
        let mut m = store(&[&PHONE], wrong);
        let set = |n: u8, at| SettingsDoc {
            passes: passes(n),
            ..doc(&PHONE, at)
        };
        give(&mut m, &PHONE, &set(1, wrong + 1), wrong + 1).unwrap();
        // Set right again: the next document counts, and so does the order from then on.
        give(&mut m, &PHONE, &set(2, NOW), NOW).unwrap();
        assert!(mailbox(&m).passes.contains(&hex::encode(&[2; 32])));
        assert_eq!(
            give(&mut m, &PHONE, &set(3, NOW - 1), NOW + 5),
            Err(SettingsRefusal::Old)
        );
        // A phone two minutes ahead holds another device up for those two minutes only.
        let ahead = NOW + MAX_SKEW_MS;
        give(&mut m, &PHONE, &set(4, ahead), NOW + 5).unwrap();
        assert_eq!(
            give(&mut m, &PHONE, &set(5, NOW + 10), NOW + 10),
            Err(SettingsRefusal::Old)
        );
        give(&mut m, &PHONE, &set(5, ahead + 1), ahead + 1).unwrap();
        assert!(mailbox(&m).passes.contains(&hex::encode(&[5; 32])));
    }

    #[test]
    fn it_renews_a_registration_but_makes_none_and_replaying_extends_nothing() {
        let mut m = store(&[&PHONE], NOW);
        assert_eq!(
            give(&mut m, &TABLET, &doc(&TABLET, NOW), NOW),
            Err(SettingsRefusal::NotRegistered)
        );
        let mut empty = Mailboxes::new(Limits::default());
        assert_eq!(
            give(&mut empty, &PHONE, &doc(&PHONE, NOW), NOW),
            Err(SettingsRefusal::NotRegistered)
        );
        let d = doc(&PHONE, NOW + 10 * DAY);
        give(&mut m, &PHONE, &d, NOW + 10 * DAY).unwrap();
        let later = NOW + 20 * DAY;
        assert_eq!(
            give(&mut m, &PHONE, &d, later),
            Err(SettingsRefusal::Old),
            "no longer for being shown again"
        );
        let device = hex::encode(&crate::ed::public(&PHONE));
        assert!(
            m.may_delegate(&d.mailbox, &device, later, later),
            "14 days from the document"
        );
        let late = NOW + 25 * DAY;
        assert_eq!(
            give(&mut m, &PHONE, &doc(&PHONE, late), late),
            Err(SettingsRefusal::NotRegistered)
        );
    }

    #[test]
    fn a_removed_device_is_out_and_only_the_root_key_removes() {
        let mut m = store(&[&PHONE, &TABLET], NOW);
        let tablet = crate::ed::public(&TABLET);
        // The tablet can't remove the phone: its own key isn't the root key.
        let forged = sign_notice(&TABLET, &crate::ed::public(&PHONE), 1, NOW);
        let d = SettingsDoc {
            removed: vec![hex::encode(&forged)],
            ..doc(&TABLET, NOW + 1)
        };
        assert_eq!(give(&mut m, &TABLET, &d, NOW + 1), Err(SettingsRefusal::Invalid));
        let notice = sign_notice(&ROOT, &tablet, 1, NOW);
        let d = SettingsDoc {
            removed: vec![hex::encode(&notice)],
            ..doc(&PHONE, NOW + 2)
        };
        give(&mut m, &PHONE, &d, NOW + 2).unwrap();
        let now = NOW + 10_000;
        let mine = SettingsDoc {
            passes: passes(9),
            ..doc(&TABLET, now)
        };
        assert_eq!(give(&mut m, &TABLET, &mine, now), Err(SettingsRefusal::Removed));
        let c = verify_device_cert(&cert(&TABLET), now).unwrap();
        assert_eq!(m.register(&c, None, false, now).unwrap_err(), Refusal::Removed);
        assert!(!m.may_delegate(&d.mailbox, &hex::encode(&tablet), now, now));
        assert!(m.is_removed(&d.mailbox, &hex::encode(&tablet)));
    }

    #[test]
    fn a_pinned_post_quantum_key_must_sign_too() {
        let mut m = Mailboxes::new(Limits::default());
        let c = verify_device_cert(&cert(&PHONE), NOW).unwrap();
        let (key, _) = crate::pq::sign_register(&PHONE, &RELAY, &[0; 32]);
        m.register_pq(&c, Some(&key), None, false, NOW).unwrap();
        let mut s = sign(&PHONE, &doc(&PHONE, NOW + 1));
        let sig = std::mem::take(&mut s.pq_sig);
        let bare = check(&s, &RELAY, NOW + 1).unwrap();
        assert_eq!(m.take_settings(&bare, NOW + 1), Err(SettingsRefusal::Invalid));
        s.pq_sig = sig;
        m.take_settings(&check(&s, &RELAY, NOW + 1).unwrap(), NOW + 1)
            .unwrap();
    }
}
