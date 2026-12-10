//! Mailbox frames of the ImCloud relay protocol, version 2 (`imcloud/relay/1` ALPN, see
//! `PROTOCOL.md`). Each frame is JSON with a `t` field; the relay's framing carries it.

use serde::{Deserialize, Serialize};

use crate::{
    hex,
    intro::{IntroRelease, IntroTicket, MailIntro},
    pass::MailPass,
    stamp::TransitStamp,
    store::OpenTicket,
};

/// Protocol version that adds the mailbox.
pub const MAILBOX_VERSION: u32 = 2;
/// Largest frame once version 2 is agreed (mail carries whole envelopes).
pub const MAX_FRAME_V2: usize = 1024 * 1024;
/// Most envelopes in one `put`, and most returned by one `fetch`.
pub const MAX_PUT: usize = 64;
pub const MAX_FETCH: usize = 200;
/// Longest `wait`.
pub const MAX_WAIT_MS: u64 = 25_000;
/// Signature domain of a registration.
pub const REGISTER_DOMAIN: &[u8] = b"imcloud-relay-register-v1\0";

/// What a device signs to register its mailbox on one relay in one session:
/// `REGISTER_DOMAIN ‖ relay endpoint id (32) ‖ challenge (32)`, the challenge coming from `welcome`.
pub fn register_msg(relay_id: &[u8; 32], challenge: &[u8; 32]) -> Vec<u8> {
    let mut m = REGISTER_DOMAIN.to_vec();
    m.extend_from_slice(relay_id);
    m.extend_from_slice(challenge);
    m
}

/// Signs a registration with the device's signing seed (the key in its certificate).
pub fn sign_register(device_sign_seed: &[u8; 32], relay_id: &[u8; 32], challenge: &[u8; 32]) -> String {
    hex::encode(&crate::ed::sign(
        device_sign_seed,
        &register_msg(relay_id, challenge),
    ))
}

/// One piece of mail handed to its owner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailItem {
    pub seq: u64,
    pub envelope: serde_json::Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stamps: Vec<TransitStamp>,
}

/// What became of one envelope of a `put`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutItem {
    pub id: String,
    pub ok: bool,
    /// Why it was refused (`full`, `not_registered`, `no_pass`, `rate_limited`, `invalid`, `duplicate`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp: Option<TransitStamp>,
}

/// Mailbox frames (client → relay and relay → client).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum MailboxFrame {
    /// Register the caller's own mailbox. `cert`: its 200-byte device certificate (hex); `sig`:
    /// that device's signature over [`register_msg`]. `passes`: the public halves of the contact
    /// passes it accepts (`None` keeps the earlier list). `visitor`: a visitor's registration on a
    /// local assist relay (expires after an hour). `pq_key` / `pq_sig`: see below.
    Register {
        cert: String,
        sig: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passes: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        visitor: bool,
        /// The device's ML-DSA-65 key (hex) and its signature (hex) over [`register_msg`]
        /// ([`crate::pq`]). Pinned per device on first use; then required. Older clients send none.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pq_key: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pq_sig: String,
    },
    Registered {
        mailbox: String,
        root: String,
        expires_after_ms: i64,
        secured: bool,
        passes: usize,
    },
    /// Leave mail. `passes`: a pass signature for each envelope that has one. `intros`: the
    /// intro ticket of each envelope that carries an intro message (relays without the `intro`
    /// feature ignore the field and take it as a plain request).
    Put {
        envelopes: Vec<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        passes: Vec<MailPass>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        intros: Vec<MailIntro>,
    },
    PutResult {
        items: Vec<PutItem>,
    },
    /// Fetch mail of a mailbox this session registered, after `since_seq`, deleting `ack` first.
    Fetch {
        mailbox: String,
        #[serde(default)]
        since_seq: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ack: Vec<String>,
    },
    /// Like `fetch`, but waits up to `wait_ms` (≤ 25 s) for mail when there is none.
    Wait {
        mailbox: String,
        #[serde(default)]
        since_seq: u64,
        wait_ms: u64,
    },
    Mail {
        mailbox: String,
        items: Vec<MailItem>,
        next_seq: u64,
    },
    /// A sender asking where its mail is: the stamps held for these envelope ids.
    Stamps {
        ids: Vec<String>,
    },
    StampList {
        stamps: Vec<TransitStamp>,
    },
    /// Intro feature: a ticket for one intro of the owner of `mailbox` (registered in this
    /// session), `h` being [`crate::intro::intro_hash`]. Refused with `intro_limit` while they
    /// hold 3 open tickets.
    IntroTicket {
        mailbox: String,
        h: String,
    },
    IntroTicketOk {
        ticket: IntroTicket,
        open: Vec<OpenTicket>,
    },
    /// The open tickets of `mailbox` (registered in this session).
    IntroOpen {
        mailbox: String,
    },
    /// Frees tickets of `mailbox` (registered in this session) with the releases of recipients
    /// who accepted; answered with `intro_open_list`.
    IntroRelease {
        mailbox: String,
        releases: Vec<IntroRelease>,
    },
    IntroOpenList {
        open: Vec<OpenTicket>,
    },
    /// The owner of `mailbox` (registered in this session) answered intros from these senders'
    /// pass keys, so each may send a new one.
    IntroDone {
        mailbox: String,
        keys: Vec<String>,
    },
    IntroDoneOk {
        cleared: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_tagged_json() {
        let f = MailboxFrame::Fetch {
            mailbox: "ab".into(),
            since_seq: 3,
            ack: vec![],
        };
        let s = serde_json::to_string(&f).unwrap();
        assert_eq!(s, r#"{"t":"fetch","mailbox":"ab","since_seq":3}"#);
        let back: MailboxFrame =
            serde_json::from_str(r#"{"t":"wait","mailbox":"ab","wait_ms":5,"extra":1}"#).unwrap();
        assert_eq!(
            back,
            MailboxFrame::Wait {
                mailbox: "ab".into(),
                since_seq: 0,
                wait_ms: 5
            }
        );
    }
}
