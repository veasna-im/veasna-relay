//! Transit stamps (ImCloud Issue #325 stage 3, docs/SPEC.md §6.23.17.3).
//!
//! An envelope's id is the hash of its contents and the envelope is signed, so a holder can't
//! write anything into it. Instead each holder (a relay's mailbox, a Mini LAN Agent, a mailbox
//! helper) signs small **stamps** kept beside the envelope: when it took the envelope and when
//! the recipient's device fetched it. The recipient gets them with the mail, the sender can ask
//! for them, and both apps show the route. A stamp names the holder's key, never a person.

use serde::{Deserialize, Serialize};

use crate::hex;

/// Signature domain of a stamp.
pub const STAMP_DOMAIN: &[u8] = b"imcloud-transit-stamp-v1\0";

/// What a holder saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StampEvent {
    /// The holder took the envelope and holds it for the recipient.
    Held,
    /// A device of the recipient fetched it.
    Fetched,
    /// The holder passed it on to another holder (an agent to a peer agent).
    Forwarded,
}

impl StampEvent {
    fn byte(self) -> u8 {
        match self {
            StampEvent::Held => 1,
            StampEvent::Fetched => 2,
            StampEvent::Forwarded => 3,
        }
    }
}

/// One signed stamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitStamp {
    /// The holder's Ed25519 key (hex): a relay's endpoint id or an agent's key.
    pub holder: String,
    /// The envelope id (hex).
    pub env: String,
    pub ev: StampEvent,
    pub at_ms: i64,
    pub sig: String,
}

/// Signs stamps with the holder's key.
pub trait StampSigner {
    fn holder_public(&self) -> [u8; 32];
    fn sign_stamp(&self, msg: &[u8]) -> [u8; 64];
}

/// A holder key given as a 32-byte Ed25519 seed.
pub struct SeedSigner(pub [u8; 32]);

impl StampSigner for SeedSigner {
    fn holder_public(&self) -> [u8; 32] {
        crate::ed::public(&self.0)
    }
    fn sign_stamp(&self, msg: &[u8]) -> [u8; 64] {
        crate::ed::sign(&self.0, msg)
    }
}

/// `STAMP_DOMAIN ‖ holder (32) ‖ env id (32) ‖ event (1) ‖ at_ms (8 BE)`.
fn stamp_msg(holder: &[u8; 32], env: &[u8; 32], ev: StampEvent, at_ms: i64) -> Vec<u8> {
    let mut m = STAMP_DOMAIN.to_vec();
    m.extend_from_slice(holder);
    m.extend_from_slice(env);
    m.push(ev.byte());
    m.extend_from_slice(&at_ms.to_be_bytes());
    m
}

impl TransitStamp {
    pub fn sign(signer: &dyn StampSigner, env_id_hex: &str, ev: StampEvent, at_ms: i64) -> Option<Self> {
        let env = hex::decode_array::<32>(env_id_hex)?;
        let holder = signer.holder_public();
        let sig = signer.sign_stamp(&stamp_msg(&holder, &env, ev, at_ms));
        Some(TransitStamp {
            holder: hex::encode(&holder),
            env: hex::encode(&env),
            ev,
            at_ms,
            sig: hex::encode(&sig),
        })
    }

    /// Whether the holder's signature is valid.
    pub fn verify(&self) -> bool {
        let (Some(h), Some(e), Some(s)) = (
            hex::decode_array::<32>(&self.holder),
            hex::decode_array::<32>(&self.env),
            hex::decode_array::<64>(&self.sig),
        ) else {
            return false;
        };
        crate::ed::verify(&h, &stamp_msg(&h, &e, self.ev, self.at_ms), &s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_sign_and_verify() {
        let s = SeedSigner([9; 32]);
        let id = "12".repeat(32);
        let st = TransitStamp::sign(&s, &id, StampEvent::Held, 42).unwrap();
        assert!(st.verify());
        let json = serde_json::to_string(&st).unwrap();
        assert!(json.contains("\"ev\":\"held\""));
        let mut moved = st.clone();
        moved.at_ms = 43;
        assert!(!moved.verify(), "time is signed");
        let mut other = st.clone();
        other.ev = StampEvent::Fetched;
        assert!(!other.verify(), "event is signed");
        assert!(TransitStamp::sign(&s, "nothex", StampEvent::Held, 1).is_none());
    }
}
