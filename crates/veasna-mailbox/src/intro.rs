//! First-contact intros (ImCloud docs/SPEC.md §6.23.5, *Intro messages*).
//!
//! Anyone who has your public key (from a QR code, a link code or a contact card) can send you a
//! contact request. A request may carry one short **intro message**, shown to you as a chat with
//! Accept / Decline / Block. To keep intros from becoming spam, one identity may have intros
//! waiting with at most **3 people** at a time. A contact request without an intro message is
//! exempt (it falls under the mailbox's request inbox, as before).
//!
//! The rule is kept by the **sender's home relay**, the one place that sees all of a person's
//! intros: before sending an intro, the sender's app asks it for an **intro ticket**. The relay
//! hands out a ticket only while that person has fewer than 3 open. A ticket names neither the
//! sender nor the recipient: it signs a hash of a random nonce and the recipient's root key, so
//! the issuing relay never learns whom the intro is for, and the ticket is good for that one
//! recipient only. A slot frees when the ticket expires (7 days) or when the sender shows a
//! **release** the recipient's app signed on accepting. A decline frees the slot only at expiry,
//! so the sender can't tell a decline from no answer.
//!
//! The recipient's app shows an intro's text only with a valid ticket from a relay in its signed
//! relay list; without one the request is shown as a plain contact request. The recipient's relay
//! also keeps one waiting intro per sender for each mailbox.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{cert::verify_device_cert, hex, stamp::StampSigner};

/// Domain of the hash an intro ticket signs.
pub const INTRO_HASH_DOMAIN: &[u8] = b"imcloud-intro-v1\0";
/// Signature domain of an intro ticket.
pub const TICKET_DOMAIN: &[u8] = b"imcloud-intro-ticket-v1\0";
/// Signature domain of a release.
pub const RELEASE_DOMAIN: &[u8] = b"imcloud-intro-release-v1\0";
/// How long a ticket (and the slot it holds) lasts.
pub const TICKET_TTL_MS: i64 = 7 * 24 * 3_600_000;
/// Most open tickets per sender.
pub const MAX_OPEN_TICKETS: usize = 3;
/// Longest intro text, in characters (the app's limit; the relay never sees the text).
pub const MAX_INTRO_CHARS: usize = 2000;

/// `SHA-256(INTRO_HASH_DOMAIN ‖ nonce (32) ‖ recipient root key (32))`.
pub fn intro_hash(nonce: &[u8; 32], recipient_root: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(INTRO_HASH_DOMAIN);
    h.update(nonce);
    h.update(recipient_root);
    h.finalize().into()
}

/// A relay's ticket for one intro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroTicket {
    /// The issuing relay's Ed25519 key (its endpoint id), hex.
    pub issuer: String,
    /// [`intro_hash`], hex.
    pub h: String,
    pub issued_ms: i64,
    pub expires_ms: i64,
    pub sig: String,
}

/// `TICKET_DOMAIN ‖ issuer (32) ‖ h (32) ‖ issued_ms (8 BE) ‖ expires_ms (8 BE)`.
fn ticket_msg(issuer: &[u8; 32], h: &[u8; 32], issued_ms: i64, expires_ms: i64) -> Vec<u8> {
    let mut m = TICKET_DOMAIN.to_vec();
    m.extend_from_slice(issuer);
    m.extend_from_slice(h);
    m.extend_from_slice(&issued_ms.to_be_bytes());
    m.extend_from_slice(&expires_ms.to_be_bytes());
    m
}

impl IntroTicket {
    pub fn sign(signer: &dyn StampSigner, h_hex: &str, issued_ms: i64, expires_ms: i64) -> Option<Self> {
        let h = hex::decode_array::<32>(h_hex)?;
        let issuer = signer.holder_public();
        let sig = signer.sign_stamp(&ticket_msg(&issuer, &h, issued_ms, expires_ms));
        Some(IntroTicket {
            issuer: hex::encode(&issuer),
            h: hex::encode(&h),
            issued_ms,
            expires_ms,
            sig: hex::encode(&sig),
        })
    }

    /// Whether the issuer's signature is valid and the ticket hasn't expired at `now_ms`.
    pub fn verify(&self, now_ms: i64) -> bool {
        let (Some(i), Some(h), Some(s)) = (
            hex::decode_array::<32>(&self.issuer),
            hex::decode_array::<32>(&self.h),
            hex::decode_array::<64>(&self.sig),
        ) else {
            return false;
        };
        self.expires_ms > now_ms
            && self.expires_ms - self.issued_ms <= TICKET_TTL_MS
            && crate::ed::verify(&i, &ticket_msg(&i, &h, self.issued_ms, self.expires_ms), &s)
    }

    /// Whether this ticket is for the intro with `nonce` to `recipient_root`.
    pub fn is_for(&self, nonce: &[u8; 32], recipient_root: &[u8; 32]) -> bool {
        hex::decode_array::<32>(&self.h) == Some(intro_hash(nonce, recipient_root))
    }
}

/// An intro riding along with one envelope of a `put`: the ticket, the nonce that ties it to the
/// mailbox's owner, and the sender's pass for this recipient over the envelope id (so the
/// recipient's relay can keep one waiting intro per sender without learning who the sender is).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailIntro {
    /// The envelope's id.
    pub id: String,
    pub ticket: IntroTicket,
    pub nonce: String,
    /// The sender's own pass key for this recipient (`derive_pass_seed(sender root seed,
    /// recipient root)`), signing the envelope id.
    pub pass: crate::pass::MailPass,
}

/// The recipient's release of an intro it accepted, which the sender hands its relay to free the
/// slot early. `sig = Ed25519(recipient device signing key, RELEASE_DOMAIN ‖ h (32))`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroRelease {
    pub h: String,
    pub nonce: String,
    /// The recipient device's 200-byte certificate, hex.
    pub cert: String,
    pub sig: String,
}

fn release_msg(h: &[u8; 32]) -> Vec<u8> {
    let mut m = RELEASE_DOMAIN.to_vec();
    m.extend_from_slice(h);
    m
}

/// Signs a release with the recipient device's signing seed.
pub fn sign_release(device_sign_seed: &[u8; 32], h: &[u8; 32]) -> String {
    hex::encode(&crate::ed::sign(device_sign_seed, &release_msg(h)))
}

impl IntroRelease {
    /// The hash it releases when the certificate is valid, belongs to the recipient the hash
    /// names, and signed it.
    pub fn verify(&self, now_ms: i64) -> Option<[u8; 32]> {
        let h = hex::decode_array::<32>(&self.h)?;
        let nonce = hex::decode_array::<32>(&self.nonce)?;
        let sig = hex::decode_array::<64>(&self.sig)?;
        let c = verify_device_cert(&hex::decode(&self.cert)?, now_ms)?;
        (intro_hash(&nonce, &c.root_pub) == h
            && crate::ed::verify(&c.device_sign_pub, &release_msg(&h), &sig))
        .then_some(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cert::sign_device_cert, stamp::SeedSigner};

    #[test]
    fn ticket_and_release() {
        let relay = SeedSigner([3; 32]);
        let raw = sign_device_cert(&[10; 32], &crate::ed::public(&[11; 32]), &[12; 32], 1, 0, 0);
        let bob = verify_device_cert(&raw, 0).unwrap();
        let nonce = [7u8; 32];
        let h = intro_hash(&nonce, &bob.root_pub);
        let t = IntroTicket::sign(&relay, &hex::encode(&h), 1_000, 1_000 + TICKET_TTL_MS).unwrap();
        assert!(t.verify(2_000));
        assert!(!t.verify(1_000 + TICKET_TTL_MS), "expired");
        assert!(t.is_for(&nonce, &bob.root_pub));
        assert!(!t.is_for(&[8; 32], &bob.root_pub));
        let mut long = t.clone();
        long.expires_ms += 1;
        assert!(!long.verify(2_000), "expiry is signed");

        let rel = IntroRelease {
            h: hex::encode(&h),
            nonce: hex::encode(&nonce),
            cert: hex::encode(&raw),
            sig: sign_release(&[11; 32], &h),
        };
        assert_eq!(rel.verify(2_000), Some(h));
        let forged = IntroRelease {
            sig: sign_release(&[99; 32], &h),
            ..rel.clone()
        };
        assert_eq!(forged.verify(2_000), None, "only the recipient's device");
        let other = sign_device_cert(&[20; 32], &crate::ed::public(&[21; 32]), &[22; 32], 1, 0, 0);
        let wrong = IntroRelease {
            cert: hex::encode(&other),
            sig: sign_release(&[21; 32], &h),
            ..rel
        };
        assert_eq!(wrong.verify(2_000), None, "only the recipient the hash names");
    }

    /// Fixed vector, checked byte for byte by ImCloud's core.
    #[test]
    fn intro_hash_vector() {
        assert_eq!(hex::encode(&intro_hash(&[1; 32], &[2; 32])), INTRO_HASH_VECTOR);
    }

    /// intro_hash([1; 32], [2; 32]).
    pub(crate) const INTRO_HASH_VECTOR: &str =
        "711db75a1d267c43f580f90a417ccb106a66cd9b04b86a56858fc677ed607f19";
}
