//! Anonymous contact passes (ImCloud Issue #319 task 15, docs/SPEC.md §6.23.8.5).
//!
//! When Bob approves Alice, Bob's app derives a **pass seed** for her from Bob's root seed and
//! Alice's root key, so every device of Bob's computes the same pass without syncing, and hands
//! it to Alice inside end-to-end encrypted mail. Bob's mailbox registration lists only the passes'
//! public halves: random-looking keys, no names. Alice signs the id of each envelope she leaves
//! with her pass. A secured mailbox takes mail only under a listed pass, plus a small request
//! inbox for everyone else.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::hex;

/// HKDF salt for pass seeds.
pub const PASS_SALT: &[u8] = b"imcloud-contact-pass-v1";
/// Signature domain for a pass over an envelope id.
pub const PASS_SIG_DOMAIN: &[u8] = b"imcloud-mailbox-pass-v1\0";

/// The pass seed `owner` gives contact `contact_root` (HKDF-SHA256, salt [`PASS_SALT`],
/// ikm = owner's root seed, info = contact's root key).
pub fn derive_pass_seed(owner_root_seed: &[u8; 32], contact_root: &[u8; 32]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(PASS_SALT), owner_root_seed);
    let mut out = [0u8; 32];
    hk.expand(contact_root, &mut out)
        .expect("32 bytes is a valid HKDF output length");
    out
}

/// The public half the owner registers for a pass seed.
pub fn pass_public(seed: &[u8; 32]) -> [u8; 32] {
    crate::ed::public(seed)
}

fn pass_msg(env_id_hex: &str) -> Option<Vec<u8>> {
    let id = hex::decode_array::<32>(env_id_hex)?;
    let mut m = PASS_SIG_DOMAIN.to_vec();
    m.extend_from_slice(&id);
    Some(m)
}

/// The sender's signature with its pass over an envelope id.
pub fn sign_with_pass(seed: &[u8; 32], env_id_hex: &str) -> Option<[u8; 64]> {
    pass_msg(env_id_hex).map(|m| crate::ed::sign(seed, &m))
}

/// Checks a pass signature over an envelope id.
pub fn verify_pass(pass_pub: &[u8; 32], env_id_hex: &str, sig: &[u8; 64]) -> bool {
    pass_msg(env_id_hex).is_some_and(|m| crate::ed::verify(pass_pub, &m, sig))
}

/// A pass signature riding along with one envelope (ImCloud's `RelayPass`, same JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailPass {
    /// The envelope's id.
    pub id: String,
    /// The pass's public key (hex).
    pub pass_pub_hex: String,
    pub sig_hex: String,
}

impl MailPass {
    pub fn new(seed: &[u8; 32], env_id_hex: &str) -> Option<Self> {
        let sig = sign_with_pass(seed, env_id_hex)?;
        Some(MailPass {
            id: env_id_hex.trim().to_lowercase(),
            pass_pub_hex: hex::encode(&pass_public(seed)),
            sig_hex: hex::encode(&sig),
        })
    }

    /// The pass's public key when its signature over `env_id_hex` is valid.
    pub fn valid_for(&self, env_id_hex: &str) -> Option<[u8; 32]> {
        if !self.id.trim().eq_ignore_ascii_case(env_id_hex.trim()) {
            return None;
        }
        let pk = hex::decode_array::<32>(&self.pass_pub_hex)?;
        let sig = hex::decode_array::<64>(&self.sig_hex)?;
        verify_pass(&pk, env_id_hex, &sig).then_some(pk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed vector: ImCloud's core checks it gives the same bytes (`core/src/agent/mailbox_helper.rs`).
    #[test]
    fn pass_vector() {
        let owner = [5u8; 32];
        let alice = crate::ed::public(&[6u8; 32]);
        let seed = derive_pass_seed(&owner, &alice);
        let id = "ab".repeat(32);
        let p = MailPass::new(&seed, &id).unwrap();
        assert_eq!(p.valid_for(&id), Some(pass_public(&seed)));
        assert_eq!(p.valid_for(&"cd".repeat(32)), None);
        assert_ne!(seed, derive_pass_seed(&owner, &crate::ed::public(&[7u8; 32])));
        assert!(MailPass::new(&seed, "zz").is_none());
        assert_eq!(hex::encode(&seed), PASS_VECTOR_SEED, "pass seed vector");
    }

    /// derive_pass_seed([5; 32], ed25519_public([6; 32])).
    pub(crate) const PASS_VECTOR_SEED: &str =
        "d822e9eb11c2af4a1cfbc7f11a1e631d0acc90c364437072db7d1a9ce5c937ed";
}
