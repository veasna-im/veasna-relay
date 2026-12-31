//! Post-quantum (ML-DSA-65, FIPS 204) registration signatures (ImCloud Issue #230 stage 2,
//! docs/SPEC.md §6.23.3.1).
//!
//! Every ImCloud device has its own ML-DSA-65 key, derived from its Ed25519 signing seed:
//! `ξ = HKDF-SHA256(salt = "imcloud-mldsa-device-v1", ikm = seed, info = ed25519_pub)`,
//! `(pk, sk) = ML-DSA-65.KeyGen_internal(ξ)` — byte for byte ImCloud's `pq_sig::device_mldsa_pub`.
//! A registration may carry that key and its signature over the same bytes as the Ed25519 one
//! ([`crate::proto::register_msg`], `ctx = "imcloud-relay-register-pq-v1"`). The holder pins the
//! key per device on first use; from then on that device's registrations need it (a forger who
//! broke only Ed25519 can't register the mailbox).

use hkdf::Hkdf;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Signature, VerifyingKey};
use sha2::Sha256;
use zeroize::Zeroizing;

/// ML-DSA-65 public key and signature lengths.
pub const PK_LEN: usize = 1952;
pub const SIG_LEN: usize = 3309;
/// ML-DSA context of a registration signature.
pub const REGISTER_CTX: &[u8] = b"imcloud-relay-register-pq-v1";
const DEVICE_SALT: &[u8] = b"imcloud-mldsa-device-v1";

fn device_key(seed: &[u8; 32]) -> ExpandedSigningKey<MlDsa65> {
    let hk = Hkdf::<Sha256>::new(Some(DEVICE_SALT), seed);
    let mut xi = Zeroizing::new([0u8; 32]);
    hk.expand(&crate::ed::public(seed), &mut *xi)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    ExpandedSigningKey::<MlDsa65>::from_seed(&(*xi).into())
}

/// A device's ML-DSA-65 public key.
pub fn device_public(seed: &[u8; 32]) -> Vec<u8> {
    device_key(seed).verifying_key().encode().as_slice().to_vec()
}

/// Signs a registration: (`pq_key` hex, `pq_sig` hex) for [`crate::proto::MailboxFrame::Register`].
pub fn sign_register(seed: &[u8; 32], relay_id: &[u8; 32], challenge: &[u8; 32]) -> (String, String) {
    let k = device_key(seed);
    let sig = k
        .sign_deterministic(&crate::proto::register_msg(relay_id, challenge), REGISTER_CTX)
        .map(|s| s.encode().as_slice().to_vec())
        .unwrap_or_default();
    (
        crate::hex::encode(k.verifying_key().encode().as_slice()),
        crate::hex::encode(&sig),
    )
}

/// A device's ML-DSA-65 signature over `msg` with context `ctx` (hex).
pub fn sign(seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> String {
    let sig = device_key(seed).sign_deterministic(msg, ctx);
    sig.map(|s| crate::hex::encode(s.encode().as_slice()))
        .unwrap_or_default()
}

/// Checks an ML-DSA-65 signature with context `ctx`.
pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PK_LEN || sig.len() != SIG_LEN {
        return false;
    }
    let (Ok(epk), Ok(esig)) = (
        EncodedVerifyingKey::<MlDsa65>::try_from(pk),
        EncodedSignature::<MlDsa65>::try_from(sig),
    ) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa65>::decode(&esig) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&epk).verify_with_context(msg, ctx, &sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    /// Same derivation as ImCloud's core (its `pq_sig` known-answer test uses this seed).
    #[test]
    fn device_key_matches_imcloud() {
        let pk = device_public(&[9u8; 32]);
        assert_eq!(
            crate::hex::encode(&Sha256::digest(&pk)),
            "fc61c2c23a931f327c32a12fef5bb2b88b7cc076ce0eb4a29a56e00f67d5184d"
        );
        let (pk_hex, sig_hex) = sign_register(&[9u8; 32], &[1; 32], &[2; 32]);
        let msg = crate::proto::register_msg(&[1; 32], &[2; 32]);
        let (pk, sig) = (
            crate::hex::decode(&pk_hex).unwrap(),
            crate::hex::decode(&sig_hex).unwrap(),
        );
        assert!(verify(&pk, &msg, REGISTER_CTX, &sig));
        assert!(!verify(
            &pk,
            &crate::proto::register_msg(&[1; 32], &[3; 32]),
            REGISTER_CTX,
            &sig
        ));
    }
}
