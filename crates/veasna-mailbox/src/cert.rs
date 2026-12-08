//! ImCloud device certificates and mailbox tags (docs/SPEC.md §6.23.2).

use sha2::{Digest, Sha256};

const MAGIC: &[u8; 16] = b"imcloud-dcert-v1";
/// A certificate is 200 bytes: 136 signed + the root's 64-byte signature.
pub const CERT_LEN: usize = 200;
const BODY_LEN: usize = 136;

/// A verified device certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCert {
    pub root_pub: [u8; 32],
    pub device_sign_pub: [u8; 32],
    pub device_enc_pub: [u8; 32],
    pub seq: u64,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
}

/// Parses and checks a 200-byte certificate:
/// `"imcloud-dcert-v1" ‖ root_pub ‖ device_sign_pub ‖ device_enc_pub ‖ seq (8 BE) ‖
/// issued_at_ms (8 BE) ‖ expires_at_ms (8 BE) ‖ root_sig (64)`.
/// With `now_ms > 0`, an expired certificate is refused.
pub fn verify_device_cert(raw: &[u8], now_ms: i64) -> Option<DeviceCert> {
    if raw.len() != CERT_LEN || &raw[..16] != MAGIC {
        return None;
    }
    let k = |a: usize| -> [u8; 32] { raw[a..a + 32].try_into().unwrap() };
    let n = |a: usize| -> [u8; 8] { raw[a..a + 8].try_into().unwrap() };
    let c = DeviceCert {
        root_pub: k(16),
        device_sign_pub: k(48),
        device_enc_pub: k(80),
        seq: u64::from_be_bytes(n(112)),
        issued_at_ms: i64::from_be_bytes(n(120)),
        expires_at_ms: i64::from_be_bytes(n(128)),
    };
    let sig: [u8; 64] = raw[BODY_LEN..].try_into().unwrap();
    if c.seq == 0 || !crate::ed::verify(&c.root_pub, &raw[..BODY_LEN], &sig) {
        return None;
    }
    if now_ms > 0 && c.expires_at_ms > 0 && now_ms > c.expires_at_ms {
        return None;
    }
    Some(c)
}

/// Builds and signs a certificate (tests and tools).
pub fn sign_device_cert(
    root_seed: &[u8; 32],
    device_sign_pub: &[u8; 32],
    device_enc_pub: &[u8; 32],
    seq: u64,
    issued_at_ms: i64,
    expires_at_ms: i64,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(CERT_LEN);
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&crate::ed::public(root_seed));
    b.extend_from_slice(device_sign_pub);
    b.extend_from_slice(device_enc_pub);
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(&issued_at_ms.to_be_bytes());
    b.extend_from_slice(&expires_at_ms.to_be_bytes());
    let sig = crate::ed::sign(root_seed, &b);
    b.extend_from_slice(&sig);
    b
}

/// The opaque mailbox tag of a person: `SHA-256("imcloud-mailbox-v1\0" ‖ root_pub)`.
pub fn mailbox_tag(root_pub: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"imcloud-mailbox-v1\0");
    h.update(root_pub);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_round_trip_and_tampering() {
        let root = [1u8; 32];
        let raw = sign_device_cert(&root, &[2; 32], &[3; 32], 1, 1000, 5000);
        let c = verify_device_cert(&raw, 2000).unwrap();
        assert_eq!(c.root_pub, crate::ed::public(&root));
        assert!(verify_device_cert(&raw, 6000).is_none(), "expired");
        let mut bad = raw.clone();
        bad[60] ^= 1;
        assert!(verify_device_cert(&bad, 0).is_none(), "tampered");
        assert!(
            verify_device_cert(&sign_device_cert(&root, &[2; 32], &[3; 32], 0, 0, 0), 0).is_none(),
            "seq 0"
        );
    }
}
