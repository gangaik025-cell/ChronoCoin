//! Deterministic HD seed-phrase derivation for ChronoCoin (`v1` secp256k1 & `v2` ML-DSA-65 seed material).
//!
//! Uses RFC 2104 HMAC-SHA256 and RFC 2898 PBKDF2-HMAC-SHA256 (2,048 rounds, matching BIP-39 stretching)
//! with zero extra dependencies.
//!
//! NOTE (honest limit):
//! - `v1` (`secp256k1`) produces a full deterministic signing key, SPKI DER pubkey, and `lc1v1_` address.
//! - `v2` (`ML-DSA-65`) currently derives deterministic 32-byte keygen seed material (`ξ`) only,
//!   because standard `liboqs` `OQS_SIG_keypair` draws from OS RNG rather than a caller seed.
//!   A future seeded `KeyGen_internal(ξ)` binding can consume `derive_v2_key_seed` directly.

use k256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};

use crate::crypto::encode_address;

pub const DEFAULT_SEED_ITERATIONS: u32 = 2_048;

/// Uncompressed secp256k1 SubjectPublicKeyInfo (SPKI) DER prefix (23 bytes + 65-byte point = 88 bytes).
const SECP256K1_SPKI_UNCOMPRESSED_PREFIX: [u8; 23] = [
    0x30, 0x56, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x0a, 0x03, 0x42, 0x00,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hk = sha256(key);
        k_pad[..32].copy_from_slice(&hk);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// RFC 2898 PBKDF2-HMAC-SHA256 producing a 32-byte derived key.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = iterations.max(1);
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut dk = u;
    for _ in 1..iters {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            dk[i] ^= u[i];
        }
    }
    dk
}

/// Normalize whitespace and stretch a recovery phrase + optional passphrase into a 32-byte master seed.
pub fn seed_from_phrase(phrase: &str, passphrase: &str) -> [u8; 32] {
    let normalized = phrase
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    let mut salt = Vec::with_capacity(17 + passphrase.len());
    salt.extend_from_slice(b"chronocoin-hd-v1:");
    salt.extend_from_slice(passphrase.as_bytes());
    pbkdf2_hmac_sha256(normalized.as_bytes(), &salt, DEFAULT_SEED_ITERATIONS)
}

/// Domain-separated child seed: `HMAC-SHA256(master, "cc-hd-v1" || sig_ver || account || index)`.
pub fn derive_child_seed(
    master_seed: &[u8; 32],
    sig_version: u16,
    account: u32,
    index: u32,
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(8 + 2 + 4 + 4);
    msg.extend_from_slice(b"cc-hd-v1");
    msg.extend_from_slice(&sig_version.to_le_bytes());
    msg.extend_from_slice(&account.to_le_bytes());
    msg.extend_from_slice(&index.to_le_bytes());
    hmac_sha256(master_seed, &msg)
}

/// Deterministically derive a `v1` (`secp256k1`) signing key, 88-byte SPKI DER pubkey, and `lc1v1_` address.
pub fn derive_v1_account(
    master_seed: &[u8; 32],
    account: u32,
    index: u32,
) -> Result<(SigningKey, Vec<u8>, String), &'static str> {
    let base = derive_child_seed(master_seed, 1, account, index);
    for ctr in 0u32..16 {
        let candidate = if ctr == 0 {
            base
        } else {
            let mut buf = [0u8; 36];
            buf[..32].copy_from_slice(&base);
            buf[32..].copy_from_slice(&ctr.to_le_bytes());
            hmac_sha256(master_seed, &buf)
        };
        if let Ok(sk) = SigningKey::from_bytes((&candidate).into()) {
            let vk = sk.verifying_key();
            let point = vk.to_encoded_point(false);
            let mut spki = Vec::with_capacity(88);
            spki.extend_from_slice(&SECP256K1_SPKI_UNCOMPRESSED_PREFIX);
            spki.extend_from_slice(point.as_bytes());
            let addr = encode_address(1, &spki);
            return Ok((sk, spki, addr));
        }
    }
    Err("failed to derive valid secp256k1 scalar")
}

/// Deterministically derive 32-byte ML-DSA-65 (`sig_version=2`) keygen seed material (`ξ`).
pub fn derive_v2_key_seed(master_seed: &[u8; 32], account: u32, index: u32) -> [u8; 32] {
    derive_child_seed(master_seed, 2, account, index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::verify_ecdsa_secp256k1_low_s;
    use k256::ecdsa::{signature::Signer, Signature};

    #[test]
    fn hmac_sha256_matches_rfc4231_case2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hd_derivation_is_deterministic_and_domain_separated() {
        let phrase = "alpha   beta gamma delta epsilon zeta";
        let s1 = seed_from_phrase(phrase, "pass1");
        let s2 = seed_from_phrase("ALPHA beta gamma delta epsilon zeta", "pass1");
        let s3 = seed_from_phrase(phrase, "pass2");
        assert_eq!(s1, s2);
        assert_ne!(s1, s3);

        let (_, pk0, addr0) = derive_v1_account(&s1, 0, 0).unwrap();
        let (_, pk0_again, addr0_again) = derive_v1_account(&s2, 0, 0).unwrap();
        let (_, _, addr1) = derive_v1_account(&s1, 0, 1).unwrap();
        let (_, _, addr_acct1) = derive_v1_account(&s1, 1, 0).unwrap();

        assert_eq!(pk0.len(), 88);
        assert_eq!(pk0, pk0_again);
        assert_eq!(addr0, addr0_again);
        assert!(addr0.starts_with("lc1v1_"));
        assert_ne!(addr0, addr1);
        assert_ne!(addr0, addr_acct1);

        let v2_a = derive_v2_key_seed(&s1, 0, 0);
        let v2_b = derive_v2_key_seed(&s1, 0, 1);
        let v1_raw = derive_child_seed(&s1, 1, 0, 0);
        assert_ne!(v2_a, v2_b);
        assert_ne!(v2_a, v1_raw); // strict sig_version domain separation
    }

    #[test]
    fn derived_v1_key_signs_and_verifies_low_s() {
        let seed = seed_from_phrase("chronocoin test recovery seed phrase", "");
        let (sk, spki, _) = derive_v1_account(&seed, 0, 0).unwrap();
        let msg = b"chronocoin-hd-sign-check";
        let sig: Signature = sk.sign(msg);
        let low_s_sig = sig.normalize_s().unwrap_or(sig);
        let der = low_s_sig.to_der();
        assert!(verify_ecdsa_secp256k1_low_s(&spki, msg, der.as_bytes()).is_ok());
    }
}
