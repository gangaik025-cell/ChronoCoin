//! Core hash and versioned address helpers from SPEC.md Section 3.
//!
//! Signature verification (secp256k1 low-S, ML-DSA-65 via liboqs) and RandomX
//! FFI bindings are planned next milestones on top of this crate.

use sha2::{Digest, Sha256};

/// Double SHA-256: `SHA256(SHA256(data))`.
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    second.into()
}

/// Encode a versioned ChronoCoin address: `lc1v<sig_version>_<20B_hash_hex><4B_checksum_hex>`.
pub fn encode_address(sig_version: u8, pubkey_bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update([sig_version]);
    h.update(pubkey_bytes);
    let digest = h.finalize();
    let body = &digest[..20];

    let mut check_input = Vec::with_capacity(21);
    check_input.push(sig_version);
    check_input.extend_from_slice(body);
    let checksum = &sha256d(&check_input)[..4];

    format!(
        "lc1v{}_{}{}",
        sig_version,
        hex::encode(body),
        hex::encode(checksum)
    )
}

/// Validate a versioned ChronoCoin address checksum and return `(sig_version, body_20B)`.
pub fn verify_address(addr: &str) -> Option<(u8, [u8; 20])> {
    let rest = addr.strip_prefix("lc1v")?;
    let (ver_str, suffix) = rest.split_once('_')?;
    let sig_version: u8 = ver_str.parse().ok()?;
    if suffix.len() != 48 {
        return None;
    }
    let raw = hex::decode(suffix).ok()?;
    if raw.len() != 24 {
        return None;
    }
    let body: [u8; 20] = raw[..20].try_into().unwrap();
    let given_checksum = &raw[20..24];

    let mut check_input = Vec::with_capacity(21);
    check_input.push(sig_version);
    check_input.extend_from_slice(&body);
    let expected = sha256d(&check_input);
    if &expected[..4] != given_checksum {
        return None;
    }
    Some((sig_version, body))
}
