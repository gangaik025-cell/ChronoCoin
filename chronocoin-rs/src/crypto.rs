//! Core hash, versioned address helpers, and pure-Rust ECDSA secp256k1 low-S verification.
//!
//! Matches `SPEC.md` Section 3 and `localchain/crypto.py`.

use k256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

const SECP256K1_SPKI_UNCOMPRESSED_PREFIX: [u8; 23] = [
    0x30, 0x56, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x0a, 0x03, 0x42, 0x00,
];
const SECP256K1_SPKI_COMPRESSED_PREFIX: [u8; 23] = [
    0x30, 0x36, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x0a, 0x03, 0x22, 0x00,
];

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

/// Extract the raw SEC1 EC point bytes from a strict secp256k1 SPKI DER public key.
pub fn extract_secp256k1_spki_point(pub_der: &[u8]) -> Result<&[u8], &'static str> {
    if pub_der.len() == 88 && pub_der.starts_with(&SECP256K1_SPKI_UNCOMPRESSED_PREFIX) {
        return Ok(&pub_der[23..]);
    }
    if pub_der.len() == 56 && pub_der.starts_with(&SECP256K1_SPKI_COMPRESSED_PREFIX) {
        return Ok(&pub_der[23..]);
    }
    Err("ERR_INVALID_CURVE: expected secp256k1 SPKI DER public key")
}

/// Encode a raw SEC1 EC point (33B compressed or 65B uncompressed) as SPKI DER.
pub fn encode_secp256k1_spki_der(ec_point: &[u8]) -> Result<Vec<u8>, &'static str> {
    match ec_point.len() {
        65 => {
            let mut out = Vec::with_capacity(88);
            out.extend_from_slice(&SECP256K1_SPKI_UNCOMPRESSED_PREFIX);
            out.extend_from_slice(ec_point);
            Ok(out)
        }
        33 => {
            let mut out = Vec::with_capacity(56);
            out.extend_from_slice(&SECP256K1_SPKI_COMPRESSED_PREFIX);
            out.extend_from_slice(ec_point);
            Ok(out)
        }
        _ => Err("ERR_INVALID_CURVE: expected 33B or 65B secp256k1 point"),
    }
}

/// Verify a strict ASN.1 DER ECDSA secp256k1 signature with BIP-62/146 low-S enforcement.
pub fn verify_ecdsa_secp256k1_low_s(
    pub_der: &[u8],
    message: &[u8],
    sig_der: &[u8],
) -> Result<(), &'static str> {
    let point = extract_secp256k1_spki_point(pub_der)?;
    let vk = VerifyingKey::from_sec1_bytes(point)
        .map_err(|_| "ERR_MALFORMED_PUBLIC_KEY: invalid secp256k1 point")?;
    let sig = Signature::from_der(sig_der)
        .map_err(|_| "ERR_MALFORMED_SIGNATURE: invalid ASN.1 DER")?;
    if sig.normalize_s().is_some() {
        return Err("ERR_NON_CANONICAL_LOW_S");
    }
    vk.verify(message, &sig)
        .map_err(|_| "ERR_INVALID_SIGNATURE: secp256k1 verification failed")
}
