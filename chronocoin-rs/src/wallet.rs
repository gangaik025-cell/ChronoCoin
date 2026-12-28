//! Deterministic HD seed-phrase derivation and BIP-39 English mnemonic validation for ChronoCoin
//! (`v1` secp256k1 & `v2` ML-DSA-65 seed material).
//!
//! Uses RFC 2104 HMAC-SHA256, RFC 2898 PBKDF2-HMAC-SHA256 (2,048 rounds, matching BIP-39 stretching),
//! and the embedded canonical 2,048-word BIP-39 English wordlist with zero extra dependencies.
//!
//! NOTE:
//! - `v1` (`secp256k1`) produces a deterministic signing key, SPKI DER pubkey, and `lc1v1_` address.
//! - `v2` (`ML-DSA-65` / NIST FIPS 204) derives a deterministic 32-byte seed `ξ` and expands the
//!   full 1,952B public key, 4,032B secret key, and `lc1v2_` address via pure-Rust
//!   `fips204::ml_dsa_65::KG::keygen_from_seed` (`ML-DSA.KeyGen_internal(ξ)`).
//!   (The `fips204` crate is experimental and not independently audited; cross-checked against
//!   native `liboqs` verification in unit tests.)

use std::sync::OnceLock;

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use k256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};

use crate::crypto::encode_address;

pub const DEFAULT_SEED_ITERATIONS: u32 = 2_048;

const BIP39_ENGLISH_RAW: &str = include_str!("bip39_english.txt");

fn bip39_wordlist() -> &'static Vec<&'static str> {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| BIP39_ENGLISH_RAW.lines().collect())
}

fn bip39_word_index(word: &str) -> Option<u16> {
    bip39_wordlist()
        .binary_search(&word)
        .ok()
        .and_then(|i| u16::try_from(i).ok())
}

/// Validate a 12/15/18/21/24-word BIP-39 English mnemonic (wordlist membership + SHA-256 checksum)
/// and return the decoded entropy bytes (16/20/24/28/32 bytes).
pub fn validate_bip39_mnemonic(phrase: &str) -> Result<Vec<u8>, &'static str> {
    let words: Vec<String> = phrase
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let n = words.len();
    if !matches!(n, 12 | 15 | 18 | 21 | 24) {
        return Err("invalid BIP-39 word count (expected 12, 15, 18, 21, or 24)");
    }

    let total_bits = n * 11;
    let checksum_bits = n / 3;
    let entropy_bits = total_bits - checksum_bits;
    let entropy_len = entropy_bits / 8;

    let mut bits = Vec::with_capacity(total_bits);
    for word in &words {
        let idx = bip39_word_index(word).ok_or("unknown BIP-39 word")?;
        for shift in (0..11).rev() {
            bits.push(((idx >> shift) & 1) as u8);
        }
    }

    let mut entropy = vec![0u8; entropy_len];
    for (i, bit) in bits[..entropy_bits].iter().enumerate() {
        entropy[i / 8] |= bit << (7 - (i % 8));
    }

    let hash = sha256(&entropy);
    let expected_cs = hash[0] >> (8 - checksum_bits);
    let mut got_cs: u8 = 0;
    for &bit in &bits[entropy_bits..] {
        got_cs = (got_cs << 1) | bit;
    }
    if got_cs != expected_cs {
        return Err("invalid BIP-39 checksum");
    }

    Ok(entropy)
}

/// Encode 16/20/24/28/32 bytes of entropy into a canonical BIP-39 English mnemonic phrase.
pub fn entropy_to_bip39_mnemonic(entropy: &[u8]) -> Result<String, &'static str> {
    let entropy_len = entropy.len();
    if !matches!(entropy_len, 16 | 20 | 24 | 28 | 32) {
        return Err("invalid BIP-39 entropy length (expected 16, 20, 24, 28, or 32 bytes)");
    }

    let entropy_bits = entropy_len * 8;
    let checksum_bits = entropy_bits / 32;
    let hash = sha256(entropy);

    let mut bits = Vec::with_capacity(entropy_bits + checksum_bits);
    for &byte in entropy {
        for shift in (0..8).rev() {
            bits.push((byte >> shift) & 1);
        }
    }
    for shift in (8 - checksum_bits..8).rev() {
        bits.push((hash[0] >> shift) & 1);
    }

    let list = bip39_wordlist();
    let mut words = Vec::with_capacity(bits.len() / 11);
    for chunk in bits.chunks_exact(11) {
        let mut idx: usize = 0;
        for &bit in chunk {
            idx = (idx << 1) | (bit as usize);
        }
        words.push(list[idx]);
    }
    Ok(words.join(" "))
}

/// Validate a BIP-39 English mnemonic (wordlist + checksum) before deriving the 32-byte master seed.
pub fn seed_from_bip39_mnemonic(phrase: &str, passphrase: &str) -> Result<[u8; 32], &'static str> {
    let _entropy = validate_bip39_mnemonic(phrase)?;
    Ok(seed_from_phrase(phrase, passphrase))
}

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

/// Deterministically derive a full `v2` (NIST FIPS 204 **ML-DSA-65**) keypair and `lc1v2_` address
/// via `ML-DSA.KeyGen_internal(ξ)` using the pure-Rust `fips204` crate.
///
/// Returns `(public_key_1952b, secret_key_4032b, address)`.
pub fn derive_v2_account(master_seed: &[u8; 32], account: u32, index: u32) -> (Vec<u8>, Vec<u8>, String) {
    let xi = derive_v2_key_seed(master_seed, account, index);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
    let pk_bytes = pk.into_bytes().to_vec();
    let sk_bytes = sk.into_bytes().to_vec();
    let addr = encode_address(2, &pk_bytes);
    (pk_bytes, sk_bytes, addr)
}

// ---------------------------------------------------------------------------
// Encrypted Keystore (`CK01` binary format, zero extra dependencies)
//
// Format:
//   magic: "CK01" (4B) | version: u16 LE (1) | iterations: u32 LE |
//   salt: 16B | nonce: 16B | ct_len: u32 LE | ciphertext (ct_len B) | mac: 32B
//
// KDF: PBKDF2-HMAC-SHA256 (default 600,000 rounds; block 1 -> enc_key, block 2 -> mac_key).
// Cipher: Counter-mode HMAC-SHA256 PRF keystream XOR.
// Auth: Encrypt-then-MAC (`HMAC-SHA256(mac_key, header..ciphertext)`), constant-time verify.
//
// NOTE (honest limit): Experimental prototype keystore with zero extra crate dependencies.
// Before any real-value use, replace with an audited AEAD (AES-256-GCM / ChaCha20-Poly1305)
// and memory-hard KDF (Argon2id).
// ---------------------------------------------------------------------------

pub const KEYSTORE_MAGIC: [u8; 4] = *b"CK01";
pub const KEYSTORE_VERSION: u16 = 1;
pub const DEFAULT_KEYSTORE_ITERATIONS: u32 = 600_000;
const MAX_KEYSTORE_BYTES: usize = 64 * 1024;
const KEYSTORE_HEADER_LEN: usize = 4 + 2 + 4 + 16 + 16 + 4; // 46 bytes
const KEYSTORE_MAC_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeystoreEntry {
    pub sig_version: u16,
    pub address: String,
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

fn pbkdf2_hmac_sha256_block(password: &[u8], salt: &[u8], iterations: u32, block_idx: u32) -> [u8; 32] {
    let iters = iterations.max(1);
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&block_idx.to_be_bytes());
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

fn derive_keystore_keys(passphrase: &str, salt: &[u8; 16], iterations: u32) -> ([u8; 32], [u8; 32]) {
    let enc_key = pbkdf2_hmac_sha256_block(passphrase.as_bytes(), salt, iterations, 1);
    let mac_key = pbkdf2_hmac_sha256_block(passphrase.as_bytes(), salt, iterations, 2);
    (enc_key, mac_key)
}

fn xor_keystream(enc_key: &[u8; 32], nonce: &[u8; 16], input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; input.len()];
    let mut counter: u64 = 0;
    let mut offset = 0usize;
    let mut msg = [0u8; 24];
    msg[..16].copy_from_slice(nonce);
    while offset < input.len() {
        msg[16..].copy_from_slice(&counter.to_le_bytes());
        let block = hmac_sha256(enc_key, &msg);
        let take = (input.len() - offset).min(32);
        for i in 0..take {
            out[offset + i] = input[offset + i] ^ block[i];
        }
        offset += take;
        counter += 1;
    }
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn encode_keystore_payload(entry: &KeystoreEntry) -> Result<Vec<u8>, &'static str> {
    let addr_bytes = entry.address.as_bytes();
    if entry.public_key.len() > MAX_KEYSTORE_BYTES
        || entry.secret_key.len() > MAX_KEYSTORE_BYTES
        || addr_bytes.len() > 256
    {
        return Err("keystore entry exceeds size bounds");
    }
    let mut buf =
        Vec::with_capacity(2 + 4 + entry.public_key.len() + 4 + entry.secret_key.len() + 2 + addr_bytes.len());
    buf.extend_from_slice(&entry.sig_version.to_le_bytes());
    buf.extend_from_slice(&(entry.public_key.len() as u32).to_le_bytes());
    buf.extend_from_slice(&entry.public_key);
    buf.extend_from_slice(&(entry.secret_key.len() as u32).to_le_bytes());
    buf.extend_from_slice(&entry.secret_key);
    buf.extend_from_slice(&(addr_bytes.len() as u16).to_le_bytes());
    buf.extend_from_slice(addr_bytes);
    if buf.len() > MAX_KEYSTORE_BYTES {
        return Err("keystore payload exceeds MAX_KEYSTORE_BYTES");
    }
    Ok(buf)
}

fn decode_keystore_payload(buf: &[u8]) -> Result<KeystoreEntry, &'static str> {
    let mut off = 0usize;
    if buf.len() < 2 {
        return Err("keystore payload truncated");
    }
    let sig_version = u16::from_le_bytes([buf[0], buf[1]]);
    off += 2;

    if off + 4 > buf.len() {
        return Err("keystore pubkey len truncated");
    }
    let pk_len = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
    off += 4;
    if pk_len > MAX_KEYSTORE_BYTES || off + pk_len > buf.len() {
        return Err("keystore pubkey truncated");
    }
    let public_key = buf[off..off + pk_len].to_vec();
    off += pk_len;

    if off + 4 > buf.len() {
        return Err("keystore secret key len truncated");
    }
    let sk_len = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
    off += 4;
    if sk_len > MAX_KEYSTORE_BYTES || off + sk_len > buf.len() {
        return Err("keystore secret key truncated");
    }
    let secret_key = buf[off..off + sk_len].to_vec();
    off += sk_len;

    if off + 2 > buf.len() {
        return Err("keystore address len truncated");
    }
    let addr_len = u16::from_le_bytes([buf[off], buf[off + 1]]) as usize;
    off += 2;
    if addr_len > 256 || off + addr_len != buf.len() {
        return Err("keystore address invalid length");
    }
    let address = std::str::from_utf8(&buf[off..off + addr_len])
        .map_err(|_| "keystore address invalid utf-8")?
        .to_owned();

    Ok(KeystoreEntry {
        sig_version,
        address,
        public_key,
        secret_key,
    })
}

/// Encrypt a `KeystoreEntry` into the canonical `CK01` binary Encrypt-then-MAC format.
pub fn encrypt_keystore(
    entry: &KeystoreEntry,
    passphrase: &str,
    salt: &[u8; 16],
    nonce: &[u8; 16],
    iterations: u32,
) -> Result<Vec<u8>, &'static str> {
    if passphrase.is_empty() {
        return Err("keystore passphrase must not be empty");
    }
    let iters = iterations.max(1);
    let plaintext = encode_keystore_payload(entry)?;
    let (enc_key, mac_key) = derive_keystore_keys(passphrase, salt, iters);
    let ciphertext = xor_keystream(&enc_key, nonce, &plaintext);

    let mut out = Vec::with_capacity(KEYSTORE_HEADER_LEN + ciphertext.len() + KEYSTORE_MAC_LEN);
    out.extend_from_slice(&KEYSTORE_MAGIC);
    out.extend_from_slice(&KEYSTORE_VERSION.to_le_bytes());
    out.extend_from_slice(&iters.to_le_bytes());
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
    out.extend_from_slice(&ciphertext);

    let mac = hmac_sha256(&mac_key, &out);
    out.extend_from_slice(&mac);
    Ok(out)
}

/// Authenticate (constant-time MAC verify) and decrypt a `CK01` binary keystore.
pub fn decrypt_keystore(raw: &[u8], passphrase: &str) -> Result<KeystoreEntry, &'static str> {
    if raw.len() < KEYSTORE_HEADER_LEN + KEYSTORE_MAC_LEN {
        return Err("keystore file truncated");
    }
    if raw[0..4] != KEYSTORE_MAGIC {
        return Err("invalid keystore magic (expected CK01)");
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != KEYSTORE_VERSION {
        return Err("unsupported keystore version");
    }
    let iterations = u32::from_le_bytes(raw[6..10].try_into().unwrap());
    if iterations == 0 {
        return Err("invalid keystore iteration count");
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&raw[10..26]);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&raw[26..42]);
    let ct_len = u32::from_le_bytes(raw[42..46].try_into().unwrap()) as usize;
    if ct_len > MAX_KEYSTORE_BYTES {
        return Err("keystore ciphertext exceeds MAX_KEYSTORE_BYTES");
    }
    let expected_total = KEYSTORE_HEADER_LEN
        .checked_add(ct_len)
        .and_then(|v| v.checked_add(KEYSTORE_MAC_LEN))
        .ok_or("keystore length overflow")?;
    if raw.len() != expected_total {
        return Err("keystore length mismatch");
    }

    let body = &raw[..KEYSTORE_HEADER_LEN + ct_len];
    let given_mac = &raw[KEYSTORE_HEADER_LEN + ct_len..];
    let (enc_key, mac_key) = derive_keystore_keys(passphrase, &salt, iterations);
    let expected_mac = hmac_sha256(&mac_key, body);
    if !ct_eq(&expected_mac, given_mac) {
        return Err("keystore authentication failed (wrong passphrase or tampered file)");
    }

    let ciphertext = &raw[KEYSTORE_HEADER_LEN..KEYSTORE_HEADER_LEN + ct_len];
    let plaintext = xor_keystream(&enc_key, &nonce, ciphertext);
    decode_keystore_payload(&plaintext)
}

/// Atomically save an encrypted `CK01` keystore file with `0600` permissions on Unix.
pub fn save_keystore_file(
    path: &std::path::Path,
    entry: &KeystoreEntry,
    passphrase: &str,
    iterations: u32,
) -> Result<(), String> {
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 16];
    let rc1 = unsafe { libc::getentropy(salt.as_mut_ptr() as *mut libc::c_void, salt.len()) };
    let rc2 = unsafe { libc::getentropy(nonce.as_mut_ptr() as *mut libc::c_void, nonce.len()) };
    if rc1 != 0 || rc2 != 0 {
        return Err("OS entropy failed while generating keystore salt/nonce".to_string());
    }

    let encoded = encrypt_keystore(entry, passphrase, &salt, &nonce, iterations)
        .map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create keystore parent dir failed: {e}"))?;
        }
    }
    let tmp = path.with_extension("tmp");
    {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("create temp keystore failed: {e}"))?;
        f.write_all(&encoded)
            .map_err(|e| format!("write temp keystore failed: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp keystore failed: {e}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 on keystore failed: {e}"))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("atomic rename keystore failed: {e}"))?;
    Ok(())
}

/// Read, verify MAC, and decrypt a `CK01` keystore file from disk.
pub fn load_keystore_file(
    path: &std::path::Path,
    passphrase: &str,
) -> Result<KeystoreEntry, String> {
    let raw = std::fs::read(path).map_err(|e| format!("read keystore failed: {e}"))?;
    decrypt_keystore(&raw, passphrase).map_err(|e| e.to_string())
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

    #[test]
    fn bip39_wordlist_has_2048_sorted_unique_words() {
        let list = bip39_wordlist();
        assert_eq!(list.len(), 2048);
        assert_eq!(list[0], "abandon");
        assert_eq!(list[2047], "zoo");
        for pair in list.windows(2) {
            assert!(pair[0] < pair[1], "wordlist not strictly sorted at {:?}", pair);
        }
    }

    #[test]
    fn bip39_official_vectors_roundtrip_and_checksum() {
        // Official BIP-39 test vector: 16 zero bytes
        let z16 = [0u8; 16];
        let m12 = entropy_to_bip39_mnemonic(&z16).unwrap();
        assert_eq!(
            m12,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );
        assert_eq!(validate_bip39_mnemonic(&m12).unwrap(), z16);

        // Roundtrip all valid BIP-39 entropy sizes (128..=256 bits)
        for len in [16usize, 20, 24, 28, 32] {
            let entropy: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                .collect();
            let phrase = entropy_to_bip39_mnemonic(&entropy).unwrap();
            let decoded = validate_bip39_mnemonic(&phrase).unwrap();
            assert_eq!(decoded, entropy);
        }

        // Invalid length, unknown word, bad checksum
        assert!(entropy_to_bip39_mnemonic(&[0u8; 15]).is_err());
        assert!(validate_bip39_mnemonic("abandon abandon abandon").is_err());
        assert!(validate_bip39_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword"
        )
        .is_err());
        assert!(validate_bip39_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
        )
        .is_err());
    }

    #[test]
    fn seed_from_bip39_mnemonic_rejects_invalid_and_accepts_valid() {
        let valid = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let s1 = seed_from_bip39_mnemonic(valid, "TREZOR").unwrap();
        let s2 = seed_from_phrase(valid, "TREZOR");
        assert_eq!(s1, s2);
        assert!(seed_from_bip39_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
            ""
        )
        .is_err());
    }

    #[test]
    fn keystore_encrypt_decrypt_roundtrip_and_tamper_reject() {
        let salt = [0x11u8; 16];
        let nonce = [0x22u8; 16];

        // v1 (secp256k1: 32B secret key / 88B SPKI public key)
        let entry_v1 = KeystoreEntry {
            sig_version: 1,
            address: "lc1v1_testaddress0000000000000000".to_string(),
            public_key: vec![0xA1u8; 88],
            secret_key: vec![0x5Au8; 32],
        };
        // Empty passphrase rejected
        assert!(encrypt_keystore(&entry_v1, "", &salt, &nonce, 1_000).is_err());

        let enc_v1 = encrypt_keystore(&entry_v1, "correct-horse-battery", &salt, &nonce, 1_000).unwrap();
        assert_eq!(&enc_v1[..4], b"CK01");
        let dec_v1 = decrypt_keystore(&enc_v1, "correct-horse-battery").unwrap();
        assert_eq!(dec_v1, entry_v1);

        // Wrong passphrase rejected
        assert!(decrypt_keystore(&enc_v1, "wrong-passphrase").is_err());

        // Single-bit flips at header, salt, nonce, ciphertext, and MAC rejected
        for idx in [0, 4, 6, 10, 26, KEYSTORE_HEADER_LEN, enc_v1.len() - 1] {
            let mut tampered = enc_v1.clone();
            tampered[idx] ^= 0x01;
            assert!(
                decrypt_keystore(&tampered, "correct-horse-battery").is_err(),
                "tamper at byte {idx} was not rejected"
            );
        }

        // Truncation rejected
        assert!(decrypt_keystore(&enc_v1[..enc_v1.len() - 1], "correct-horse-battery").is_err());
        assert!(decrypt_keystore(&enc_v1[..10], "correct-horse-battery").is_err());

        // v2 (ML-DSA-65: 4,032B secret key / 1,952B public key)
        let entry_v2 = KeystoreEntry {
            sig_version: 2,
            address: "lc1v2_pqcaddress00000000000000000".to_string(),
            public_key: (0..1_952).map(|i| (i % 251) as u8).collect(),
            secret_key: (0..4_032).map(|i| (i % 241) as u8).collect(),
        };
        let enc_v2 = encrypt_keystore(&entry_v2, "pqc-test-pass", &salt, &nonce, 1_000).unwrap();
        let dec_v2 = decrypt_keystore(&enc_v2, "pqc-test-pass").unwrap();
        assert_eq!(dec_v2, entry_v2);
    }

    #[test]
    fn derived_v2_mldsa65_is_deterministic_and_liboqs_compatible() {
        use fips204::traits::{Signer as PqSigner, Verifier as PqVerifier};
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = seed_from_bip39_mnemonic(mnemonic, "").unwrap();
        let (pk1, sk1, addr1) = derive_v2_account(&seed, 0, 0);
        let (pk2, sk2, addr2) = derive_v2_account(&seed, 0, 0);
        let (_, _, addr_idx1) = derive_v2_account(&seed, 0, 1);

        assert_eq!(pk1.len(), crate::constants::ML_DSA_65_PK_BYTES);
        assert_eq!(sk1.len(), crate::constants::ML_DSA_65_SK_BYTES);
        assert_eq!(pk1, pk2);
        assert_eq!(sk1, sk2);
        assert_eq!(addr1, addr2);
        assert!(addr1.starts_with("lc1v2_"));
        assert_ne!(addr1, addr_idx1);

        // Pure-Rust fips204 sign + verify roundtrip
        let sk_arr: [u8; crate::constants::ML_DSA_65_SK_BYTES] = sk1.clone().try_into().unwrap();
        let pk_arr: [u8; crate::constants::ML_DSA_65_PK_BYTES] = pk1.clone().try_into().unwrap();
        let pq_sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).unwrap();
        let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).unwrap();
        let msg = b"chronocoin-seeded-mldsa65-parity";
        let sig = pq_sk.try_sign_with_seed(&[0u8; 32], msg, &[]).unwrap();
        assert!(pq_pk.verify(msg, &sig, &[]));

        // Cross-implementation parity against linked liboqs when present
        if let Ok(oqs) = crate::native::MlDsa65::load() {
            assert!(
                oqs.verify(&pk1, msg, &sig).is_ok(),
                "liboqs failed to verify signature from fips204 seeded key"
            );
            let oqs_sig = oqs.sign(msg, &sk1).expect("liboqs sign with fips204 seeded sk");
            let oqs_sig_arr: [u8; 3309] = oqs_sig.try_into().unwrap();
            assert!(
                pq_pk.verify(msg, &oqs_sig_arr, &[]),
                "fips204 failed to verify signature produced by liboqs using seeded sk"
            );
        }
    }
}
