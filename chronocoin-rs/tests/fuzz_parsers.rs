//! Deterministic zero-dependency adversarial fuzz harness for all ChronoCoin parsers.
//!
//! Verifies that random, truncated, bit-flipped, and oversized-length byte inputs
//! NEVER panic, overflow, or trigger unbounded allocations across wire, P2P,
//! storage, compact-block, address, and signature parsers.

use chronocoin_core::compact::decode_compact_block;
use chronocoin_core::crypto::{verify_address, verify_ecdsa_secp256k1_low_s};
use chronocoin_core::native::MlDsa65;
use chronocoin_core::p2p::{decode_headers, decode_hello, decode_peers};
use chronocoin_core::storage::decode_block_v1;
use chronocoin_core::wire::{decode_frame_v1, decode_header_v1, decode_tx_v1};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_usize(&mut self, max_inclusive: usize) -> usize {
        if max_inclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % (max_inclusive + 1)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let r = self.next_u64().to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(r.iter()) {
                *dst = *src;
            }
        }
    }
}

fn feed_all_parsers(input: &[u8], mldsa: Option<&MlDsa65>) {
    let _ = decode_frame_v1(input);
    let _ = decode_header_v1(input);
    let _ = decode_tx_v1(input);
    let _ = decode_hello(input);
    let _ = decode_peers(input);
    let _ = decode_headers(input);
    let _ = decode_block_v1(input);
    let _ = decode_compact_block(input);

    // Split input into arbitrary (pk, sig) slices for ECDSA & ML-DSA-65 verifiers.
    let split = input.len() / 2;
    let _ = verify_ecdsa_secp256k1_low_s(&input[..split], b"fuzz-msg", &input[split..]);
    if let Some(dsa) = mldsa {
        let _ = dsa.verify(&input[..split], b"fuzz-msg", &input[split..]);
    }
    if let Ok(s) = std::str::from_utf8(input) {
        let _ = verify_address(s);
    }
}

#[test]
fn fuzz_all_parsers_no_panic_on_random_and_adversarial_inputs() {
    let mut rng = XorShift64(0xC0DE_5EED_2026_1226);
    let mldsa = MlDsa65::load().ok();

    // 1. Empty & tiny edge cases
    feed_all_parsers(&[], mldsa.as_ref());
    for len in 1..=16 {
        let mut buf = vec![0u8; len];
        feed_all_parsers(&buf, mldsa.as_ref());
        buf.fill(0xff); // triggers max u32/u64 length prefixes -> must reject cleanly without OOM
        feed_all_parsers(&buf, mldsa.as_ref());
    }

    // 2. CC01 magic-prefixed adversarial buffers with huge length fields
    for &msg_type in &[0x00u8, 0x01, 0x04, 0x05, 0x06, 0x08, 0x09, 0x0a, 0xff] {
        for &claimed_len in &[0u32, 1, 9, 128, 1_048_576, 1_048_577, u32::MAX] {
            let mut frame = Vec::with_capacity(16);
            frame.extend_from_slice(b"CC01");
            frame.push(msg_type);
            frame.extend_from_slice(&claimed_len.to_le_bytes());
            frame.extend_from_slice(&[0xaa; 7]);
            feed_all_parsers(&frame, mldsa.as_ref());
        }
    }

    // 3. 2,000 random variable-length inputs (0..=512 bytes)
    let mut buf = Vec::with_capacity(512);
    for _ in 0..2_000 {
        let len = rng.gen_usize(512);
        buf.resize(len, 0);
        rng.fill_bytes(&mut buf);
        feed_all_parsers(&buf, mldsa.as_ref());
    }

    // 4. Bit-flip mutations of a valid CC01-prefixed header-like buffer
    let base_raw = std::fs::read_to_string("../vectors/protocol_v1_vectors.json")
        .expect("read protocol vectors");
    let v: serde_json::Value = serde_json::from_str(&base_raw).unwrap();
    let seeds = [
        hex::decode(v["genesis_v1_header_hex"].as_str().unwrap()).unwrap(),
        hex::decode(v["sample_v1_tx_hex"].as_str().unwrap()).unwrap(),
        hex::decode(v["sample_v1_frame_hex"].as_str().unwrap()).unwrap(),
    ];
    for seed in &seeds {
        // Every prefix truncation
        for cut in 0..=seed.len() {
            feed_all_parsers(&seed[..cut], mldsa.as_ref());
        }
        // Single-byte mutations across the whole buffer
        for i in 0..seed.len() {
            let mut mutated = seed.clone();
            mutated[i] ^= 0xff;
            feed_all_parsers(&mutated, mldsa.as_ref());
        }
    }
}
