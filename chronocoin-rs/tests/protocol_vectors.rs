use chronocoin_core::constants::{
    block_subsidy, COIN, DEFAULT_TARGET_HEX, MAX_SUPPLY, TESTNET_CHAIN_ID,
    TESTNET_HALVING_INTERVAL,
};
use chronocoin_core::crypto::{encode_address, sha256d, verify_address};
use chronocoin_core::wire::{
    decode_frame_v1, decode_hash32_hex, decode_header_v1, decode_tx_v1, encode_frame_v1,
    encode_header_v1, encode_tx_v1, BlockHeaderV1, TxType, TxV1, WireError,
};
use serde_json::Value;

fn load_vectors() -> Value {
    let raw = std::fs::read_to_string("../vectors/protocol_v1_vectors.json")
        .expect("read ../vectors/protocol_v1_vectors.json");
    serde_json::from_str(&raw).expect("parse protocol vectors JSON")
}

#[test]
fn matches_python_v1_genesis_header_and_frame_vectors() {
    let v = load_vectors();
    let expected_header_hex = v["genesis_v1_header_hex"].as_str().unwrap();
    let expected_header_hash = v["genesis_v1_header_sha256d"].as_str().unwrap();
    let expected_frame_hex = v["sample_v1_frame_hex"].as_str().unwrap();

    let expected_header_bytes = hex::decode(expected_header_hex).unwrap();
    let decoded = decode_header_v1(&expected_header_bytes).expect("decode genesis header");

    assert_eq!(decoded.version, 1);
    assert_eq!(decoded.height, 0);
    assert_eq!(decoded.prev_hash, [0u8; 32]);
    assert_eq!(decoded.timestamp, 1_700_000_000);
    assert_eq!(decoded.target, decode_hash32_hex(DEFAULT_TARGET_HEX).unwrap());
    assert_eq!(decoded.nonce, 0);
    assert_eq!(decoded.miner, "GENESIS");

    let reencoded = encode_header_v1(&decoded).unwrap();
    assert_eq!(hex::encode(&reencoded), expected_header_hex);
    assert_eq!(hex::encode(sha256d(&reencoded)), expected_header_hash);

    let frame = encode_frame_v1(0x01, &reencoded).unwrap();
    assert_eq!(hex::encode(&frame), expected_frame_hex);
    let (msg_type, payload) = decode_frame_v1(&frame).unwrap();
    assert_eq!(msg_type, 0x01);
    assert_eq!(payload, reencoded.as_slice());

    // Ensure reconstructed struct from explicit constants also matches byte-for-byte
    let manual = BlockHeaderV1 {
        version: 1,
        height: 0,
        prev_hash: [0u8; 32],
        timestamp: 1_700_000_000,
        merkle_root: decoded.merkle_root,
        target: decode_hash32_hex(DEFAULT_TARGET_HEX).unwrap(),
        nonce: 0,
        miner: "GENESIS".to_string(),
    };
    assert_eq!(hex::encode(encode_header_v1(&manual).unwrap()), expected_header_hex);
}

#[test]
fn matches_python_v1_tx_vector() {
    let v = load_vectors();
    let expected_tx_hex = v["sample_v1_tx_hex"].as_str().unwrap();
    let expected_tx_hash = v["sample_v1_tx_sha256d"].as_str().unwrap();

    let mut pk = vec![0x02];
    pk.extend(std::iter::repeat(0xaa).take(32));
    let mut sig = vec![0x30];
    sig.extend(std::iter::repeat(0xbb).take(64));

    let tx = TxV1 {
        chain_id: TESTNET_CHAIN_ID.to_string(),
        tx_type: TxType::Transfer,
        sig_version: 1,
        sender: "lc1v1_111111111111111111111111111111111111111111111111".to_string(),
        recipient: "lc1v2_222222222222222222222222222222222222222222222222".to_string(),
        amount: 500_000_000,
        fee: 100,
        nonce: 0,
        public_key: pk,
        signature: sig,
        payload_bytes: vec![],
    };

    let encoded = encode_tx_v1(&tx).unwrap();
    assert_eq!(hex::encode(&encoded), expected_tx_hex);
    assert_eq!(hex::encode(sha256d(&encoded)), expected_tx_hash);

    let decoded = decode_tx_v1(&encoded).unwrap();
    assert_eq!(decoded, tx);
}

#[test]
fn wire_rejects_trailing_bytes_and_bad_magic() {
    let v = load_vectors();
    let mut header_bytes = hex::decode(v["genesis_v1_header_hex"].as_str().unwrap()).unwrap();
    header_bytes.push(0x00);
    assert_eq!(decode_header_v1(&header_bytes), Err(WireError::TrailingBytes("block header")));

    let mut frame_bytes = hex::decode(v["sample_v1_frame_hex"].as_str().unwrap()).unwrap();
    frame_bytes[0] = b'X';
    assert_eq!(decode_frame_v1(&frame_bytes), Err(WireError::InvalidMagic));
}

#[test]
fn address_checksum_and_supply_math() {
    let addr = encode_address(2, &[0x42; 32]);
    assert!(addr.starts_with("lc1v2_"));
    assert_eq!(verify_address(&addr).map(|(v, _)| v), Some(2));

    let mut typo = addr.clone();
    let last = if typo.ends_with('a') { 'b' } else { 'a' };
    typo.pop();
    typo.push(last);
    assert_eq!(verify_address(&typo), None);

    assert_eq!(block_subsidy(0, TESTNET_HALVING_INTERVAL, 0), 50 * COIN);
    assert_eq!(block_subsidy(210, TESTNET_HALVING_INTERVAL, 0), 25 * COIN);
    assert_eq!(block_subsidy(0, TESTNET_HALVING_INTERVAL, MAX_SUPPLY - 123), 123);
    assert_eq!(block_subsidy(64 * TESTNET_HALVING_INTERVAL, TESTNET_HALVING_INTERVAL, 0), 0);
}
