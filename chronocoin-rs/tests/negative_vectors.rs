use chronocoin_core::crypto::verify_ecdsa_secp256k1_low_s;
use chronocoin_core::mempool::{fee_per_kb, Mempool, MempoolError};
use chronocoin_core::native::{MlDsa65, RandomXLight};
use chronocoin_core::wire::{
    decode_frame_v1, decode_header_v1, decode_tx_v1, TxType, TxV1, WireError,
};
use serde_json::Value;

fn load_negative_vectors() -> Value {
    let raw = std::fs::read_to_string("../vectors/negative_and_crypto_vectors.json")
        .expect("read ../vectors/negative_and_crypto_vectors.json");
    serde_json::from_str(&raw).expect("parse negative_and_crypto_vectors.json")
}

#[test]
fn rejects_all_malformed_wire_frames_headers_and_txs() {
    let v = load_negative_vectors();

    let bf = &v["bad_frames"];
    assert_eq!(
        decode_frame_v1(&hex::decode(bf["bad_magic_hex"].as_str().unwrap()).unwrap()),
        Err(WireError::InvalidMagic)
    );
    assert_eq!(
        decode_frame_v1(&hex::decode(bf["truncated_header_hex"].as_str().unwrap()).unwrap()),
        Err(WireError::Truncated("frame header"))
    );
    assert_eq!(
        decode_frame_v1(&hex::decode(bf["trailing_byte_hex"].as_str().unwrap()).unwrap()),
        Err(WireError::FrameLengthMismatch)
    );
    assert!(matches!(
        decode_frame_v1(&hex::decode(bf["oversized_length_hex"].as_str().unwrap()).unwrap()),
        Err(WireError::LengthExceeded {
            field: "frame_payload",
            ..
        })
    ));

    let bh = &v["bad_headers"];
    assert_eq!(
        decode_header_v1(&hex::decode(bh["truncated_hex"].as_str().unwrap()).unwrap()),
        Err(WireError::Truncated("block header"))
    );
    assert_eq!(
        decode_header_v1(&hex::decode(bh["trailing_byte_hex"].as_str().unwrap()).unwrap()),
        Err(WireError::TrailingBytes("block header"))
    );
    assert!(matches!(
        decode_header_v1(&hex::decode(bh["oversized_miner_hex"].as_str().unwrap()).unwrap()),
        Err(WireError::LengthExceeded { field: "miner", .. })
    ));
    assert_eq!(
        decode_header_v1(&hex::decode(bh["invalid_utf8_miner_hex"].as_str().unwrap()).unwrap()),
        Err(WireError::InvalidUtf8("miner"))
    );

    let bt = &v["bad_txs"];
    assert!(decode_tx_v1(&hex::decode(bt["truncated_hex"].as_str().unwrap()).unwrap()).is_err());
    assert_eq!(
        decode_tx_v1(&hex::decode(bt["trailing_byte_hex"].as_str().unwrap()).unwrap()),
        Err(WireError::TrailingBytes("tx"))
    );
    assert_eq!(
        decode_tx_v1(&hex::decode(bt["unknown_tx_type_hex"].as_str().unwrap()).unwrap()),
        Err(WireError::UnknownTxType(99))
    );
    assert!(matches!(
        decode_tx_v1(&hex::decode(bt["oversized_pubkey_hex"].as_str().unwrap()).unwrap()),
        Err(WireError::LengthExceeded {
            field: "public_key",
            ..
        })
    ));
}

#[test]
fn matches_python_randomx_epoch_switch_hashes() {
    let v = load_negative_vectors();
    let rxv = &v["randomx_epoch_vectors"];
    let header = hex::decode(rxv["header_hex"].as_str().unwrap()).unwrap();
    let seed0 = rxv["epoch0_seed_ascii"].as_str().unwrap().as_bytes();
    let seed1 = rxv["epoch1_seed_ascii"].as_str().unwrap().as_bytes();
    let expected0 = rxv["epoch0_hash_hex"].as_str().unwrap();
    let expected1 = rxv["epoch1_hash_hex"].as_str().unwrap();

    let mut rx = RandomXLight::load(seed0).expect("load native librandomx");
    let h0 = rx.hash(&header, seed0).expect("hash epoch 0");
    assert_eq!(hex::encode(h0), expected0);

    let h1 = rx.hash(&header, seed1).expect("hash epoch 1");
    assert_eq!(hex::encode(h1), expected1);
    assert_ne!(h0, h1);
}

#[test]
fn matches_python_ecdsa_and_mldsa65_negative_vectors() {
    let v = load_negative_vectors();

    let ec = &v["ecdsa_vectors"];
    let msg = ec["message_utf8"].as_str().unwrap().as_bytes();
    let tampered_msg = ec["tampered_message_utf8"].as_str().unwrap().as_bytes();
    let ec_pk = hex::decode(ec["public_key_spki_hex"].as_str().unwrap()).unwrap();
    let ec_low = hex::decode(ec["valid_low_s_der_hex"].as_str().unwrap()).unwrap();
    let ec_high = hex::decode(ec["invalid_high_s_der_hex"].as_str().unwrap()).unwrap();

    assert!(verify_ecdsa_secp256k1_low_s(&ec_pk, msg, &ec_low).is_ok());
    assert!(verify_ecdsa_secp256k1_low_s(&ec_pk, msg, &ec_high).is_err());
    assert!(verify_ecdsa_secp256k1_low_s(&ec_pk, tampered_msg, &ec_low).is_err());

    let pq = &v["mldsa65_vectors"];
    let pq_msg = pq["message_utf8"].as_str().unwrap().as_bytes();
    let pq_tampered_msg = pq["tampered_message_utf8"].as_str().unwrap().as_bytes();
    let pq_pk = hex::decode(pq["public_key_hex"].as_str().unwrap()).unwrap();
    let pq_sig = hex::decode(pq["valid_signature_hex"].as_str().unwrap()).unwrap();
    let pq_flipped = hex::decode(pq["flipped_bit_signature_hex"].as_str().unwrap()).unwrap();

    let dsa = MlDsa65::load().expect("load native liboqs");
    assert!(dsa.verify(&pq_pk, pq_msg, &pq_sig).is_ok());
    assert!(dsa.verify(&pq_pk, pq_msg, &pq_flipped).is_err());
    assert!(dsa.verify(&pq_pk, pq_tampered_msg, &pq_sig).is_err());
}

#[test]
fn mempool_fee_rate_boundaries_match_vectors() {
    let v = load_negative_vectors();
    let mb = &v["mempool_boundaries"];
    let min_rate = mb["min_fee_per_kb"].as_u64().unwrap();
    let v1_bytes = mb["v1_tx_bytes"].as_u64().unwrap() as usize;
    let v1_exact = mb["v1_fee_exact_min"].as_u64().unwrap();
    let v1_below = mb["v1_fee_below_min"].as_u64().unwrap();

    assert!(fee_per_kb(v1_exact, v1_bytes) >= min_rate);
    assert!(fee_per_kb(v1_below, v1_bytes) < min_rate);

    let v2_bytes = mb["v2_tx_bytes"].as_u64().unwrap() as usize;
    let v2_exact = mb["v2_fee_exact_min"].as_u64().unwrap();
    let v2_below = mb["v2_fee_below_min"].as_u64().unwrap();

    assert!(fee_per_kb(v2_exact, v2_bytes) >= min_rate);
    assert!(fee_per_kb(v2_below, v2_bytes) < min_rate);

    let mut mp = Mempool::new(64 * 1024, 4, min_rate);
    let mut tx_below = TxV1 {
        chain_id: v["chain_id"].as_str().unwrap().to_string(),
        tx_type: TxType::Transfer,
        sig_version: 1,
        sender: "lc1v1_111111111111111111111111111111111111111111111111".to_string(),
        recipient: "lc1v2_222222222222222222222222222222222222222222222222".to_string(),
        amount: 500_000_000,
        fee: v1_below,
        nonce: 0,
        public_key: vec![0x02; 33],
        signature: vec![0x30; 65],
        payload_bytes: vec![],
    };
    assert!(matches!(
        mp.insert([1; 32], tx_below.clone()),
        Err(MempoolError::FeeRateTooLow { .. })
    ));
    tx_below.fee = v1_exact;
    assert!(mp.insert([2; 32], tx_below).is_ok());
}
