use chronocoin_core::chain::{tx_signing_bytes, ChainError, ChainState};
use chronocoin_core::constants::{
    COIN, DEFAULT_RANDOMX_SEED_KEY, TESTNET_CHAIN_ID, TESTNET_HALVING_INTERVAL,
};
use chronocoin_core::crypto::{encode_address, encode_secp256k1_spki_der};
use chronocoin_core::native::{MlDsa65, RandomXLight};
use chronocoin_core::wire::{TxType, TxV1};
use k256::ecdsa::{signature::Signer, Signature, SigningKey};

fn ecdsa_wallet(seed_byte: u8) -> (Vec<u8>, String, SigningKey) {
    let mut seed = [seed_byte; 32];
    seed[0] = seed_byte;
    let sk = SigningKey::from_bytes((&seed).into()).unwrap();
    let pt = sk.verifying_key().to_encoded_point(false);
    let spki = encode_secp256k1_spki_der(pt.as_bytes()).unwrap();
    let addr = encode_address(1, &spki);
    (spki, addr, sk)
}

#[test]
fn end_to_end_mine_pqc_transfer_ecdsa_transfer_and_reorg() {
    let mut rx =
        RandomXLight::load(DEFAULT_RANDOMX_SEED_KEY).expect("load ../localchain/native/librandomx.dylib");
    let mldsa = MlDsa65::load().expect("load ../localchain/native/liboqs.dylib");

    let mut chain = ChainState::testnet(TESTNET_HALVING_INTERVAL, 2);
    let now_utc = 1_700_000_100;

    let (v2_pk, v2_sk) = mldsa.keypair().unwrap();
    let v2_addr = encode_address(2, &v2_pk);
    let (v1_pk, v1_addr, v1_sk) = ecdsa_wallet(0x22);

    let b1 = chain.mine_next_block(&v2_addr, vec![], 1_700_000_005, &mut rx).unwrap();
    chain.add_block(b1.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap();
    assert_eq!(chain.height(), 1);
    assert_eq!(chain.balances.get(&v2_addr).copied(), Some(50 * COIN));
    assert_eq!(chain.total_issued, 50 * COIN);

    let mut fork = ChainState::testnet(TESTNET_HALVING_INTERVAL, 2);
    let fb1 = fork.mine_next_block(&v1_addr, vec![], 1_700_000_006, &mut rx).unwrap();
    fork.add_block(fb1, now_utc, &mut rx, Some(&mldsa)).unwrap();
    let fb2 = fork.mine_next_block(&v1_addr, vec![], 1_700_000_011, &mut rx).unwrap();
    fork.add_block(fb2, now_utc, &mut rx, Some(&mldsa)).unwrap();
    let fb3 = fork.mine_next_block(&v1_addr, vec![], 1_700_000_016, &mut rx).unwrap();
    fork.add_block(fb3, now_utc, &mut rx, Some(&mldsa)).unwrap();

    let mut tx_v2 = TxV1 {
        chain_id: TESTNET_CHAIN_ID.to_string(),
        tx_type: TxType::Transfer,
        sig_version: 2,
        sender: v2_addr.clone(),
        recipient: v1_addr.clone(),
        amount: 5 * COIN,
        fee: 1_000,
        nonce: 0,
        public_key: v2_pk,
        signature: vec![],
        payload_bytes: vec![],
    };
    let sb = tx_signing_bytes(&tx_v2).unwrap();
    tx_v2.signature = mldsa.sign(&sb, &v2_sk).unwrap();
    chain.submit_tx(tx_v2.clone(), Some(&mldsa)).unwrap();
    assert_eq!(chain.mempool.len(), 1);

    let b2 = chain.mine_next_block(&v2_addr, vec![tx_v2], 1_700_000_010, &mut rx).unwrap();
    chain.add_block(b2, now_utc, &mut rx, Some(&mldsa)).unwrap();
    assert_eq!(chain.balances.get(&v1_addr).copied(), Some(5 * COIN));
    assert_eq!(chain.nonces.get(&v2_addr).copied(), Some(1));
    assert!(chain.mempool.is_empty());

    let mut bad_tx = TxV1 {
        chain_id: "foreign-chain-v99".to_string(),
        tx_type: TxType::Transfer,
        sig_version: 1,
        sender: v1_addr.clone(),
        recipient: v2_addr.clone(),
        amount: COIN,
        fee: 100,
        nonce: 0,
        public_key: v1_pk.clone(),
        signature: vec![],
        payload_bytes: vec![],
    };
    let sig_bad: Signature = v1_sk.sign(&tx_signing_bytes(&bad_tx).unwrap());
    bad_tx.signature = sig_bad.to_der().as_bytes().to_vec();
    assert_eq!(chain.submit_tx(bad_tx, Some(&mldsa)), Err(ChainError::BadChainId));

    assert_eq!(chain.try_reorg(fork.blocks, now_utc, &mut rx, Some(&mldsa)).unwrap(), true);
    assert_eq!(chain.height(), 3);
    assert_eq!(chain.total_issued, 150 * COIN);
    assert_eq!(chain.balances.get(&v1_addr).copied(), Some(150 * COIN));
    assert_eq!(chain.balances.get(&v2_addr).copied().unwrap_or(0), 0);

    // Incremental O(delta) undo rollback back to genesis
    assert!(chain.disconnect_tip().is_some());
    assert_eq!(chain.height(), 2);
    assert_eq!(chain.total_issued, 100 * COIN);
    assert_eq!(chain.balances.get(&v1_addr).copied(), Some(100 * COIN));

    assert!(chain.disconnect_tip().is_some());
    assert!(chain.disconnect_tip().is_some());
    assert_eq!(chain.height(), 0);
    assert_eq!(chain.total_issued, 0);
    assert!(chain.balances.is_empty());
    assert!(chain.nonces.is_empty());
    assert!(chain.disconnect_tip().is_none()); // cannot disconnect genesis
}
