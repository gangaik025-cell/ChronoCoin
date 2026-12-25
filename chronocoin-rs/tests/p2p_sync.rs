use std::time::{SystemTime, UNIX_EPOCH};

use chronocoin_core::chain::{tx_signing_bytes, ChainState};
use chronocoin_core::constants::{
    COIN, DEFAULT_MIN_FEE, DEFAULT_RANDOMX_SEED_KEY, DEFAULT_TARGET_BLOCK_TIME_SEC,
    TESTNET_CHAIN_ID, TESTNET_HALVING_INTERVAL,
};
use chronocoin_core::crypto::encode_address;
use chronocoin_core::native::{MlDsa65, RandomXLight};
use chronocoin_core::p2p::{P2pNode, BAN_THRESHOLD};
use chronocoin_core::storage::{load_or_init_chain, BlockStore};
use chronocoin_core::wire::{TxType, TxV1};

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("chronocoin_p2p_{label}_{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn binary_tcp_p2p_syncs_mldsa65_blocks_and_rejects_foreign_chain() {
    let mut rx = RandomXLight::load(DEFAULT_RANDOMX_SEED_KEY)
        .expect("load ../localchain/native/librandomx.dylib");
    let mldsa = MlDsa65::load().expect("load ../localchain/native/liboqs.dylib");
    let now_utc = 1_700_000_200;

    let dir_a = temp_dir("node_a");
    let store_a = BlockStore::open(&dir_a).unwrap();
    let chain_a = load_or_init_chain(
        &store_a,
        ChainState::testnet(TESTNET_HALVING_INTERVAL, 2),
        now_utc,
        &mut rx,
        Some(&mldsa),
    )
    .unwrap();
    let node_a = P2pNode::new(chain_a, store_a);
    let addr_a = node_a.spawn_server("127.0.0.1:0").expect("start node A");

    let (v2_pk, v2_sk) = mldsa.keypair().unwrap();
    let v2_addr = encode_address(2, &v2_pk);
    let v1_recipient = encode_address(1, &[0x33; 56]);

    {
        let mut c = node_a.chain.lock().unwrap();
        let b1 = c.mine_next_block(&v2_addr, vec![], 1_700_000_005, &mut rx).unwrap();
        c.add_block(b1.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap();
        node_a.store.append_block(&b1).unwrap();

        let mut tx = TxV1 {
            chain_id: TESTNET_CHAIN_ID.to_string(),
            tx_type: TxType::Transfer,
            sig_version: 2,
            sender: v2_addr.clone(),
            recipient: v1_recipient.clone(),
            amount: 7 * COIN,
            fee: DEFAULT_MIN_FEE,
            nonce: 0,
            public_key: v2_pk,
            signature: vec![],
            payload_bytes: vec![],
        };
        tx.signature = mldsa.sign(&tx_signing_bytes(&tx).unwrap(), &v2_sk).unwrap();
        let b2 = c.mine_next_block(&v2_addr, vec![tx], 1_700_000_010, &mut rx).unwrap();
        c.add_block(b2.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap();
        node_a.store.append_block(&b2).unwrap();
    }

    let dir_b = temp_dir("node_b");
    let store_b = BlockStore::open(&dir_b).unwrap();
    let chain_b = load_or_init_chain(
        &store_b,
        ChainState::testnet(TESTNET_HALVING_INTERVAL, 2),
        now_utc,
        &mut rx,
        Some(&mldsa),
    )
    .unwrap();
    let node_b = P2pNode::new(chain_b, store_b);

    let synced = node_b
        .sync_from_peer(&addr_a, now_utc, &mut rx, Some(&mldsa))
        .expect("node B sync from node A");
    assert_eq!(synced, 2);

    let (ha, ta, wa, bal_a) = {
        let c = node_a.chain.lock().unwrap();
        (c.height(), c.tip_hash(), c.total_work, c.balances.get(&v1_recipient).copied())
    };
    let (hb, tb, wb, bal_b) = {
        let c = node_b.chain.lock().unwrap();
        (c.height(), c.tip_hash(), c.total_work, c.balances.get(&v1_recipient).copied())
    };
    assert_eq!((hb, tb, wb, bal_b), (ha, ta, wa, bal_a));
    assert_eq!(bal_b, Some(7 * COIN));

    let dir_c = temp_dir("node_c");
    let store_c = BlockStore::open(&dir_c).unwrap();
    let foreign = ChainState::new(
        "foreign-chain-v99",
        TESTNET_HALVING_INTERVAL,
        2,
        DEFAULT_TARGET_BLOCK_TIME_SEC,
        DEFAULT_MIN_FEE,
    );
    let node_c = P2pNode::new(foreign, store_c);
    assert!(node_c
        .sync_from_peer(&addr_a, now_utc, &mut rx, Some(&mldsa))
        .is_err());
    assert!(
        *node_c.scores.lock().unwrap().get(&addr_a).unwrap_or(&0) >= BAN_THRESHOLD
    );

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&dir_c);
}

#[test]
fn p2p_gossips_peers_over_binary_tcp() {
    let mut rx = RandomXLight::load(DEFAULT_RANDOMX_SEED_KEY)
        .expect("load ../localchain/native/librandomx.dylib");
    let mldsa = MlDsa65::load().expect("load ../localchain/native/liboqs.dylib");
    let now_utc = 1_700_000_200;

    let dir_a = temp_dir("gossip_a");
    let store_a = BlockStore::open(&dir_a).unwrap();
    let chain_a = load_or_init_chain(
        &store_a,
        ChainState::testnet(TESTNET_HALVING_INTERVAL, 2),
        now_utc,
        &mut rx,
        Some(&mldsa),
    )
    .unwrap();
    let node_a = P2pNode::new(chain_a, store_a);
    node_a.add_peer("198.51.100.10:9000");
    let addr_a = node_a.spawn_server("127.0.0.1:0").expect("start node A");

    let dir_b = temp_dir("gossip_b");
    let store_b = BlockStore::open(&dir_b).unwrap();
    let chain_b = load_or_init_chain(
        &store_b,
        ChainState::testnet(TESTNET_HALVING_INTERVAL, 2),
        now_utc,
        &mut rx,
        Some(&mldsa),
    )
    .unwrap();
    let node_b = P2pNode::new(chain_b, store_b);

    let learned = node_b.discover_peers(&addr_a).expect("discover peers");
    assert_eq!(learned, 1);
    assert!(node_b.peers.lock().unwrap().contains("198.51.100.10:9000"));

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

#[test]
fn header_first_ibd_and_orphan_pool_drain_work() {
    let mut rx = RandomXLight::load(DEFAULT_RANDOMX_SEED_KEY)
        .expect("load ../localchain/native/librandomx.dylib");
    let mldsa = MlDsa65::load().expect("load ../localchain/native/liboqs.dylib");
    let now_utc = 1_700_000_200;

    let dir_a = temp_dir("ibd_a");
    let store_a = BlockStore::open(&dir_a).unwrap();
    let chain_a = load_or_init_chain(
        &store_a,
        ChainState::testnet(TESTNET_HALVING_INTERVAL, 2),
        now_utc,
        &mut rx,
        Some(&mldsa),
    )
    .unwrap();
    let node_a = P2pNode::new(chain_a, store_a);
    let miner = encode_address(1, &[0x44; 56]);
    let (b1, b2) = {
        let mut c = node_a.chain.lock().unwrap();
        let b1 = c.mine_next_block(&miner, vec![], 1_700_000_005, &mut rx).unwrap();
        c.add_block(b1.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap();
        node_a.store.append_block(&b1).unwrap();
        let b2 = c.mine_next_block(&miner, vec![], 1_700_000_010, &mut rx).unwrap();
        c.add_block(b2.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap();
        node_a.store.append_block(&b2).unwrap();
        (b1, b2)
    };
    let addr_a = node_a.spawn_server("127.0.0.1:0").expect("start node A");

    // 1. Header-first IBD over loopback TCP.
    let dir_b = temp_dir("ibd_b");
    let store_b = BlockStore::open(&dir_b).unwrap();
    let chain_b = load_or_init_chain(
        &store_b,
        ChainState::testnet(TESTNET_HALVING_INTERVAL, 2),
        now_utc,
        &mut rx,
        Some(&mldsa),
    )
    .unwrap();
    let node_b = P2pNode::new(chain_b, store_b);
    let synced = node_b
        .sync_headers_first(&addr_a, now_utc, &mut rx, Some(&mldsa))
        .expect("header-first IBD");
    assert_eq!(synced, 2);
    assert_eq!(node_b.chain.lock().unwrap().height(), 2);

    // 2. Out-of-order block delivery: submit b2 before b1.
    let dir_c = temp_dir("orphan_c");
    let store_c = BlockStore::open(&dir_c).unwrap();
    let chain_c = load_or_init_chain(
        &store_c,
        ChainState::testnet(TESTNET_HALVING_INTERVAL, 2),
        now_utc,
        &mut rx,
        Some(&mldsa),
    )
    .unwrap();
    let node_c = P2pNode::new(chain_c, store_c);
    assert_eq!(
        node_c.submit_block(b2, now_utc, &mut rx, Some(&mldsa)).unwrap(),
        0
    );
    assert_eq!(node_c.orphans.lock().unwrap().len(), 1);
    assert_eq!(
        node_c.submit_block(b1, now_utc, &mut rx, Some(&mldsa)).unwrap(),
        2
    );
    assert_eq!(node_c.orphans.lock().unwrap().len(), 0);
    assert_eq!(node_c.chain.lock().unwrap().height(), 2);

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&dir_c);
}

#[test]
fn compact_block_relay_reconstructs_and_fetches_missing_over_tcp() {
    let mut rx = RandomXLight::load(DEFAULT_RANDOMX_SEED_KEY)
        .expect("load ../localchain/native/librandomx.dylib");
    let mldsa = MlDsa65::load().expect("load ../localchain/native/liboqs.dylib");
    let now_utc = 1_700_000_200;

    let (v2_pk1, v2_sk1) = mldsa.keypair().unwrap();
    let v2_addr1 = encode_address(2, &v2_pk1);
    let (v2_pk2, v2_sk2) = mldsa.keypair().unwrap();
    let v2_addr2 = encode_address(2, &v2_pk2);
    let rec1 = encode_address(1, &[0x55; 56]);
    let rec2 = encode_address(1, &[0x66; 56]);

    // Node A mines b1 (funds v2_addr1), b2 (funds v2_addr2), and b3 with 2 ML-DSA-65 transfers.
    let dir_a = temp_dir("cb_a");
    let store_a = BlockStore::open(&dir_a).unwrap();
    let chain_a = load_or_init_chain(
        &store_a,
        ChainState::testnet(TESTNET_HALVING_INTERVAL, 2),
        now_utc,
        &mut rx,
        Some(&mldsa),
    )
    .unwrap();
    let node_a = P2pNode::new(chain_a, store_a);
    let (b1, b2, tx1, tx2) = {
        let mut c = node_a.chain.lock().unwrap();
        let b1 = c.mine_next_block(&v2_addr1, vec![], 1_700_000_005, &mut rx).unwrap();
        c.add_block(b1.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap();
        node_a.store.append_block(&b1).unwrap();

        let b2 = c.mine_next_block(&v2_addr2, vec![], 1_700_000_010, &mut rx).unwrap();
        c.add_block(b2.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap();
        node_a.store.append_block(&b2).unwrap();

        let mut tx1 = TxV1 {
            chain_id: TESTNET_CHAIN_ID.to_string(),
            tx_type: TxType::Transfer,
            sig_version: 2,
            sender: v2_addr1.clone(),
            recipient: rec1.clone(),
            amount: 3 * COIN,
            fee: 1_000,
            nonce: 0,
            public_key: v2_pk1,
            signature: vec![],
            payload_bytes: vec![],
        };
        tx1.signature = mldsa.sign(&tx_signing_bytes(&tx1).unwrap(), &v2_sk1).unwrap();

        let mut tx2 = TxV1 {
            chain_id: TESTNET_CHAIN_ID.to_string(),
            tx_type: TxType::Transfer,
            sig_version: 2,
            sender: v2_addr2.clone(),
            recipient: rec2.clone(),
            amount: 4 * COIN,
            fee: 1_000,
            nonce: 0,
            public_key: v2_pk2,
            signature: vec![],
            payload_bytes: vec![],
        };
        tx2.signature = mldsa.sign(&tx_signing_bytes(&tx2).unwrap(), &v2_sk2).unwrap();

        let b3 = c
            .mine_next_block(&v2_addr1, vec![tx1.clone(), tx2.clone()], 1_700_000_015, &mut rx)
            .unwrap();
        c.add_block(b3.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap();
        node_a.store.append_block(&b3).unwrap();
        (b1, b2, tx1, tx2)
    };
    let addr_a = node_a.spawn_server("127.0.0.1:0").expect("start node A");

    // Node B has only tx1 in mempool -> fetches only 1 missing tx over TCP.
    let dir_b = temp_dir("cb_b");
    let store_b = BlockStore::open(&dir_b).unwrap();
    let chain_b = load_or_init_chain(
        &store_b,
        ChainState::testnet(TESTNET_HALVING_INTERVAL, 2),
        now_utc,
        &mut rx,
        Some(&mldsa),
    )
    .unwrap();
    let node_b = P2pNode::new(chain_b, store_b);
    assert_eq!(node_b.submit_block(b1.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap(), 1);
    assert_eq!(node_b.submit_block(b2.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap(), 1);
    node_b.chain.lock().unwrap().submit_tx(tx1.clone(), Some(&mldsa)).unwrap();
    let (conn_b, fetched_b) = node_b
        .fetch_compact_block(&addr_a, 3, now_utc, &mut rx, Some(&mldsa))
        .expect("node B compact block relay");
    assert_eq!((conn_b, fetched_b), (1, 1));

    // Node C has both tx1 and tx2 in mempool -> fetches 0 missing txns over TCP.
    let dir_c = temp_dir("cb_c");
    let store_c = BlockStore::open(&dir_c).unwrap();
    let chain_c = load_or_init_chain(
        &store_c,
        ChainState::testnet(TESTNET_HALVING_INTERVAL, 2),
        now_utc,
        &mut rx,
        Some(&mldsa),
    )
    .unwrap();
    let node_c = P2pNode::new(chain_c, store_c);
    assert_eq!(node_c.submit_block(b1, now_utc, &mut rx, Some(&mldsa)).unwrap(), 1);
    assert_eq!(node_c.submit_block(b2, now_utc, &mut rx, Some(&mldsa)).unwrap(), 1);
    node_c.chain.lock().unwrap().submit_tx(tx1, Some(&mldsa)).unwrap();
    node_c.chain.lock().unwrap().submit_tx(tx2, Some(&mldsa)).unwrap();
    let (conn_c, fetched_c) = node_c
        .fetch_compact_block(&addr_a, 3, now_utc, &mut rx, Some(&mldsa))
        .expect("node C compact block relay");
    assert_eq!((conn_c, fetched_c), (1, 0));

    let tip_a = node_a.chain.lock().unwrap().tip_hash();
    assert_eq!(node_b.chain.lock().unwrap().tip_hash(), tip_a);
    assert_eq!(node_c.chain.lock().unwrap().tip_hash(), tip_a);
    assert_eq!(node_b.chain.lock().unwrap().balances.get(&rec1).copied(), Some(3 * COIN));
    assert_eq!(node_c.chain.lock().unwrap().balances.get(&rec2).copied(), Some(4 * COIN));

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&dir_c);
}
