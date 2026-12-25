use std::fs::OpenOptions;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use chronocoin_core::chain::ChainState;
use chronocoin_core::constants::{COIN, DEFAULT_RANDOMX_SEED_KEY, TESTNET_HALVING_INTERVAL};
use chronocoin_core::crypto::encode_address;
use chronocoin_core::native::{MlDsa65, RandomXLight};
use chronocoin_core::storage::{load_or_init_chain, BlockStore};

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("chronocoin_rs_{label}_{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn storage_persists_repairs_crash_tail_and_replaces_on_reorg() {
    let dir = temp_dir("storage");
    let store = BlockStore::open(&dir).unwrap();
    let mut rx =
        RandomXLight::load(DEFAULT_RANDOMX_SEED_KEY).expect("load ../localchain/native/librandomx.dylib");
    let mldsa = MlDsa65::load().expect("load ../localchain/native/liboqs.dylib");
    let miner = encode_address(2, &[0x55; 1952]);
    let now_utc = 1_700_000_200;

    // Init genesis and mine 2 blocks.
    let base = ChainState::testnet(TESTNET_HALVING_INTERVAL, 2);
    let mut chain = load_or_init_chain(&store, base, now_utc, &mut rx, Some(&mldsa)).unwrap();
    let b1 = chain.mine_next_block(&miner, vec![], 1_700_000_005, &mut rx).unwrap();
    chain.add_block(b1.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap();
    store.append_block(&b1).unwrap();

    let b2 = chain.mine_next_block(&miner, vec![], 1_700_000_010, &mut rx).unwrap();
    chain.add_block(b2.clone(), now_utc, &mut rx, Some(&mldsa)).unwrap();
    store.append_block(&b2).unwrap();

    // Simulate a torn crash write at EOF (partial header + junk bytes).
    {
        let mut f = OpenOptions::new().append(true).open(store.path()).unwrap();
        f.write_all(b"CC01\xff\x00\x00").unwrap();
    }

    // Reopen and verify crash-tail repair + exact full replay.
    let fresh = ChainState::testnet(TESTNET_HALVING_INTERVAL, 2);
    let reloaded = load_or_init_chain(&store, fresh, now_utc, &mut rx, Some(&mldsa)).unwrap();
    assert_eq!(reloaded.height(), 2);
    assert_eq!(reloaded.tip_hash(), chain.tip_hash());
    assert_eq!(reloaded.balances.get(&miner).copied(), Some(100 * COIN));

    // Verify atomic replace_chain() back to genesis + 1 block.
    store.replace_chain(&reloaded.blocks[..2]).unwrap();
    let fresh2 = ChainState::testnet(TESTNET_HALVING_INTERVAL, 2);
    let replaced = load_or_init_chain(&store, fresh2, now_utc, &mut rx, Some(&mldsa)).unwrap();
    assert_eq!(replaced.height(), 1);
    assert_eq!(replaced.balances.get(&miner).copied(), Some(50 * COIN));

    // Tamper with a byte inside blocks.bin and confirm checksum rejects it.
    let mut raw = std::fs::read(store.path()).unwrap();
    raw[12] ^= 0xff;
    std::fs::write(store.path(), &raw).unwrap();
    assert!(store.load_blocks().is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
