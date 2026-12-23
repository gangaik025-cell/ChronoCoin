//! Consensus and network-profile constants mirrored from SPEC.md (v0.3-testnet).
//!
//! WARNING: Experimental prototype constants. Not audited or production-ready.

pub const TESTNET_CHAIN_ID: &str = "localchain-testnet-v1";
pub const MAINNET_PLANNED_CHAIN_ID: &str = "localchain-mainnet-v1";

pub const COIN: u64 = 100_000_000;
pub const MAX_COINS: u64 = 21_000_000;
pub const MAX_SUPPLY: u64 = MAX_COINS * COIN;
pub const INITIAL_REWARD: u64 = 50 * COIN;

pub const TESTNET_HALVING_INTERVAL: u64 = 210;
pub const MAINNET_HALVING_INTERVAL: u64 = 210_000;

pub const TESTNET_RANDOMX_SEED_INTERVAL: u64 = 20;
pub const MAINNET_RANDOMX_SEED_INTERVAL: u64 = 2_048;

pub const DEFAULT_RANDOMX_SEED_KEY: &[u8] = b"localchain-randomx-v1";

pub const RETARGET_INTERVAL: u64 = 10;
pub const MTP_WINDOW: usize = 11;
pub const MAX_FUTURE_DRIFT_SEC: u64 = 7_200;
pub const MAX_BLOCK_BYTES: usize = 512_000;

pub const DEFAULT_TARGET_HEX: &str =
    "03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
pub const MAX_TARGET_HEX: &str =
    "0fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

pub const DEFAULT_MIN_FEE: u64 = 100;
pub const DEFAULT_TARGET_BLOCK_TIME_SEC: u64 = 5;

pub const ML_DSA_65_PK_BYTES: usize = 1_952;
pub const ML_DSA_65_SK_BYTES: usize = 4_032;
pub const ML_DSA_65_MAX_SIG_BYTES: usize = 3_309;

/// Deterministic block subsidy formula from SPEC.md Section 2.
pub fn block_subsidy(height: u64, halving_interval: u64, total_issued: u64) -> u64 {
    if halving_interval == 0 {
        return 0;
    }
    let halvings = height / halving_interval;
    if halvings >= 64 {
        return 0;
    }
    let raw = INITIAL_REWARD >> halvings;
    let remaining = MAX_SUPPLY.saturating_sub(total_issued);
    raw.min(remaining)
}
