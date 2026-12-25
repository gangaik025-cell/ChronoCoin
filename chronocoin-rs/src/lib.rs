//! ChronoCoin core library (Rust).
//!
//! Matches `SPEC.md` and `localchain/wire.py` (`CC01` canonical binary codec).
//! Includes pure-Rust ECDSA secp256k1 low-S verification, dynamic FFI bindings
//! for `liboqs` (ML-DSA-65 / FIPS 204) and `librandomx` (light-mode epoch-rotated PoW),
//! binary-native chain state + fork-choice reorg engine, bounded fee-rate mempool,
//! atomic block storage, and `CC01` binary TCP P2P networking.

pub mod chain;
pub mod compact;
pub mod consensus;
pub mod constants;
pub mod crypto;
pub mod mempool;
pub mod native;
pub mod p2p;
pub mod storage;
pub mod wallet;
pub mod wire;
