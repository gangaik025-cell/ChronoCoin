//! ChronoCoin core library (Rust).
//!
//! Matches `SPEC.md` and `localchain/wire.py` (`CC01` canonical binary codec).
//! Includes pure-Rust ECDSA secp256k1 low-S verification, dynamic FFI bindings
//! for `liboqs` (ML-DSA-65 / FIPS 204) and `librandomx` (light-mode epoch-rotated PoW),
//! a binary-native chain state + fork-choice reorg engine, and atomic block storage.

pub mod chain;
pub mod consensus;
pub mod constants;
pub mod crypto;
pub mod native;
pub mod storage;
pub mod wire;
