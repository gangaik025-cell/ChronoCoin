//! ChronoCoin core library (Rust scaffold).
//!
//! Matches `SPEC.md` and `localchain/wire.py` (`CC01` canonical binary codec).
//! Next milestones: RandomX FFI, secp256k1 low-S, ML-DSA-65 (liboqs), storage, and P2P.

pub mod consensus;
pub mod constants;
pub mod crypto;
pub mod wire;
