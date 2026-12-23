//! ChronoCoin core library (Rust scaffold).
//!
//! Matches `SPEC.md` and `localchain/wire.py` (`CC01` canonical binary codec).
//! Includes pure-Rust ECDSA secp256k1 low-S verification plus dynamic FFI bindings
//! for `liboqs` (ML-DSA-65 / FIPS 204) and `librandomx` (light-mode epoch-rotated PoW).

pub mod consensus;
pub mod constants;
pub mod crypto;
pub mod native;
pub mod wire;
