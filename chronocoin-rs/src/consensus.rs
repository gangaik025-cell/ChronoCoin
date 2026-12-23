//! Pure deterministic consensus primitives from SPEC.md Sections 4, 5, 6, and 8.
//!
//! Zero external crypto FFI dependencies: RandomX PoW, secp256k1 low-S, and
//! ML-DSA-65 (liboqs) verification plug in above these functions.

use crate::constants::{
    block_subsidy, DEFAULT_TARGET_HEX, MAX_FUTURE_DRIFT_SEC, MAX_TARGET_HEX, MTP_WINDOW,
    RETARGET_INTERVAL,
};
use crate::crypto::sha256d;
use crate::wire::decode_hash32_hex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    BadTimestampMtp,
    BadTimestampFuture,
    BadTarget,
    PowTargetNotMet,
    BadCoinbaseAmount { expected: u64, got: u64 },
}

/// Pairwise `sha256d` Merkle root over raw 32-byte tx IDs; odd layers duplicate last item.
pub fn merkle_root(tx_ids: &[[u8; 32]]) -> [u8; 32] {
    if tx_ids.is_empty() {
        return sha256d(&[]);
    }
    let mut layer: Vec<[u8; 32]> = tx_ids.to_vec();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity((layer.len() + 1) / 2);
        let mut i = 0;
        while i < layer.len() {
            let left = layer[i];
            let right = if i + 1 < layer.len() { layer[i + 1] } else { left };
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&left);
            combined[32..].copy_from_slice(&right);
            next.push(sha256d(&combined));
            i += 2;
        }
        layer = next;
    }
    layer[0]
}

/// Returns true iff big-endian 256-bit `pow_hash <= target`.
pub fn pow_meets_target(pow_hash: &[u8; 32], target: &[u8; 32]) -> bool {
    // Reject all-zero target or overly loose target above MAX_TARGET_HEX.
    let max_target = decode_hash32_hex(MAX_TARGET_HEX).expect("valid MAX_TARGET_HEX");
    if target.iter().all(|&b| b == 0) || target > &max_target {
        return false;
    }
    pow_hash <= target
}

/// Multiply big-endian 256-bit integer `val` by `u64` `factor`, returning 320-bit result as 5x `u64` LE limbs.
fn u256_mul_u64(val: &[u8; 32], factor: u64) -> [u64; 5] {
    let mut out = [0u64; 5];
    let mut carry = 0u128;
    for i in 0..4 {
        let start = 24 - i * 8;
        let limb = u64::from_be_bytes(val[start..start + 8].try_into().unwrap()) as u128;
        let prod = limb * (factor as u128) + carry;
        out[i] = prod as u64;
        carry = prod >> 64;
    }
    out[4] = carry as u64;
    out
}

/// Divide 320-bit integer (5x `u64` LE limbs) by nonzero `u64` `divisor`, returning quotient as BE `[u8; 32]` (clamped to `u256::MAX`).
fn u320_div_u64_to_be256(num: [u64; 5], divisor: u64) -> [u8; 32] {
    let d = divisor as u128;
    let mut rem = 0u128;
    let mut q = [0u64; 5];
    for i in (0..5).rev() {
        let cur = (rem << 64) | (num[i] as u128);
        q[i] = (cur / d) as u64;
        rem = cur % d;
    }
    if q[4] > 0 {
        return [0xff; 32];
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        let start = 24 - i * 8;
        out[start..start + 8].copy_from_slice(&q[i].to_be_bytes());
    }
    out
}

/// Deterministic difficulty retargeting from SPEC.md Section 5.
///
/// `window_start_ts` is `blocks[height - RETARGET_INTERVAL].timestamp`.
/// `prev_ts` is `blocks[height - 1].timestamp`.
pub fn next_target(
    height: u64,
    prev_target: [u8; 32],
    prev_ts: u64,
    window_start_ts: u64,
    target_block_time_sec: u64,
) -> [u8; 32] {
    if height <= RETARGET_INTERVAL {
        return decode_hash32_hex(DEFAULT_TARGET_HEX).expect("valid DEFAULT_TARGET_HEX");
    }
    if height % RETARGET_INTERVAL != 1 {
        return prev_target;
    }
    let expected_time = (RETARGET_INTERVAL - 1)
        .saturating_mul(target_block_time_sec)
        .max(1);
    let min_actual = (expected_time / 4).max(1);
    let max_actual = expected_time.saturating_mul(4);
    let raw_actual = prev_ts.saturating_sub(window_start_ts).max(1);
    let actual_time = raw_actual.clamp(min_actual, max_actual);

    let scaled = u256_mul_u64(&prev_target, actual_time);
    let mut candidate = u320_div_u64_to_be256(scaled, expected_time);

    let max_target = decode_hash32_hex(MAX_TARGET_HEX).expect("valid MAX_TARGET_HEX");
    if candidate.iter().all(|&b| b == 0) {
        candidate[31] = 1;
    }
    if candidate > max_target {
        candidate = max_target;
    }
    candidate
}

/// Validate block timestamp against 11-block Median Time Past and `MAX_FUTURE_DRIFT_SEC`.
pub fn check_timestamp_bounds(
    timestamp: u64,
    prev_timestamps: &[u64],
    now_utc: u64,
) -> Result<(), ConsensusError> {
    if timestamp > now_utc.saturating_add(MAX_FUTURE_DRIFT_SEC) {
        return Err(ConsensusError::BadTimestampFuture);
    }
    if !prev_timestamps.is_empty() {
        let start = prev_timestamps.len().saturating_sub(MTP_WINDOW);
        let mut window = prev_timestamps[start..].to_vec();
        window.sort_unstable();
        let mtp = window[window.len() / 2];
        if timestamp <= mtp {
            return Err(ConsensusError::BadTimestampMtp);
        }
    }
    Ok(())
}

/// Enforce exact coinbase payout (`expected_subsidy + sum(tx_fees)`) against hard supply cap.
pub fn validate_coinbase_amount(
    height: u64,
    halving_interval: u64,
    total_issued_before: u64,
    total_fees: u64,
    coinbase_amount: u64,
) -> Result<(), ConsensusError> {
    let subsidy = block_subsidy(height, halving_interval, total_issued_before);
    let expected = subsidy.saturating_add(total_fees);
    if coinbase_amount != expected {
        return Err(ConsensusError::BadCoinbaseAmount {
            expected,
            got: coinbase_amount,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{COIN, MAX_SUPPLY, TESTNET_HALVING_INTERVAL};

    #[test]
    fn merkle_root_handles_single_even_and_odd_layers() {
        let a = sha256d(b"tx-a");
        let b = sha256d(b"tx-b");
        let c = sha256d(b"tx-c");
        assert_eq!(merkle_root(&[a]), a);

        let mut ab = [0u8; 64];
        ab[..32].copy_from_slice(&a);
        ab[32..].copy_from_slice(&b);
        assert_eq!(merkle_root(&[a, b]), sha256d(&ab));

        let mut cc = [0u8; 64];
        cc[..32].copy_from_slice(&c);
        cc[32..].copy_from_slice(&c);
        let mut top = [0u8; 64];
        top[..32].copy_from_slice(&sha256d(&ab));
        top[32..].copy_from_slice(&sha256d(&cc));
        assert_eq!(merkle_root(&[a, b, c]), sha256d(&top));
    }

    #[test]
    fn retarget_clamps_and_respects_max_target_floor() {
        let default_t = decode_hash32_hex(DEFAULT_TARGET_HEX).unwrap();
        let max_t = decode_hash32_hex(MAX_TARGET_HEX).unwrap();

        // Non-retarget height stays unchanged
        assert_eq!(next_target(5, default_t, 100, 50, 5), default_t);
        assert_eq!(next_target(12, default_t, 100, 50, 5), default_t);

        // Very slow mining hits 4x clamp: 0x03ff..ff * 4 = 0x0fff..fc (exact)
        let slowed = next_target(11, default_t, 10_000, 0, 5);
        let mut expected_4x = max_t;
        expected_4x[31] = 0xfc;
        assert_eq!(slowed, expected_4x);

        // Starting from MAX_TARGET_HEX, slow mining is clamped at MAX_TARGET_HEX floor
        assert_eq!(next_target(11, max_t, 10_000, 0, 5), max_t);

        // Very fast mining hits 0.25x clamp (target becomes smaller / harder)
        let faster = next_target(11, default_t, 1, 0, 5);
        assert!(faster < default_t);
        assert!(faster.iter().any(|&b| b != 0));
    }

    #[test]
    fn timestamp_bounds_enforce_mtp_and_future_drift() {
        let prev = [100, 105, 110, 115, 120];
        // Median is 110 -> must be strictly greater than 110
        assert_eq!(
            check_timestamp_bounds(110, &prev, 200),
            Err(ConsensusError::BadTimestampMtp)
        );
        assert_eq!(check_timestamp_bounds(111, &prev, 200), Ok(()));
        assert_eq!(
            check_timestamp_bounds(200 + MAX_FUTURE_DRIFT_SEC + 1, &prev, 200),
            Err(ConsensusError::BadTimestampFuture)
        );
    }

    #[test]
    fn coinbase_and_pow_bounds_checked() {
        assert_eq!(
            validate_coinbase_amount(0, TESTNET_HALVING_INTERVAL, 0, 100, 50 * COIN + 100),
            Ok(())
        );
        assert_eq!(
            validate_coinbase_amount(0, TESTNET_HALVING_INTERVAL, MAX_SUPPLY - 10, 5, 16),
            Err(ConsensusError::BadCoinbaseAmount { expected: 15, got: 16 })
        );

        let target = decode_hash32_hex(DEFAULT_TARGET_HEX).unwrap();
        let easy_hash = [0x01; 32];
        let hard_hash = [0x0f; 32];
        assert!(pow_meets_target(&easy_hash, &target));
        assert!(!pow_meets_target(&hard_hash, &target));
        assert!(!pow_meets_target(&easy_hash, &[0u8; 32]));
    }
}
