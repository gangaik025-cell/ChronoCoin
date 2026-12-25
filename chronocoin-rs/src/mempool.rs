//! Bounded, fee-rate-ordered mempool with PQC-aware weight accounting and eviction.
//!
//! Protects nodes against memory exhaustion from large ML-DSA-65 transactions
//! (~1,952B pubkey + up to 3,309B signature per tx).

use std::collections::HashMap;

use crate::wire::{encode_tx_v1, TxV1, WireError};

/// Default global mempool byte cap (4 MiB).
pub const DEFAULT_MAX_MEMPOOL_BYTES: usize = 4 * 1024 * 1024;
/// Default cap on pending transactions per sender address.
pub const DEFAULT_MAX_PER_SENDER: usize = 16;
/// Default minimum relay fee rate (base units per 1,000 serialized bytes).
pub const DEFAULT_MIN_FEE_PER_KB: u64 = 100;

/// Compute serialized byte weight of a canonical `CC01` transaction.
/// Note: witness/signature bytes count 1:1 toward weight for conservative DoS protection.
pub fn tx_weight_bytes(tx: &TxV1) -> Result<usize, WireError> {
    Ok(encode_tx_v1(tx)?.len())
}

/// Fee rate scaled by 1,000 bytes (integer base units per KB) for deterministic ordering.
pub fn fee_per_kb(fee: u64, weight_bytes: usize) -> u64 {
    if weight_bytes == 0 {
        return 0;
    }
    ((fee as u128) * 1_000 / (weight_bytes as u128)).min(u64::MAX as u128) as u64
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolError {
    Wire(WireError),
    FeeRateTooLow { min_per_kb: u64, got_per_kb: u64 },
    SenderLimitExceeded { sender: String, max: usize },
    MempoolFull { needed_per_kb: u64, got_per_kb: u64 },
    TxTooLarge { bytes: usize, max: usize },
}

impl From<WireError> for MempoolError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}

#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub tx: TxV1,
    pub bytes: usize,
    pub fee_per_kb: u64,
}

#[derive(Debug, Clone)]
pub struct Mempool {
    entries: HashMap<[u8; 32], MempoolEntry>,
    pub total_bytes: usize,
    pub max_bytes: usize,
    pub max_per_sender: usize,
    pub min_fee_per_kb: u64,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_MEMPOOL_BYTES,
            DEFAULT_MAX_PER_SENDER,
            DEFAULT_MIN_FEE_PER_KB,
        )
    }
}

impl Mempool {
    pub fn new(max_bytes: usize, max_per_sender: usize, min_fee_per_kb: u64) -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
            max_bytes,
            max_per_sender,
            min_fee_per_kb,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains_key(&self, id: &[u8; 32]) -> bool {
        self.entries.contains_key(id)
    }

    pub fn get(&self, id: &[u8; 32]) -> Option<&MempoolEntry> {
        self.entries.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8; 32], &TxV1)> {
        self.entries.iter().map(|(k, v)| (k, &v.tx))
    }

    pub fn sender_count(&self, sender: &str) -> usize {
        self.entries.values().filter(|e| e.tx.sender == sender).count()
    }

    /// Insert a validated transaction, enforcing fee-rate floor, per-sender cap,
    /// and global byte cap with lowest-fee-rate eviction.
    pub fn insert(&mut self, id: [u8; 32], tx: TxV1) -> Result<Vec<[u8; 32]>, MempoolError> {
        if self.entries.contains_key(&id) {
            return Ok(Vec::new());
        }
        let bytes = tx_weight_bytes(&tx)?;
        if bytes > self.max_bytes {
            return Err(MempoolError::TxTooLarge {
                bytes,
                max: self.max_bytes,
            });
        }
        let rate = fee_per_kb(tx.fee, bytes);
        if rate < self.min_fee_per_kb {
            return Err(MempoolError::FeeRateTooLow {
                min_per_kb: self.min_fee_per_kb,
                got_per_kb: rate,
            });
        }
        if self.sender_count(&tx.sender) >= self.max_per_sender {
            return Err(MempoolError::SenderLimitExceeded {
                sender: tx.sender,
                max: self.max_per_sender,
            });
        }

        let mut evicted = Vec::new();
        if self.total_bytes + bytes > self.max_bytes {
            // Sort resident entries by lowest fee_per_kb first (deterministic tie-break by tx_id).
            let mut victims: Vec<([u8; 32], u64, usize)> = self
                .entries
                .iter()
                .map(|(k, v)| (*k, v.fee_per_kb, v.bytes))
                .collect();
            victims.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)));

            let mut freed = 0usize;
            for (vid, vrate, vbytes) in victims {
                if vrate >= rate {
                    return Err(MempoolError::MempoolFull {
                        needed_per_kb: vrate.saturating_add(1),
                        got_per_kb: rate,
                    });
                }
                evicted.push(vid);
                freed += vbytes;
                if self.total_bytes - freed + bytes <= self.max_bytes {
                    break;
                }
            }
            if self.total_bytes - freed + bytes > self.max_bytes {
                return Err(MempoolError::MempoolFull {
                    needed_per_kb: rate.saturating_add(1),
                    got_per_kb: rate,
                });
            }
            for vid in &evicted {
                if let Some(removed) = self.entries.remove(vid) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
                }
            }
        }

        self.total_bytes += bytes;
        self.entries.insert(
            id,
            MempoolEntry {
                tx,
                bytes,
                fee_per_kb: rate,
            },
        );
        Ok(evicted)
    }

    /// Remove any entries failing `keep_fn`.
    pub fn retain<F>(&mut self, mut keep_fn: F)
    where
        F: FnMut(&[u8; 32], &TxV1) -> bool,
    {
        self.entries.retain(|k, v| keep_fn(k, &v.tx));
        self.total_bytes = self.entries.values().map(|e| e.bytes).sum();
    }

    /// Select transactions for a block template sorted by highest fee rate first,
    /// staying strictly within `max_tx_bytes`.
    pub fn select_for_block(&self, max_tx_bytes: usize) -> Vec<TxV1> {
        let mut ranked: Vec<(&[u8; 32], &MempoolEntry)> = self.entries.iter().collect();
        ranked.sort_by(|a, b| {
            b.1.fee_per_kb
                .cmp(&a.1.fee_per_kb)
                .then_with(|| a.0.cmp(b.0))
        });
        let mut used = 0usize;
        let mut out = Vec::new();
        for (_, entry) in ranked {
            if used + entry.bytes <= max_tx_bytes {
                used += entry.bytes;
                out.push(entry.tx.clone());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::TESTNET_CHAIN_ID;
    use crate::wire::TxType;

    fn sample_tx(sender: &str, fee: u64, nonce: u64, sig_len: usize) -> TxV1 {
        TxV1 {
            chain_id: TESTNET_CHAIN_ID.to_string(),
            tx_type: TxType::Transfer,
            sig_version: if sig_len > 100 { 2 } else { 1 },
            sender: sender.to_string(),
            recipient: "lc1v1_222222222222222222222222222222222222222222222222".to_string(),
            amount: 1_000,
            fee,
            nonce,
            public_key: vec![0xaa; if sig_len > 100 { 1952 } else { 56 }],
            signature: vec![0xbb; sig_len],
            payload_bytes: vec![],
        }
    }

    #[test]
    fn mempool_enforces_fee_rate_sender_cap_and_evicts_cheapest() {
        let tx_small_low = sample_tx("s1", 100, 0, 64);
        let sz_small = tx_weight_bytes(&tx_small_low).unwrap();
        let tx_small_high = sample_tx("s2", 1_000, 0, 64);
        let tx_pqc = sample_tx("s3", 50_000, 0, 3_309);
        let sz_pqc = tx_weight_bytes(&tx_pqc).unwrap();
        assert!(sz_pqc > sz_small * 15);

        // Cap fits one PQC tx OR ~15 small txs.
        let mut mp = Mempool::new(sz_pqc, 2, 100);
        assert!(mp.insert([1; 32], sample_tx("s0", 1, 0, 64)).is_err()); // fee rate < 100/KB

        mp.insert([10; 32], tx_small_low.clone()).unwrap();
        mp.insert([11; 32], sample_tx("s1", 500, 1, 64)).unwrap();
        assert_eq!(
            mp.insert([12; 32], sample_tx("s1", 600, 2, 64)),
            Err(MempoolError::SenderLimitExceeded {
                sender: "s1".to_string(),
                max: 2,
            })
        );

        // Fill remaining capacity with high-rate tx_small_high, then insert PQC tx paying highest rate.
        mp.insert([20; 32], tx_small_high).unwrap();
        assert!(mp.total_bytes <= sz_pqc);

        let mut mp2 = Mempool::new(sz_small + 10, 4, 100);
        mp2.insert([1; 32], tx_small_low).unwrap();
        // Equal/lower fee rate rejected when full.
        assert!(mp2.insert([2; 32], sample_tx("s2", 50, 0, 64)).is_err());
        // Higher fee rate evicts cheapest tx cleanly.
        let evicted = mp2.insert([3; 32], sample_tx("s3", 2_000, 0, 64)).unwrap();
        assert_eq!(evicted, vec![[1; 32]]);
        assert!(mp2.contains_key(&[3; 32]));
        assert!(!mp2.contains_key(&[1; 32]));
    }

    #[test]
    fn select_for_block_prefers_highest_fee_rate() {
        let mut mp = Mempool::default();
        mp.insert([1; 32], sample_tx("s1", 200, 0, 64)).unwrap();
        mp.insert([2; 32], sample_tx("s2", 5_000, 0, 64)).unwrap();
        mp.insert([3; 32], sample_tx("s3", 1_000, 0, 64)).unwrap();

        let sz = tx_weight_bytes(&sample_tx("s1", 200, 0, 64)).unwrap();
        let picked = mp.select_for_block(sz * 2);
        assert_eq!(picked.len(), 2);
        assert_eq!(picked[0].fee, 5_000);
        assert_eq!(picked[1].fee, 1_000);
    }
}
