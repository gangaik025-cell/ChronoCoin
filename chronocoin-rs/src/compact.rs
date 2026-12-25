//! Compact block relay codec and mempool reconstruction (BIP-152-inspired).
//!
//! Especially important for ChronoCoin because ML-DSA-65 transactions are ~5.3 KB each:
//! peers relay a 6-byte short ID per non-coinbase transaction and reconstruct full
//! blocks locally from their mempool, only requesting genuinely missing transactions.

use std::collections::HashMap;

use crate::chain::{block_hash, tx_id, BlockV1};
use crate::crypto::sha256d;
use crate::mempool::Mempool;
use crate::wire::{
    decode_header_v1, decode_tx_v1, encode_header_v1, encode_tx_v1, BlockHeaderV1, TxV1,
    WireError, MAX_BLOCK_TXS,
};

pub const SHORT_TX_ID_LEN: usize = 6;

/// Compute a 6-byte truncated double-SHA256 short transaction ID scoped to `block_hash`.
pub fn short_tx_id(blk_hash: &[u8; 32], full_tx_id: &[u8; 32]) -> [u8; SHORT_TX_ID_LEN] {
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(blk_hash);
    preimage[32..].copy_from_slice(full_tx_id);
    let h = sha256d(&preimage);
    let mut out = [0u8; SHORT_TX_ID_LEN];
    out.copy_from_slice(&h[..SHORT_TX_ID_LEN]);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactBlock {
    pub header: BlockHeaderV1,
    pub coinbase: TxV1,
    pub short_ids: Vec<[u8; SHORT_TX_ID_LEN]>,
}

/// Build a `CompactBlock` from a full validated block (coinbase inline, others as 6B short IDs).
pub fn build_compact_block(block: &BlockV1) -> Result<CompactBlock, WireError> {
    if block.txs.is_empty() {
        return Err(WireError::Truncated("compact block missing coinbase"));
    }
    let bh = block_hash(&block.header)?;
    let mut short_ids = Vec::with_capacity(block.txs.len() - 1);
    for tx in &block.txs[1..] {
        let tid = tx_id(tx)?;
        short_ids.push(short_tx_id(&bh, &tid));
    }
    Ok(CompactBlock {
        header: block.header.clone(),
        coinbase: block.txs[0].clone(),
        short_ids,
    })
}

pub fn encode_compact_block(cb: &CompactBlock) -> Result<Vec<u8>, WireError> {
    if cb.short_ids.len() > MAX_BLOCK_TXS {
        return Err(WireError::LengthExceeded {
            field: "short_ids",
            len: cb.short_ids.len(),
            max: MAX_BLOCK_TXS,
        });
    }
    let hb = encode_header_v1(&cb.header)?;
    let cbb = encode_tx_v1(&cb.coinbase)?;
    let mut out = Vec::with_capacity(12 + hb.len() + cbb.len() + cb.short_ids.len() * SHORT_TX_ID_LEN);
    out.extend_from_slice(&(hb.len() as u32).to_le_bytes());
    out.extend_from_slice(&hb);
    out.extend_from_slice(&(cbb.len() as u32).to_le_bytes());
    out.extend_from_slice(&cbb);
    out.extend_from_slice(&(cb.short_ids.len() as u32).to_le_bytes());
    for sid in &cb.short_ids {
        out.extend_from_slice(sid);
    }
    Ok(out)
}

pub fn decode_compact_block(buf: &[u8]) -> Result<CompactBlock, WireError> {
    let mut off = 0usize;
    let read_u32 = |b: &[u8], o: &mut usize, ctx: &'static str| -> Result<usize, WireError> {
        let end = o.checked_add(4).ok_or(WireError::Truncated(ctx))?;
        if end > b.len() {
            return Err(WireError::Truncated(ctx));
        }
        let v = u32::from_le_bytes(b[*o..end].try_into().unwrap()) as usize;
        *o = end;
        Ok(v)
    };

    let h_len = read_u32(buf, &mut off, "compact header len")?;
    let h_end = off.checked_add(h_len).ok_or(WireError::Truncated("compact header"))?;
    if h_end > buf.len() {
        return Err(WireError::Truncated("compact header"));
    }
    let header = decode_header_v1(&buf[off..h_end])?;
    off = h_end;

    let cb_len = read_u32(buf, &mut off, "compact coinbase len")?;
    let cb_end = off.checked_add(cb_len).ok_or(WireError::Truncated("compact coinbase"))?;
    if cb_end > buf.len() {
        return Err(WireError::Truncated("compact coinbase"));
    }
    let coinbase = decode_tx_v1(&buf[off..cb_end])?;
    off = cb_end;

    let count = read_u32(buf, &mut off, "short_ids count")?;
    if count > MAX_BLOCK_TXS {
        return Err(WireError::LengthExceeded {
            field: "short_ids",
            len: count,
            max: MAX_BLOCK_TXS,
        });
    }
    let sids_end = off
        .checked_add(count.saturating_mul(SHORT_TX_ID_LEN))
        .ok_or(WireError::Truncated("short_ids"))?;
    if sids_end > buf.len() {
        return Err(WireError::Truncated("short_ids"));
    }
    let mut short_ids = Vec::with_capacity(count);
    for _ in 0..count {
        let mut sid = [0u8; SHORT_TX_ID_LEN];
        sid.copy_from_slice(&buf[off..off + SHORT_TX_ID_LEN]);
        off += SHORT_TX_ID_LEN;
        short_ids.push(sid);
    }
    if off != buf.len() {
        return Err(WireError::TrailingBytes("compact block"));
    }
    Ok(CompactBlock {
        header,
        coinbase,
        short_ids,
    })
}

/// Attempt to reconstruct a full `BlockV1` from `mempool`.
/// Returns `(Some(block), [])` if all non-coinbase transactions were present,
/// or `(None, missing_indices)` listing 0-based indices into `cb.short_ids`.
pub fn reconstruct_block_from_mempool(
    cb: &CompactBlock,
    mempool: &Mempool,
) -> Result<(Option<BlockV1>, Vec<u16>), WireError> {
    let bh = block_hash(&cb.header)?;
    let mut by_short: HashMap<[u8; SHORT_TX_ID_LEN], &TxV1> = HashMap::new();
    for (tid, tx) in mempool.iter() {
        by_short.entry(short_tx_id(&bh, tid)).or_insert(tx);
    }

    let mut txs = Vec::with_capacity(1 + cb.short_ids.len());
    txs.push(cb.coinbase.clone());
    let mut missing = Vec::new();
    for (idx, sid) in cb.short_ids.iter().enumerate() {
        match by_short.get(sid) {
            Some(tx) => txs.push((*tx).clone()),
            None => missing.push(idx as u16),
        }
    }
    if missing.is_empty() {
        Ok((
            Some(BlockV1 {
                header: cb.header.clone(),
                txs,
            }),
            Vec::new(),
        ))
    } else {
        Ok((None, missing))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::TESTNET_CHAIN_ID;
    use crate::wire::{decode_hash32_hex, TxType};

    fn make_tx(sender: &str, nonce: u64, fee: u64) -> TxV1 {
        TxV1 {
            chain_id: TESTNET_CHAIN_ID.to_string(),
            tx_type: TxType::Transfer,
            sig_version: 2,
            sender: sender.to_string(),
            recipient: "lc1v1_222222222222222222222222222222222222222222222222".to_string(),
            amount: 1000,
            fee,
            nonce,
            public_key: vec![0xaa; 1952],
            signature: vec![0xbb; 3309],
            payload_bytes: vec![],
        }
    }

    #[test]
    fn compact_block_roundtrip_and_mempool_reconstruction() {
        let header = BlockHeaderV1 {
            version: 1,
            height: 5,
            prev_hash: [0x11; 32],
            timestamp: 1_700_000_050,
            merkle_root: [0x22; 32],
            target: decode_hash32_hex(crate::constants::DEFAULT_TARGET_HEX).unwrap(),
            nonce: 42,
            miner: "MINER".to_string(),
        };
        let coinbase = TxV1 {
            chain_id: TESTNET_CHAIN_ID.to_string(),
            tx_type: TxType::Coinbase,
            sig_version: 0,
            sender: "COINBASE".to_string(),
            recipient: "lc1v1_222222222222222222222222222222222222222222222222".to_string(),
            amount: 50_0000_0000,
            fee: 0,
            nonce: 5,
            public_key: vec![],
            signature: vec![],
            payload_bytes: vec![],
        };
        let tx1 = make_tx("s1", 0, 10_000);
        let tx2 = make_tx("s2", 0, 10_000);
        let full = BlockV1 {
            header,
            txs: vec![coinbase, tx1.clone(), tx2.clone()],
        };

        let cb = build_compact_block(&full).unwrap();
        let encoded = encode_compact_block(&cb).unwrap();
        assert_eq!(decode_compact_block(&encoded).unwrap(), cb);

        // Trailing byte must be rejected.
        let mut bad = encoded.clone();
        bad.push(0x00);
        assert_eq!(decode_compact_block(&bad), Err(WireError::TrailingBytes("compact block")));

        // Full reconstruction when mempool has both ~5.3 KB ML-DSA-65 txs.
        let mut mp = Mempool::default();
        mp.insert(tx_id(&tx1).unwrap(), tx1).unwrap();
        let (rebuilt_partial, missing) = reconstruct_block_from_mempool(&cb, &mp).unwrap();
        assert!(rebuilt_partial.is_none());
        assert_eq!(missing, vec![1]);

        mp.insert(tx_id(&tx2).unwrap(), tx2).unwrap();
        let (rebuilt_full, missing2) = reconstruct_block_from_mempool(&cb, &mp).unwrap();
        assert!(missing2.is_empty());
        assert_eq!(rebuilt_full.unwrap(), full);
    }
}
