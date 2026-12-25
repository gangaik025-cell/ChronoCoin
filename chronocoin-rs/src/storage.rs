//! Atomic binary block storage (`blocks.bin`) and deterministic state snapshot index
//! (`state.bin`) with framing, integrity checksums, crash-tail recovery, and atomic
//! temp-file + fsync + rename replacement.
//!
//! Pure stdlib implementation (no C database dependency yet). `state.bin` uses sorted
//! `BTreeMap` serialization for byte-for-byte deterministic snapshots, while `blocks.bin`
//! remains the canonical replayable block log.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::chain::{block_hash, BlockV1, ChainError, ChainState};
use crate::constants::MAX_BLOCK_BYTES;
use crate::crypto::sha256d;
use crate::native::{MlDsa65, RandomXLight};
use crate::wire::{
    decode_header_v1, decode_tx_v1, encode_header_v1, encode_tx_v1, TxV1, WireError, MAX_BLOCK_TXS,
    WIRE_MAGIC,
};

const RECORD_HEADER_LEN: usize = 4 + 4; // CC01 + u32 payload_len
const RECORD_CHECKSUM_LEN: usize = 4; // first 4 bytes of sha256d(payload)
const STATE_MAGIC: [u8; 4] = *b"CS01";
const MAX_STATE_ENTRIES: usize = 1_000_000;
const MAX_STATE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSnapshot {
    pub height: u64,
    pub tip_hash: [u8; 32],
    pub total_issued: u64,
    pub total_work: u128,
    pub balances: BTreeMap<String, u64>,
    pub nonces: BTreeMap<String, u64>,
}

impl StateSnapshot {
    pub fn from_chain(chain: &ChainState) -> Self {
        Self {
            height: chain.height(),
            tip_hash: chain.tip_hash(),
            total_issued: chain.total_issued,
            total_work: chain.total_work,
            balances: chain.balances.iter().map(|(k, v)| (k.clone(), *v)).collect(),
            nonces: chain.nonces.iter().map(|(k, v)| (k.clone(), *v)).collect(),
        }
    }
}

pub fn encode_state_snapshot(snap: &StateSnapshot) -> Result<Vec<u8>, String> {
    if snap.balances.len() > MAX_STATE_ENTRIES || snap.nonces.len() > MAX_STATE_ENTRIES {
        return Err("state snapshot exceeds MAX_STATE_ENTRIES".to_string());
    }
    let mut payload = Vec::new();
    payload.extend_from_slice(&snap.height.to_le_bytes());
    payload.extend_from_slice(&snap.tip_hash);
    payload.extend_from_slice(&snap.total_issued.to_le_bytes());
    payload.extend_from_slice(&snap.total_work.to_le_bytes());

    let write_map = |buf: &mut Vec<u8>, map: &BTreeMap<String, u64>| -> Result<(), String> {
        buf.extend_from_slice(&(map.len() as u32).to_le_bytes());
        for (k, v) in map {
            let kb = k.as_bytes();
            if kb.len() > 256 {
                return Err("state key exceeds 256 bytes".to_string());
            }
            buf.extend_from_slice(&(kb.len() as u32).to_le_bytes());
            buf.extend_from_slice(kb);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        Ok(())
    };
    write_map(&mut payload, &snap.balances)?;
    write_map(&mut payload, &snap.nonces)?;

    if payload.len() > MAX_STATE_BYTES {
        return Err("state snapshot exceeds MAX_STATE_BYTES".to_string());
    }
    let ck = sha256d(&payload);
    let mut out = Vec::with_capacity(8 + payload.len() + RECORD_CHECKSUM_LEN);
    out.extend_from_slice(&STATE_MAGIC);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&ck[..RECORD_CHECKSUM_LEN]);
    Ok(out)
}

pub fn decode_state_snapshot(raw: &[u8]) -> Result<StateSnapshot, String> {
    if raw.len() < 8 + RECORD_CHECKSUM_LEN {
        return Err("state.bin truncated".to_string());
    }
    if raw[0..4] != STATE_MAGIC {
        return Err("invalid state.bin magic".to_string());
    }
    let len = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
    if len > MAX_STATE_BYTES {
        return Err("state.bin payload exceeds MAX_STATE_BYTES".to_string());
    }
    let expected_total = 8usize
        .checked_add(len)
        .and_then(|v| v.checked_add(RECORD_CHECKSUM_LEN))
        .ok_or_else(|| "state.bin length overflow".to_string())?;
    if raw.len() != expected_total {
        return Err("state.bin length mismatch".to_string());
    }
    let payload = &raw[8..8 + len];
    let given_ck = &raw[8 + len..expected_total];
    let expected_ck = sha256d(payload);
    if &expected_ck[..RECORD_CHECKSUM_LEN] != given_ck {
        return Err("state.bin checksum mismatch".to_string());
    }

    if payload.len() < 8 + 32 + 8 + 16 {
        return Err("state.bin header truncated".to_string());
    }
    let height = u64::from_le_bytes(payload[0..8].try_into().unwrap());
    let mut tip_hash = [0u8; 32];
    tip_hash.copy_from_slice(&payload[8..40]);
    let total_issued = u64::from_le_bytes(payload[40..48].try_into().unwrap());
    let total_work = u128::from_le_bytes(payload[48..64].try_into().unwrap());

    let mut off = 64usize;
    let read_map = |buf: &[u8], o: &mut usize| -> Result<BTreeMap<String, u64>, String> {
        let end = o.checked_add(4).ok_or_else(|| "state map count overflow".to_string())?;
        if end > buf.len() {
            return Err("state map count truncated".to_string());
        }
        let count = u32::from_le_bytes(buf[*o..end].try_into().unwrap()) as usize;
        if count > MAX_STATE_ENTRIES {
            return Err("state map exceeds MAX_STATE_ENTRIES".to_string());
        }
        *o = end;
        let mut map = BTreeMap::new();
        for _ in 0..count {
            let klen_end = o.checked_add(4).ok_or_else(|| "state key len overflow".to_string())?;
            if klen_end > buf.len() {
                return Err("state key len truncated".to_string());
            }
            let klen = u32::from_le_bytes(buf[*o..klen_end].try_into().unwrap()) as usize;
            if klen > 256 {
                return Err("state key exceeds 256 bytes".to_string());
            }
            *o = klen_end;
            let k_end = o.checked_add(klen).ok_or_else(|| "state key overflow".to_string())?;
            let v_end = k_end.checked_add(8).ok_or_else(|| "state val overflow".to_string())?;
            if v_end > buf.len() {
                return Err("state entry truncated".to_string());
            }
            let key = std::str::from_utf8(&buf[*o..k_end])
                .map_err(|_| "state key invalid utf-8".to_string())?
                .to_owned();
            let val = u64::from_le_bytes(buf[k_end..v_end].try_into().unwrap());
            map.insert(key, val);
            *o = v_end;
        }
        Ok(map)
    };

    let balances = read_map(payload, &mut off)?;
    let nonces = read_map(payload, &mut off)?;
    if off != payload.len() {
        return Err("state.bin trailing bytes".to_string());
    }

    Ok(StateSnapshot {
        height,
        tip_hash,
        total_issued,
        total_work,
        balances,
        nonces,
    })
}

pub fn encode_block_v1(block: &BlockV1) -> Result<Vec<u8>, WireError> {
    let header_bytes = encode_header_v1(&block.header)?;
    if block.txs.len() > MAX_BLOCK_TXS {
        return Err(WireError::LengthExceeded {
            field: "block_txs",
            len: block.txs.len(),
            max: MAX_BLOCK_TXS,
        });
    }
    let mut out = Vec::with_capacity(header_bytes.len() + 8);
    out.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&(block.txs.len() as u32).to_le_bytes());
    for tx in &block.txs {
        let tx_bytes = encode_tx_v1(tx)?;
        out.extend_from_slice(&(tx_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&tx_bytes);
    }
    if out.len() > MAX_BLOCK_BYTES {
        return Err(WireError::LengthExceeded {
            field: "block",
            len: out.len(),
            max: MAX_BLOCK_BYTES,
        });
    }
    Ok(out)
}

pub fn decode_block_v1(buf: &[u8]) -> Result<BlockV1, WireError> {
    if buf.len() > MAX_BLOCK_BYTES {
        return Err(WireError::LengthExceeded {
            field: "block",
            len: buf.len(),
            max: MAX_BLOCK_BYTES,
        });
    }
    let mut offset = 0usize;
    let read_u32 = |data: &[u8], off: &mut usize, field: &'static str| -> Result<usize, WireError> {
        let end = off.checked_add(4).ok_or(WireError::Truncated(field))?;
        if end > data.len() {
            return Err(WireError::Truncated(field));
        }
        let v = u32::from_le_bytes(data[*off..end].try_into().unwrap()) as usize;
        *off = end;
        Ok(v)
    };

    let header_len = read_u32(buf, &mut offset, "header_len")?;
    let header_end = offset
        .checked_add(header_len)
        .ok_or(WireError::Truncated("header"))?;
    if header_end > buf.len() {
        return Err(WireError::Truncated("header"));
    }
    let header = decode_header_v1(&buf[offset..header_end])?;
    offset = header_end;

    let tx_count = read_u32(buf, &mut offset, "tx_count")?;
    if tx_count > MAX_BLOCK_TXS {
        return Err(WireError::LengthExceeded {
            field: "block_txs",
            len: tx_count,
            max: MAX_BLOCK_TXS,
        });
    }
    let mut txs: Vec<TxV1> = Vec::with_capacity(tx_count);
    for _ in 0..tx_count {
        let tx_len = read_u32(buf, &mut offset, "tx_len")?;
        let tx_end = offset
            .checked_add(tx_len)
            .ok_or(WireError::Truncated("tx"))?;
        if tx_end > buf.len() {
            return Err(WireError::Truncated("tx"));
        }
        txs.push(decode_tx_v1(&buf[offset..tx_end])?);
        offset = tx_end;
    }
    if offset != buf.len() {
        return Err(WireError::TrailingBytes("block"));
    }
    Ok(BlockV1 { header, txs })
}

fn frame_record(payload: &[u8]) -> Vec<u8> {
    let checksum = sha256d(payload);
    let mut out = Vec::with_capacity(RECORD_HEADER_LEN + payload.len() + RECORD_CHECKSUM_LEN);
    out.extend_from_slice(&WIRE_MAGIC);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&checksum[..RECORD_CHECKSUM_LEN]);
    out
}

pub struct BlockStore {
    path: PathBuf,
    state_path: PathBuf,
}

impl BlockStore {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir).map_err(|e| format!("create data dir failed: {e}"))?;
        Ok(Self {
            path: dir.join("blocks.bin"),
            state_path: dir.join("state.bin"),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    /// Atomically persist a deterministic `StateSnapshot` (`state.bin.tmp` + fsync + rename).
    pub fn save_state_snapshot(&self, chain: &ChainState) -> Result<(), String> {
        let snap = StateSnapshot::from_chain(chain);
        let bytes = encode_state_snapshot(&snap)?;
        let tmp_path = self.state_path.with_extension("bin.tmp");
        {
            let mut f = File::create(&tmp_path)
                .map_err(|e| format!("create state.bin.tmp failed: {e}"))?;
            f.write_all(&bytes)
                .map_err(|e| format!("write state.bin.tmp failed: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("fsync state.bin.tmp failed: {e}"))?;
        }
        fs::rename(&tmp_path, &self.state_path)
            .map_err(|e| format!("atomic rename state.bin.tmp -> state.bin failed: {e}"))?;
        Ok(())
    }

    /// Load `state.bin` if present, verifying magic, bounds, and `sha256d` checksum.
    pub fn load_state_snapshot(&self) -> Result<Option<StateSnapshot>, String> {
        if !self.state_path.exists() {
            return Ok(None);
        }
        let mut raw = Vec::new();
        File::open(&self.state_path)
            .map_err(|e| format!("open state.bin failed: {e}"))?
            .read_to_end(&mut raw)
            .map_err(|e| format!("read state.bin failed: {e}"))?;
        decode_state_snapshot(&raw).map(Some)
    }

    /// Read all valid framed blocks. If a truncated crash-tail is found at EOF,
    /// truncates the file back to the last complete valid record.
    pub fn load_blocks(&self) -> Result<Vec<BlockV1>, String> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let mut raw = Vec::new();
        File::open(&self.path)
            .map_err(|e| format!("open blocks.bin failed: {e}"))?
            .read_to_end(&mut raw)
            .map_err(|e| format!("read blocks.bin failed: {e}"))?;

        let mut offset = 0usize;
        let mut valid_end = 0usize;
        let mut blocks = Vec::new();
        let mut needs_truncate = false;

        while offset < raw.len() {
            if offset + RECORD_HEADER_LEN > raw.len() {
                needs_truncate = true;
                break;
            }
            if raw[offset..offset + 4] != WIRE_MAGIC {
                return Err(format!("corrupt block record magic at offset {offset}"));
            }
            let len = u32::from_le_bytes(raw[offset + 4..offset + 8].try_into().unwrap()) as usize;
            if len > MAX_BLOCK_BYTES {
                return Err(format!("block record at offset {offset} exceeds MAX_BLOCK_BYTES"));
            }
            let record_end = offset + RECORD_HEADER_LEN + len + RECORD_CHECKSUM_LEN;
            if record_end > raw.len() {
                needs_truncate = true;
                break;
            }
            let payload = &raw[offset + RECORD_HEADER_LEN..offset + RECORD_HEADER_LEN + len];
            let given_ck = &raw[offset + RECORD_HEADER_LEN + len..record_end];
            let expected_ck = sha256d(payload);
            if &expected_ck[..RECORD_CHECKSUM_LEN] != given_ck {
                return Err(format!("checksum mismatch in blocks.bin at offset {offset}"));
            }
            let block = decode_block_v1(payload)
                .map_err(|e| format!("invalid block payload at offset {offset}: {e}"))?;
            blocks.push(block);
            offset = record_end;
            valid_end = record_end;
        }

        if needs_truncate {
            let f = OpenOptions::new()
                .write(true)
                .open(&self.path)
                .map_err(|e| format!("open blocks.bin for tail repair failed: {e}"))?;
            f.set_len(valid_end as u64)
                .map_err(|e| format!("truncate blocks.bin failed: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("fsync repaired blocks.bin failed: {e}"))?;
        }

        Ok(blocks)
    }

    /// Append a single block record and fsync.
    pub fn append_block(&self, block: &BlockV1) -> Result<(), String> {
        let payload = encode_block_v1(block).map_err(|e| e.to_string())?;
        let record = frame_record(&payload);
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("open blocks.bin for append failed: {e}"))?;
        f.write_all(&record)
            .map_err(|e| format!("write blocks.bin failed: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync blocks.bin failed: {e}"))?;
        Ok(())
    }

    /// Atomically replace the entire block log (`blocks.bin.tmp` + fsync + rename).
    pub fn replace_chain(&self, blocks: &[BlockV1]) -> Result<(), String> {
        let tmp_path = self.path.with_extension("bin.tmp");
        {
            let mut f = File::create(&tmp_path)
                .map_err(|e| format!("create blocks.bin.tmp failed: {e}"))?;
            for block in blocks {
                let payload = encode_block_v1(block).map_err(|e| e.to_string())?;
                f.write_all(&frame_record(&payload))
                    .map_err(|e| format!("write blocks.bin.tmp failed: {e}"))?;
            }
            f.sync_all()
                .map_err(|e| format!("fsync blocks.bin.tmp failed: {e}"))?;
        }
        fs::rename(&tmp_path, &self.path)
            .map_err(|e| format!("atomic rename blocks.bin.tmp -> blocks.bin failed: {e}"))?;
        Ok(())
    }
}

/// Load `blocks.bin` into a `ChainState`, verifying genesis and replaying every block.
/// If `blocks.bin` does not exist yet, writes the genesis block atomically.
pub fn load_or_init_chain(
    store: &BlockStore,
    mut chain: ChainState,
    now_utc: u64,
    rx: &mut RandomXLight,
    mldsa: Option<&MlDsa65>,
) -> Result<ChainState, String> {
    let saved = store.load_blocks()?;
    if saved.is_empty() {
        store.replace_chain(&chain.blocks)?;
        return Ok(chain);
    }
    let expected_gen = block_hash(&chain.blocks[0].header).map_err(|e| e.to_string())?;
    let got_gen = block_hash(&saved[0].header).map_err(|e| e.to_string())?;
    if expected_gen != got_gen {
        return Err("genesis block mismatch on disk".to_string());
    }
    for block in saved.into_iter().skip(1) {
        chain
            .add_block(block, now_utc, rx, mldsa)
            .map_err(|e: ChainError| format!("replay failed: {e}"))?;
    }
    Ok(chain)
}
