//! Atomic binary block storage (`blocks.bin`) with `CC01` framing, integrity checksums,
//! crash-tail recovery, and atomic temp-file + fsync + rename reorg replacement.
//!
//! Pure stdlib implementation (no C database dependency yet). Replays every block
//! through `ChainState::add_block()` on startup to guarantee disk integrity.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::chain::{block_hash, BlockV1, ChainError, ChainState};
use crate::crypto::sha256d;
use crate::native::{MlDsa65, RandomXLight};
use crate::wire::{
    decode_header_v1, decode_tx_v1, encode_header_v1, encode_tx_v1, TxV1, WireError, MAX_BLOCK_TXS,
    WIRE_MAGIC,
};
use crate::constants::MAX_BLOCK_BYTES;

const RECORD_HEADER_LEN: usize = 4 + 4; // CC01 + u32 payload_len
const RECORD_CHECKSUM_LEN: usize = 4; // first 4 bytes of sha256d(payload)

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
}

impl BlockStore {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir).map_err(|e| format!("create data dir failed: {e}"))?;
        Ok(Self {
            path: dir.join("blocks.bin"),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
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
                // Incomplete tail record from a crash mid-append.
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
