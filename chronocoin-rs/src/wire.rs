//! Canonical little-endian binary wire codec (v1) matching `localchain/wire.py`.
//!
//! All integers are little-endian unsigned fixed width.
//! Variable-length fields use `<u32>` length prefixes with strict bounds checks
//! and trailing-byte rejection on decode.

use std::fmt;

pub const WIRE_MAGIC: [u8; 4] = *b"CC01";
pub const MAX_FRAME_BYTES: usize = 1_048_576;
pub const MAX_STRING_BYTES: usize = 4_096;
pub const MAX_ADDR_BYTES: usize = 128;
pub const MAX_CRYPTO_FIELD_BYTES: usize = 4_096;
pub const MAX_PAYLOAD_BYTES: usize = 65_536;
pub const MAX_BLOCK_TXS: usize = 10_000;

const HEADER_FIXED_LEN: usize = 4 + 8 + 32 + 8 + 32 + 32 + 8; // 124 bytes

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    Truncated(&'static str),
    LengthExceeded { field: &'static str, len: usize, max: usize },
    TrailingBytes(&'static str),
    InvalidUtf8(&'static str),
    InvalidHex(&'static str),
    InvalidMagic,
    FrameLengthMismatch,
    UnknownTxType(u8),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Truncated(ctx) => write!(f, "truncated input: {ctx}"),
            WireError::LengthExceeded { field, len, max } => {
                write!(f, "field `{field}` length {len} exceeds max {max}")
            }
            WireError::TrailingBytes(ctx) => write!(f, "trailing bytes after {ctx}"),
            WireError::InvalidUtf8(ctx) => write!(f, "invalid UTF-8 in {ctx}"),
            WireError::InvalidHex(ctx) => write!(f, "invalid hex in {ctx}"),
            WireError::InvalidMagic => write!(f, "invalid frame magic (expected CC01)"),
            WireError::FrameLengthMismatch => write!(f, "frame length mismatch or trailing bytes"),
            WireError::UnknownTxType(code) => write!(f, "unknown tx_type code: {code}"),
        }
    }
}

impl std::error::Error for WireError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TxType {
    Coinbase = 0,
    Transfer = 1,
    Propose = 2,
    Vote = 3,
}

impl TxType {
    pub fn from_code(code: u8) -> Result<Self, WireError> {
        match code {
            0 => Ok(TxType::Coinbase),
            1 => Ok(TxType::Transfer),
            2 => Ok(TxType::Propose),
            3 => Ok(TxType::Vote),
            other => Err(WireError::UnknownTxType(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeaderV1 {
    pub version: u32,
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub timestamp: u64,
    pub merkle_root: [u8; 32],
    pub target: [u8; 32],
    pub nonce: u64,
    pub miner: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxV1 {
    pub chain_id: String,
    pub tx_type: TxType,
    pub sig_version: u16,
    pub sender: String,
    pub recipient: String,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub payload_bytes: Vec<u8>,
}

fn push_bytes(out: &mut Vec<u8>, field: &'static str, data: &[u8], max_len: usize) -> Result<(), WireError> {
    if data.len() > max_len {
        return Err(WireError::LengthExceeded {
            field,
            len: data.len(),
            max: max_len,
        });
    }
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn read_bytes<'a>(buf: &'a [u8], offset: &mut usize, field: &'static str, max_len: usize) -> Result<&'a [u8], WireError> {
    let len_end = offset.checked_add(4).ok_or(WireError::Truncated(field))?;
    if len_end > buf.len() {
        return Err(WireError::Truncated(field));
    }
    let len = u32::from_le_bytes(buf[*offset..len_end].try_into().unwrap()) as usize;
    *offset = len_end;
    if len > max_len {
        return Err(WireError::LengthExceeded { field, len, max: max_len });
    }
    let data_end = offset.checked_add(len).ok_or(WireError::Truncated(field))?;
    if data_end > buf.len() {
        return Err(WireError::Truncated(field));
    }
    let slice = &buf[*offset..data_end];
    *offset = data_end;
    Ok(slice)
}

fn read_str(buf: &[u8], offset: &mut usize, field: &'static str, max_len: usize) -> Result<String, WireError> {
    let raw = read_bytes(buf, offset, field, max_len)?;
    std::str::from_utf8(raw)
        .map(|s| s.to_owned())
        .map_err(|_| WireError::InvalidUtf8(field))
}

fn read_u64(buf: &[u8], offset: &mut usize, field: &'static str) -> Result<u64, WireError> {
    let end = offset.checked_add(8).ok_or(WireError::Truncated(field))?;
    if end > buf.len() {
        return Err(WireError::Truncated(field));
    }
    let val = u64::from_le_bytes(buf[*offset..end].try_into().unwrap());
    *offset = end;
    Ok(val)
}

fn read_hash32(buf: &[u8], offset: &mut usize, field: &'static str) -> Result<[u8; 32], WireError> {
    let end = offset.checked_add(32).ok_or(WireError::Truncated(field))?;
    if end > buf.len() {
        return Err(WireError::Truncated(field));
    }
    let val: [u8; 32] = buf[*offset..end].try_into().unwrap();
    *offset = end;
    Ok(val)
}

pub fn encode_header_v1(h: &BlockHeaderV1) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::with_capacity(HEADER_FIXED_LEN + 4 + h.miner.len());
    out.extend_from_slice(&h.version.to_le_bytes());
    out.extend_from_slice(&h.height.to_le_bytes());
    out.extend_from_slice(&h.prev_hash);
    out.extend_from_slice(&h.timestamp.to_le_bytes());
    out.extend_from_slice(&h.merkle_root);
    out.extend_from_slice(&h.target);
    out.extend_from_slice(&h.nonce.to_le_bytes());
    push_bytes(&mut out, "miner", h.miner.as_bytes(), MAX_ADDR_BYTES)?;
    Ok(out)
}

pub fn decode_header_v1(buf: &[u8]) -> Result<BlockHeaderV1, WireError> {
    if buf.len() < HEADER_FIXED_LEN {
        return Err(WireError::Truncated("block header"));
    }
    let mut offset = 0;
    let version = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    offset += 4;
    let height = read_u64(buf, &mut offset, "height")?;
    let prev_hash = read_hash32(buf, &mut offset, "prev_hash")?;
    let timestamp = read_u64(buf, &mut offset, "timestamp")?;
    let merkle_root = read_hash32(buf, &mut offset, "merkle_root")?;
    let target = read_hash32(buf, &mut offset, "target")?;
    let nonce = read_u64(buf, &mut offset, "nonce")?;
    let miner = read_str(buf, &mut offset, "miner", MAX_ADDR_BYTES)?;
    if offset != buf.len() {
        return Err(WireError::TrailingBytes("block header"));
    }
    Ok(BlockHeaderV1 {
        version,
        height,
        prev_hash,
        timestamp,
        merkle_root,
        target,
        nonce,
        miner,
    })
}

pub fn encode_tx_v1(tx: &TxV1) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::with_capacity(
        64 + tx.chain_id.len()
            + tx.sender.len()
            + tx.recipient.len()
            + tx.public_key.len()
            + tx.signature.len()
            + tx.payload_bytes.len(),
    );
    push_bytes(&mut out, "chain_id", tx.chain_id.as_bytes(), MAX_ADDR_BYTES)?;
    out.push(tx.tx_type as u8);
    out.extend_from_slice(&tx.sig_version.to_le_bytes());
    push_bytes(&mut out, "sender", tx.sender.as_bytes(), MAX_ADDR_BYTES)?;
    push_bytes(&mut out, "recipient", tx.recipient.as_bytes(), MAX_ADDR_BYTES)?;
    out.extend_from_slice(&tx.amount.to_le_bytes());
    out.extend_from_slice(&tx.fee.to_le_bytes());
    out.extend_from_slice(&tx.nonce.to_le_bytes());
    push_bytes(&mut out, "public_key", &tx.public_key, MAX_CRYPTO_FIELD_BYTES)?;
    push_bytes(&mut out, "signature", &tx.signature, MAX_CRYPTO_FIELD_BYTES)?;
    push_bytes(&mut out, "payload_bytes", &tx.payload_bytes, MAX_PAYLOAD_BYTES)?;
    Ok(out)
}

pub fn decode_tx_v1(buf: &[u8]) -> Result<TxV1, WireError> {
    let mut offset = 0;
    let chain_id = read_str(buf, &mut offset, "chain_id", MAX_ADDR_BYTES)?;
    if offset + 3 > buf.len() {
        return Err(WireError::Truncated("tx type/sig_version"));
    }
    let tx_type = TxType::from_code(buf[offset])?;
    let sig_version = u16::from_le_bytes(buf[offset + 1..offset + 3].try_into().unwrap());
    offset += 3;
    let sender = read_str(buf, &mut offset, "sender", MAX_ADDR_BYTES)?;
    let recipient = read_str(buf, &mut offset, "recipient", MAX_ADDR_BYTES)?;
    let amount = read_u64(buf, &mut offset, "amount")?;
    let fee = read_u64(buf, &mut offset, "fee")?;
    let nonce = read_u64(buf, &mut offset, "nonce")?;
    let public_key = read_bytes(buf, &mut offset, "public_key", MAX_CRYPTO_FIELD_BYTES)?.to_vec();
    let signature = read_bytes(buf, &mut offset, "signature", MAX_CRYPTO_FIELD_BYTES)?.to_vec();
    let payload_bytes = read_bytes(buf, &mut offset, "payload_bytes", MAX_PAYLOAD_BYTES)?.to_vec();
    if offset != buf.len() {
        return Err(WireError::TrailingBytes("tx"));
    }
    Ok(TxV1 {
        chain_id,
        tx_type,
        sig_version,
        sender,
        recipient,
        amount,
        fee,
        nonce,
        public_key,
        signature,
        payload_bytes,
    })
}

pub fn encode_frame_v1(msg_type: u8, payload: &[u8]) -> Result<Vec<u8>, WireError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(WireError::LengthExceeded {
            field: "frame_payload",
            len: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&WIRE_MAGIC);
    out.push(msg_type);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_frame_v1(buf: &[u8]) -> Result<(u8, &[u8]), WireError> {
    if buf.len() < 9 {
        return Err(WireError::Truncated("frame header"));
    }
    if buf[0..4] != WIRE_MAGIC {
        return Err(WireError::InvalidMagic);
    }
    let msg_type = buf[4];
    let len = u32::from_le_bytes(buf[5..9].try_into().unwrap()) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(WireError::LengthExceeded {
            field: "frame_payload",
            len,
            max: MAX_FRAME_BYTES,
        });
    }
    if 9 + len != buf.len() {
        return Err(WireError::FrameLengthMismatch);
    }
    Ok((msg_type, &buf[9..]))
}

pub fn decode_hash32_hex(s: &str) -> Result<[u8; 32], WireError> {
    let bytes = hex::decode(s).map_err(|_| WireError::InvalidHex("hash32"))?;
    if bytes.len() != 32 {
        return Err(WireError::InvalidHex("hash32 length != 32"));
    }
    Ok(bytes.try_into().unwrap())
}
