"""Canonical little-endian binary wire format (v1) for ChronoCoin.

Pure stdlib implementation designed to be matched byte-for-byte by a future
Rust/C++ node core. Does NOT alter active `localchain-testnet-v1` JSON hashing.

All integers are little-endian unsigned fixed width unless noted.
Variable-length fields use unsigned 32-bit length prefixes (`<I`) with strict
bounds checks and trailing-byte rejection on decode.
"""

import struct
from typing import Dict, List, Tuple

WIRE_MAGIC = b"CC01"  # 4-byte protocol frame magic (ChronoCoin v1)
MAX_FRAME_BYTES = 1_048_576  # 1 MiB P2P frame cap
MAX_STRING_BYTES = 4_096
MAX_PAYLOAD_BYTES = 65_536
MAX_BLOCK_TXS = 10_000
HEADER_BYTES_LEN = 4 + 8 + 32 + 8 + 32 + 32 + 8 + 2  # + variable miner_addr

_TX_TYPE_TO_CODE: Dict[str, int] = {
    "coinbase": 0,
    "transfer": 1,
    "propose": 2,
    "vote": 3,
}
_CODE_TO_TX_TYPE: Dict[int, str] = {v: k for k, v in _TX_TYPE_TO_CODE.items()}


def _pack_bytes(data: bytes, max_len: int) -> bytes:
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Expected bytes")
    raw = bytes(data)
    if len(raw) > max_len:
        raise ValueError(f"Field exceeds max length {max_len}: {len(raw)}")
    return struct.pack("<I", len(raw)) + raw


def _unpack_bytes(buf: bytes, offset: int, max_len: int) -> Tuple[bytes, int]:
    if offset + 4 > len(buf):
        raise ValueError("Truncated length prefix")
    (length,) = struct.unpack_from("<I", buf, offset)
    offset += 4
    if length > max_len:
        raise ValueError(f"Length {length} exceeds max {max_len}")
    if offset + length > len(buf):
        raise ValueError("Truncated field bytes")
    return buf[offset : offset + length], offset + length


def _pack_str(text: str, max_len: int = MAX_STRING_BYTES) -> bytes:
    if not isinstance(text, str):
        raise TypeError("Expected str")
    return _pack_bytes(text.encode("utf-8"), max_len)


def _unpack_str(buf: bytes, offset: int, max_len: int = MAX_STRING_BYTES) -> Tuple[str, int]:
    raw, offset = _unpack_bytes(buf, offset, max_len)
    return raw.decode("utf-8"), offset


def _pack_hash32(hex_str: str) -> bytes:
    if not isinstance(hex_str, str) or len(hex_str) != 64:
        raise ValueError("Expected 64-char hex 32-byte hash")
    return bytes.fromhex(hex_str)


def encode_header_v1(
    *,
    version: int,
    height: int,
    prev_hash: str,
    timestamp: int,
    merkle_root: str,
    target_hex: str,
    nonce: int,
    miner: str,
) -> bytes:
    """Encode a canonical little-endian block header."""
    if not (0 <= version <= 0xFFFFFFFF):
        raise ValueError("version out of uint32 range")
    if not (0 <= height <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError("height out of uint64 range")
    if not (0 <= timestamp <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError("timestamp out of uint64 range")
    if not (0 <= nonce <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError("nonce out of uint64 range")
    fixed = struct.pack(
        "<IQ32sQ32s32sQ",
        version,
        height,
        _pack_hash32(prev_hash),
        timestamp,
        _pack_hash32(merkle_root),
        _pack_hash32(target_hex),
        nonce,
    )
    return fixed + _pack_str(miner, 128)


def decode_header_v1(buf: bytes) -> Dict[str, object]:
    """Decode a canonical block header, rejecting truncated or trailing bytes."""
    fixed_len = struct.calcsize("<IQ32sQ32s32sQ")
    if len(buf) < fixed_len:
        raise ValueError("Truncated block header")
    version, height, prev_b, timestamp, merkle_b, target_b, nonce = struct.unpack_from(
        "<IQ32sQ32s32sQ", buf, 0
    )
    miner, offset = _unpack_str(buf, fixed_len, 128)
    if offset != len(buf):
        raise ValueError("Trailing bytes after block header")
    return {
        "version": version,
        "height": height,
        "prev_hash": prev_b.hex(),
        "timestamp": timestamp,
        "merkle_root": merkle_b.hex(),
        "target_hex": target_b.hex(),
        "nonce": nonce,
        "miner": miner,
    }


def encode_tx_v1(
    *,
    chain_id: str,
    tx_type: str,
    sender: str,
    recipient: str,
    amount: int,
    fee: int,
    nonce: int,
    sig_version: int,
    public_key_hex: str,
    signature_hex: str,
    payload_bytes: bytes = b"",
) -> bytes:
    """Encode a canonical little-endian transaction."""
    if tx_type not in _TX_TYPE_TO_CODE:
        raise ValueError(f"Unknown tx_type: {tx_type}")
    for name, val in (("amount", amount), ("fee", fee), ("nonce", nonce)):
        if not (0 <= val <= 0xFFFFFFFFFFFFFFFF):
            raise ValueError(f"{name} out of uint64 range")
    if not (0 <= sig_version <= 0xFFFF):
        raise ValueError("sig_version out of uint16 range")
    parts: List[bytes] = [
        _pack_str(chain_id, 128),
        struct.pack("<BH", _TX_TYPE_TO_CODE[tx_type], sig_version),
        _pack_str(sender, 128),
        _pack_str(recipient, 128),
        struct.pack("<QQQ", amount, fee, nonce),
        _pack_bytes(bytes.fromhex(public_key_hex), 4_096),
        _pack_bytes(bytes.fromhex(signature_hex), 4_096),
        _pack_bytes(payload_bytes, MAX_PAYLOAD_BYTES),
    ]
    return b"".join(parts)


def decode_tx_v1(buf: bytes) -> Dict[str, object]:
    """Decode a canonical transaction, rejecting truncated or trailing bytes."""
    offset = 0
    chain_id, offset = _unpack_str(buf, offset, 128)
    if offset + 3 > len(buf):
        raise ValueError("Truncated tx type/version")
    tx_code, sig_version = struct.unpack_from("<BH", buf, offset)
    offset += 3
    if tx_code not in _CODE_TO_TX_TYPE:
        raise ValueError(f"Unknown tx_type code: {tx_code}")
    sender, offset = _unpack_str(buf, offset, 128)
    recipient, offset = _unpack_str(buf, offset, 128)
    if offset + 24 > len(buf):
        raise ValueError("Truncated tx numeric fields")
    amount, fee, nonce = struct.unpack_from("<QQQ", buf, offset)
    offset += 24
    pub_raw, offset = _unpack_bytes(buf, offset, 4_096)
    sig_raw, offset = _unpack_bytes(buf, offset, 4_096)
    payload_raw, offset = _unpack_bytes(buf, offset, MAX_PAYLOAD_BYTES)
    if offset != len(buf):
        raise ValueError("Trailing bytes after tx")
    return {
        "chain_id": chain_id,
        "tx_type": _CODE_TO_TX_TYPE[tx_code],
        "sig_version": sig_version,
        "sender": sender,
        "recipient": recipient,
        "amount": amount,
        "fee": fee,
        "nonce": nonce,
        "public_key_hex": pub_raw.hex(),
        "signature_hex": sig_raw.hex(),
        "payload_bytes": payload_raw,
    }


def encode_frame_v1(msg_type: int, payload: bytes) -> bytes:
    """Wrap a P2P message payload in a 9-byte magic/type/length frame."""
    if not (0 <= msg_type <= 0xFF):
        raise ValueError("msg_type out of uint8 range")
    if len(payload) > MAX_FRAME_BYTES:
        raise ValueError(f"Frame payload exceeds {MAX_FRAME_BYTES} bytes")
    return WIRE_MAGIC + struct.pack("<BI", msg_type, len(payload)) + payload


def decode_frame_v1(buf: bytes) -> Tuple[int, bytes]:
    """Decode and strictly validate a single P2P binary frame."""
    if len(buf) < 9:
        raise ValueError("Truncated frame header")
    if buf[:4] != WIRE_MAGIC:
        raise ValueError("Invalid frame magic")
    msg_type, length = struct.unpack_from("<BI", buf, 4)
    if length > MAX_FRAME_BYTES:
        raise ValueError(f"Frame length {length} exceeds cap {MAX_FRAME_BYTES}")
    if 9 + length != len(buf):
        raise ValueError("Frame length mismatch or trailing bytes")
    return msg_type, buf[9:]
