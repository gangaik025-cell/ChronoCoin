"""Generate deterministic negative wire, RandomX epoch-switch, ECDSA low-S/high-S,
ML-DSA-65 tamper, and mempool fee-rate boundary vectors for Python <-> Rust parity.
"""

import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from localchain.chain import CHAIN_ID, DEFAULT_TARGET_HEX, make_genesis_block  # noqa: E402
from localchain.crypto import (  # noqa: E402
    DEFAULT_RANDOMX_SEED_KEY,
    HAS_LIBOQS,
    HAS_RANDOMX,
    SECP256K1_N,
    SIG_VERSION_ECDSA_SECP256K1,
    SIG_VERSION_ML_DSA_65,
    _encode_der_ecdsa,
    _parse_der_ecdsa,
    generate_keypair,
    randomx_pow_hash,
    sign_message,
    verify_signature,
)
from localchain.wire import (  # noqa: E402
    MAX_FRAME_BYTES,
    WIRE_MAGIC,
    encode_frame_v1,
    encode_header_v1,
    encode_tx_v1,
)


def build_negative_vectors() -> dict:
    if not HAS_RANDOMX:
        raise RuntimeError("librandomx is required to generate RandomX epoch vectors")
    if not HAS_LIBOQS:
        raise RuntimeError("liboqs is required to generate ML-DSA-65 vectors")

    genesis = make_genesis_block()
    header_bin = encode_header_v1(
        version=1,
        height=genesis.height,
        prev_hash=genesis.prev_hash,
        timestamp=genesis.timestamp,
        merkle_root=genesis.merkle_root,
        target_hex=DEFAULT_TARGET_HEX,
        nonce=genesis.nonce,
        miner=genesis.miner,
    )
    frame_bin = encode_frame_v1(0x01, header_bin)
    tx_bin = encode_tx_v1(
        chain_id=CHAIN_ID,
        tx_type="transfer",
        sender="lc1v1_111111111111111111111111111111111111111111111111",
        recipient="lc1v2_222222222222222222222222222222222222222222222222",
        amount=500_000_000,
        fee=100,
        nonce=0,
        sig_version=1,
        public_key_hex="02" + "aa" * 32,
        signature_hex="30" + "bb" * 64,
        payload_bytes=b"",
    )

    # Bad CC01 frames
    bad_magic_frame = b"XX01" + frame_bin[4:]
    truncated_frame_header = frame_bin[:5]
    trailing_byte_frame = frame_bin + b"\x00"
    oversized_frame = WIRE_MAGIC + struct.pack("<BI", 0x01, MAX_FRAME_BYTES + 1)

    # Bad headers
    truncated_header = header_bin[:100]
    trailing_byte_header = header_bin + b"\x01"
    oversized_miner_header = header_bin[:124] + struct.pack("<I", 129) + (b"A" * 129)
    invalid_utf8_miner_header = header_bin[:124] + struct.pack("<I", 2) + b"\xff\xfe"

    # Bad txs
    truncated_tx = tx_bin[:20]
    trailing_byte_tx = tx_bin + b"\x99"
    # flip tx_type code right after chain_id length prefix (4) + len(CHAIN_ID)
    tx_type_offset = 4 + len(CHAIN_ID.encode("utf-8"))
    unknown_type_tx = bytearray(tx_bin)
    unknown_type_tx[tx_type_offset] = 99
    # oversized public_key length prefix inside a minimal malformed tx
    oversized_pk_tx = (
        struct.pack("<I", len(CHAIN_ID)) + CHAIN_ID.encode("utf-8")
        + struct.pack("<BH", 1, 1)
        + struct.pack("<I", 1) + b"a"
        + struct.pack("<I", 1) + b"b"
        + struct.pack("<QQQ", 1, 1, 0)
        + struct.pack("<I", 4097)
    )

    # RandomX epoch-switch vectors
    epoch0_seed = DEFAULT_RANDOMX_SEED_KEY
    epoch1_seed = ("a" * 64).encode("ascii")
    epoch0_hash = randomx_pow_hash(header_bin, seed_key=epoch0_seed).hex()
    epoch1_hash = randomx_pow_hash(header_bin, seed_key=epoch1_seed).hex()

    # ECDSA secp256k1 low-S vs high-S
    msg = b"chronocoin-negative-vector-msg-v1"
    ec_kp = generate_keypair(SIG_VERSION_ECDSA_SECP256K1)
    ec_low_s_hex = sign_message(SIG_VERSION_ECDSA_SECP256K1, ec_kp["private_key_pem"], msg)
    r, s = _parse_der_ecdsa(bytes.fromhex(ec_low_s_hex))
    ec_high_s_hex = _encode_der_ecdsa(r, SECP256K1_N - s).hex()
    ok_low, _ = verify_signature(SIG_VERSION_ECDSA_SECP256K1, ec_kp["public_key_hex"], msg, ec_low_s_hex)
    ok_high, _ = verify_signature(SIG_VERSION_ECDSA_SECP256K1, ec_kp["public_key_hex"], msg, ec_high_s_hex)
    assert ok_low and not ok_high

    # ML-DSA-65 valid & 1-bit tampered signature
    pqc_kp = generate_keypair(SIG_VERSION_ML_DSA_65)
    pqc_sig_hex = sign_message(SIG_VERSION_ML_DSA_65, pqc_kp["private_key_pem"], msg)
    pqc_sig_tampered = bytearray(bytes.fromhex(pqc_sig_hex))
    pqc_sig_tampered[0] ^= 0x01
    ok_pqc, _ = verify_signature(SIG_VERSION_ML_DSA_65, pqc_kp["public_key_hex"], msg, pqc_sig_hex)
    ok_pqc_bad, _ = verify_signature(SIG_VERSION_ML_DSA_65, pqc_kp["public_key_hex"], msg, bytes(pqc_sig_tampered).hex())
    assert ok_pqc and not ok_pqc_bad

    # Mempool fee-rate boundary cases (matching Rust DEFAULT_MIN_FEE_PER_KB = 100)
    v1_sample_tx_len = len(tx_bin)
    v1_min_fee_exact = (100 * v1_sample_tx_len + 999) // 1000
    pqc_tx_bin = encode_tx_v1(
        chain_id=CHAIN_ID,
        tx_type="transfer",
        sender=pqc_kp["address"],
        recipient=ec_kp["address"],
        amount=100_000_000,
        fee=1_000,
        nonce=0,
        sig_version=2,
        public_key_hex=pqc_kp["public_key_hex"],
        signature_hex=pqc_sig_hex,
        payload_bytes=b"",
    )
    v2_sample_tx_len = len(pqc_tx_bin)
    v2_min_fee_exact = (100 * v2_sample_tx_len + 999) // 1000

    return {
        "schema": "chronocoin-v1-negative-and-crypto-vectors",
        "chain_id": CHAIN_ID,
        "bad_frames": {
            "bad_magic_hex": bad_magic_frame.hex(),
            "truncated_header_hex": truncated_frame_header.hex(),
            "trailing_byte_hex": trailing_byte_frame.hex(),
            "oversized_length_hex": oversized_frame.hex(),
        },
        "bad_headers": {
            "truncated_hex": truncated_header.hex(),
            "trailing_byte_hex": trailing_byte_header.hex(),
            "oversized_miner_hex": oversized_miner_header.hex(),
            "invalid_utf8_miner_hex": invalid_utf8_miner_header.hex(),
        },
        "bad_txs": {
            "truncated_hex": truncated_tx.hex(),
            "trailing_byte_hex": trailing_byte_tx.hex(),
            "unknown_tx_type_hex": bytes(unknown_type_tx).hex(),
            "oversized_pubkey_hex": oversized_pk_tx.hex(),
        },
        "randomx_epoch_vectors": {
            "header_hex": header_bin.hex(),
            "epoch0_seed_ascii": epoch0_seed.decode("ascii"),
            "epoch0_hash_hex": epoch0_hash,
            "epoch1_seed_ascii": epoch1_seed.decode("ascii"),
            "epoch1_hash_hex": epoch1_hash,
        },
        "ecdsa_vectors": {
            "message_utf8": msg.decode("utf-8"),
            "public_key_spki_hex": ec_kp["public_key_hex"],
            "valid_low_s_der_hex": ec_low_s_hex,
            "invalid_high_s_der_hex": ec_high_s_hex,
            "tampered_message_utf8": "chronocoin-negative-vector-msg-TAMPERED",
        },
        "mldsa65_vectors": {
            "message_utf8": msg.decode("utf-8"),
            "public_key_hex": pqc_kp["public_key_hex"],
            "valid_signature_hex": pqc_sig_hex,
            "flipped_bit_signature_hex": bytes(pqc_sig_tampered).hex(),
            "tampered_message_utf8": "chronocoin-negative-vector-msg-TAMPERED",
        },
        "mempool_boundaries": {
            "min_fee_per_kb": 100,
            "v1_tx_bytes": v1_sample_tx_len,
            "v1_fee_exact_min": v1_min_fee_exact,
            "v1_fee_below_min": v1_min_fee_exact - 1,
            "v2_tx_bytes": v2_sample_tx_len,
            "v2_fee_exact_min": v2_min_fee_exact,
            "v2_fee_below_min": v2_min_fee_exact - 1,
        },
    }


def main() -> None:
    out_dir = os.path.join(ROOT, "vectors")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "negative_and_crypto_vectors.json")
    vectors = build_negative_vectors()
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(vectors, f, indent=2)
        f.write("\n")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
