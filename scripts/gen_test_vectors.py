"""Generate deterministic cross-language test vectors for ChronoCoin v1 wire & consensus."""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from localchain.chain import CHAIN_ID, DEFAULT_TARGET_HEX, make_genesis_block  # noqa: E402
from localchain.crypto import sha256d  # noqa: E402
from localchain.wire import encode_frame_v1, encode_header_v1, encode_tx_v1  # noqa: E402


def build_vectors() -> dict:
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
    frame_bin = encode_frame_v1(0x01, header_bin)
    return {
        "schema": "chronocoin-v1-vectors",
        "chain_id": CHAIN_ID,
        "genesis_json_block_hash": genesis.block_hash,
        "genesis_v1_header_hex": header_bin.hex(),
        "genesis_v1_header_sha256d": sha256d(header_bin).hex(),
        "sample_v1_tx_hex": tx_bin.hex(),
        "sample_v1_tx_sha256d": sha256d(tx_bin).hex(),
        "sample_v1_frame_hex": frame_bin.hex(),
    }


def main() -> None:
    out_dir = os.path.join(ROOT, "vectors")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "protocol_v1_vectors.json")
    vectors = build_vectors()
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(vectors, f, indent=2)
        f.write("\n")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
