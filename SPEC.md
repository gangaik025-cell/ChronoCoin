# ChronoCoin Protocol & Consensus Specification (v0.3-testnet)

> **Status:** Reference specification for the `localchain-testnet-v1` prototype. **Not audited. Not production-ready. Test coins have zero real-world value.**  
> Every constant, rule, and error code below is derived directly from `localchain/chain.py`, `localchain/crypto.py`, and `localchain/node.py`.

## 1. Network Profiles & Domain Separation

| Parameter | `testnet` (active) | `mainnet_planned` (inactive) |
| --- | --- | --- |
| `chain_id` | `localchain-testnet-v1` | `localchain-mainnet-v1` |
| `halving_interval` | `210` blocks | `210,000` blocks |
| `randomx_seed_interval` | `20` blocks | `2,048` blocks |
| Approx. schedule total | `21,000` coins | `20,999,999.9769` coins |

All non-coinbase transactions include `chain_id` inside `signing_bytes()`. Transactions signed for any other `chain_id` are rejected with `ERR_BAD_CHAIN_ID`.

## 2. Monetary Policy Constants

- Base unit subdivision: `COIN = 100,000,000` ($10^8$ base units per coin)
- Hard cap: `MAX_COINS = 21,000,000` (`MAX_SUPPLY = 2,100,000,000,000,000` base units)
- Initial block reward: `INITIAL_REWARD = 50 * COIN` (`5,000,000,000` base units)
- Subsidy formula for `height >= 0`:
  - `halvings = height // halving_interval`
  - If `halvings >= 64`: subsidy is `0`
  - Else: `subsidy = min(INITIAL_REWARD >> halvings, max(0, MAX_SUPPLY - total_issued))`
- Coinbase output amount must equal `expected_subsidy + sum(tx.fee)` exactly (`ERR_BAD_COINBASE_AMOUNT`).

## 3. Cryptographic Primitives & Address Format

- **Digest:** `sha256d(data) = SHA256(SHA256(data))`
- **Versioned Address Encoding:** `lc1v<sig_version>_<20B_hash_hex><4B_checksum_hex>`
  - `body = SHA256(bytes([sig_version]) || pubkey_bytes)[:20]`
  - `checksum = sha256d(bytes([sig_version]) || body)[:4]`
  - Total hex suffix length: `48` characters (`24` bytes).
  - Genesis burn/placeholder recipient uses `sig_version = 0` (`lc1v0_0000...`), which is unspendable.
- **Spendable Signature Versions (`ACTIVE_SPENDABLE_SIG_VERSIONS`):**
  - `sig_version = 1` (**ECDSA `secp256k1` + SHA-256**):
    - Public key: SPKI DER for `secp256k1` (OID `06052b8104000a`), either uncompressed (`88` bytes) or compressed (`56` bytes).
    - Signature: strict ASN.1 DER `(r, s)` with canonical BIP-62/146 low-S enforcement: `1 <= r < N` and `1 <= s <= N // 2`, where `N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141` (`ERR_NON_CANONICAL_LOW_S`).
    - Backends: `coincurve-libsecp256k1` (preferred) or `openssl-cli` fallback.
  - `sig_version = 2` (**NIST FIPS 204 ML-DSA-65** via `liboqs`):
    - Public key: exactly `1,952` bytes (`ERR_MALFORMED_PUBLIC_KEY`).
    - Secret key: `4,032` bytes.
    - Signature: `1 <= len(sig) <= 3,309` bytes (`ERR_MALFORMED_SIGNATURE`).
    - Backend: `liboqs-fips204`.
- **Wallet Encryption (Local Storage Only, Non-Consensus):**
  - KDF: `PBKDF2-HMAC-SHA256`, `600,000` iterations, `16`-byte random salt, `64`-byte derived key (`32B enc_key || 32B mac_key`).
  - Cipher: `AES-256-CBC` (`16`-byte random IV) with Encrypt-then-MAC `HMAC-SHA256` over `b"lc-wallet-etm-v1:" || salt || iv || ciphertext`.

## 4. Proof-of-Work & Epoch Seed Rotation

- **Algorithm:** Native RandomX light-mode (`256 MiB` cache + VM, `randomx-native-light`).
  - *(Note: Prototype also contains a `blake2b-1mib-fallback` stand-in strictly for local dev when `librandomx` is absent. Nodes refuse to sync across mismatched `pow_backend` or `ml_dsa_65_backend`.)*
- **Epoch Seed Key (`expected_pow_seed(height)`):**
  - For `height < randomx_seed_interval`: `DEFAULT_RANDOMX_SEED_KEY = b"localchain-randomx-v1"`.
  - For `height >= randomx_seed_interval`: `blocks[(height // interval) * interval - 1].block_hash.encode("ascii")`.
- **Block & PoW Hashes:**
  - `block_hash = sha256d(header_bytes).hex()`
  - `pow_hash = randomx_pow_hash(header_bytes, seed_key).hex()`
  - Validity: `int(pow_hash, 16) <= int(expected_target_hex, 16)` (`ERR_POW_TARGET_NOT_MET`).
- **Cumulative Work (`block_work`):** `(1 << 256) // (int(target_hex, 16) + 1)`. Fork choice picks the valid chain with strictly greater `total_work`.

## 5. Difficulty Retargeting & Timestamp Bounds

- `DEFAULT_TARGET_HEX = 03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff`
- `MAX_TARGET_HEX = 0fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` (easier PoW floor)
- `RETARGET_INTERVAL = 10` blocks
  - For `height <= RETARGET_INTERVAL`: `DEFAULT_TARGET_HEX`.
  - If `height % RETARGET_INTERVAL != 1`: unchanged from `blocks[height - 1].target_hex`.
  - At `height = k * RETARGET_INTERVAL + 1`:
    - `actual_time = max(1, blocks[height - 1].timestamp - blocks[height - RETARGET_INTERVAL].timestamp)`
    - `expected_time = max(1, (RETARGET_INTERVAL - 1) * active_rules["target_block_time_sec"])`
    - Clamp `actual_time` to `[max(1, expected_time // 4), expected_time * 4]` (`[0.25x, 4x]`).
    - `new_target = clamp((prev_target * actual_time) // expected_time, 1, MAX_TARGET_HEX)`.
- **Timestamp Bounds:**
  - `MTP_WINDOW = 11`: block `timestamp` must be strictly greater than the median timestamp of the previous up to `11` blocks (`ERR_BAD_TIMESTAMP_MTP`).
  - `MAX_FUTURE_DRIFT_SEC = 7200` (2 hours): block `timestamp <= floor(now_utc) + 7200` (`ERR_BAD_TIMESTAMP_FUTURE`).

## 6. Canonical Prototype Serialization (Must Upgrade to Binary for Mainnet)

> **Mainnet Gap:** The prototype currently hashes canonical UTF-8 JSON (`sort_keys=True, separators=(",", ":")`). Before any production/Rust implementation, replace JSON hashing with a fixed little-endian binary wire format to eliminate parser/integer-encoding edge cases across languages.

- **Transaction `signing_bytes()`:** sorted compact JSON object containing `chain_id`, `tx_type`, `sender`, `recipient`, `amount`, `fee`, `nonce`, `sig_version`, `public_key`, `payload`.
- **Transaction `tx_id()`:** `sha256d(json({"signing": signing_obj, "signature": signature})).hex()`.
- **Merkle Root:** Bitcoin-style pairwise `sha256d(left || right)` over raw `32`-byte `tx_id`s; odd layers duplicate the last element.
- **Block `header_bytes()`:** sorted compact JSON object containing `height`, `prev_hash`, `timestamp`, `merkle_root`, `target_hex`, `nonce`, `miner`.
- **Block Size Cap:** `MAX_BLOCK_BYTES = 512,000` bytes (`ERR_BLOCK_TOO_LARGE`).

## 7. Genesis Block

- `height`: `0`
- `prev_hash`: `0` × 64
- `timestamp`: `1700000000`
- `target_hex`: `DEFAULT_TARGET_HEX`
- `nonce`: `0`
- `miner`: `"GENESIS"`
- Single coinbase tx: `amount=0`, `fee=0`, `nonce=0`, `sig_version=0`, `recipient="lc1v0_000000000000000000000000000000000000000000000000"`, `payload={"note": "LocalChain Testnet Genesis - No Real Value"}`.
- Verified testnet genesis `block_hash`: `d8ab109f781beba36df0e7d08481183530c1224fbc1e98f3db83c3215d672880`.

## 8. Transaction & Block Validation Rules

- **Defaults:** `min_fee = 100` base units, `target_block_time_sec = 5` seconds.
- **Account Nonces:** Per-sender monotonic integer starting at `0`, incremented by `1` per confirmed tx (`ERR_BAD_NONCE`).
- **Types:** `coinbase` (index `0` only), `transfer`, `propose`, `vote`.
- **Governance (Test-Only):** `QUORUM_PCT = 20%`, `APPROVAL_PCT = 67%` using `start_height` balance snapshots; governable keys: `{"min_fee", "target_block_time_sec"}`.
- **Mainnet Governance Decision (Finalized):** Coin-weighted on-chain parameter voting (`propose` / `vote`) is **disabled for planned mainnet (`localchain-mainnet-v1`)**. Consensus parameters are fixed in code and changed only through explicit, publicly reviewed versioned releases—eliminating governance-capture and plutocracy risk.

## 9. Prototype Networking (Testnet Only)

- Transport: HTTP/HTTPS JSON (`ThreadingHTTPServer`), max body `1 MiB`, default sliding-window rate limit `120 req/min/IP`, `MAX_MINE_COUNT = 20`.
- Endpoints:
  - `GET /`, `/status`, `/peers`, `/chain?from_height=&limit=`, `/block/<h>`, `/balance/<addr>`, `/proposals`, `/supply`, `/sync`
  - `POST /tx`, `/tx/broadcast`, `/blocks` (optional `X-LocalChain-Token`)
  - `POST /mine` (`X-LocalChain-Mine-Token`; disabled on non-loopback hosts without token)
- Peer exchange: `sync_from_peers()` queries `GET /peers` on backend-compatible peers and registers up to `MAX_PEERS = 32` validated `http://`/`https://` URLs (excluding `--self-url`).
- Background auto-sync: `--sync-interval` (default `10.0s`, `0` disables).
