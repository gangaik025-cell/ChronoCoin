# ChronoCoin Testnet Prototype

**Warning:** Educational testnet prototype using test coins with no real-world value.
Suitable only for a **controlled private-LAN trial after matching the setup on every machine**. Do NOT use for real money, do NOT deploy on the public internet, and do NOT treat as audited or production-ready.

## Stack & Dependencies

ChronoCoin currently has two components in this repository:

1. **Python v0.3 Testnet Prototype (`localchain/`):**
   - **Python 3.9+** standard library (`http.server`, `sqlite3`, `ssl`, `urllib.request`, `hashlib`, `hmac`, `json`, `threading`, `unittest`)
   - **ECDSA (`sig_version = 1`):** Pinned `coincurve==21.0.0` (`libsecp256k1`) in `.venv` for in-memory signing and low-$s$ verification (falls back to system OpenSSL if `coincurve` is not installed).
   - **Post-Quantum (`sig_version = 2`):** `localchain/native/liboqs.{dylib,so}` (`ctypes`) implementing NIST FIPS 204 **ML-DSA-65** (`1,952`-byte public keys, `4,032`-byte secret keys, up to `3,309`-byte signatures).
   - **PoW (`randomx_pow_hash`):** `localchain/native/librandomx.{dylib,so,dll}` (`ctypes`) running **RandomX** in light mode (256 MiB cache, JIT/HardAES) with deterministic epoch seed rotation (`20` blocks on testnet, `2,048` blocks on planned mainnet). Falls back to a 1 MiB BLAKE2b scratchpad if the native library is absent.
   - **Wallet Encryption:** `PBKDF2-HMAC-SHA256` (`600,000` iterations) + `AES-256-CBC` + `HMAC-SHA256` Encrypt-then-MAC (`0600` file permissions).

2. **Rust Node Core (`chronocoin-rs/`):**
   - Minimal dependencies (`hex`, `k256`, `libc`, `sha2`; `serde_json` for vector tests).
   - **Consensus-only RandomX:** Dynamic `dlopen` FFI to `localchain/native/librandomx.{dylib,so,dll}` (no BLAKE2b fallback in Rust).
   - **Signatures:** Pure-Rust `k256` ECDSA `secp256k1` low-$s$ (`sig_version = 1`), pure-Rust `fips204` (`v0.5.2`) for seeded **ML-DSA-65** `KeyGen_internal(ξ)` wallet derivation, and dynamic `dlopen` FFI to `localchain/native/liboqs.{dylib,so,dll}` ML-DSA-65 (`sig_version = 2`).
   - **Verified on macOS arm64:** **41/41** Rust tests passing (`unit`, `chain_engine`, `crypto_parity`, `fuzz_parsers`, `negative_vectors`, `p2p_sync`, `protocol_vectors`, `storage_roundtrip`), including `CK01` keystore tamper rejection and bidirectional `fips204` ↔ `liboqs` parity.

## Reproducible Setup (macOS, Linux & Windows)

Do **not** copy `.venv` or compiled `.dylib`/`.so`/`.dll` binaries across different machines.

- **macOS / Linux:** Install `git`, `python3`, and `clang++` or `g++`, then run:
  ```bash
  ./scripts/build_native.sh
  ```
- **Windows (10/11):** Install Python 3.9+, Git for Windows (provides `git` and `openssl` on `PATH`), and Visual Studio C++ Build Tools, then run in PowerShell:
  ```powershell
  .\scripts\build_native.ps1
  ```

Both scripts create `.venv`, install `requirements.txt` (`coincurve==21.0.0`), and compile native RandomX and `liboqs` (`SIG_ml_dsa_65`) into `localchain/native/`.

## Critical Prototype Limitations

- **PoW & PQC Backend Compatibility (Python):** Native RandomX (`randomx-native-light`) and the fallback (`blake2b-1mib-fallback`) compute **different proof-of-work hashes**, and a node without `liboqs` cannot verify `sig_version = 2` transactions. `sync_from_peers()` rejects peers whose `pow_backend` or `ml_dsa_65_backend` is missing or differs from the local node, and you should confirm `GET /status` matches (including `randomx_seed_mode: "epoch-rotated"`) on every machine before starting a trial.
- **Private-LAN Transport Only:** Python nodes support strict RFC 5280 TLS (`--tls-cert`, `--tls-key`, `--tls-ca`), shared P2P/mine tokens (`--p2p-token`, `--mine-token`), per-IP rate limiting (`--rate-limit`), async background broadcast, `GET /peers` discovery (capped at `32` peers), and background auto-sync (`--sync-interval`, default `10.0s`). The Rust core implements `CC01` binary TCP P2P with peer caps, subnet bucketing, header-first IBD, compact block relay, and DNS seed resolution, but has **not** yet been tested across separate machines or the public internet.
- **Rust Wallet & Keystore Prototype Limits:** `chronocoin-rs/src/wallet.rs` derives deterministic `v1` (`secp256k1`) and seeded `v2` (`ML-DSA-65` via pure-Rust `fips204::ml_dsa_65::KG::keygen_from_seed`) keys and saves them in the `CK01` encrypted keystore (`PBKDF2-HMAC-SHA256` 600k rounds + HMAC-SHA256 CTR Encrypt-then-MAC, atomic `chmod 0600`). Both `fips204` and `CK01` are experimental, unaudited prototype implementations; replace `CK01` with an audited AEAD (AES-256-GCM / ChaCha20-Poly1305) and Argon2id before any real-value use.
- **No Audit / No Real Value:** Neither the Python prototype nor the Rust core has undergone an independent security or cryptography audit.

## Protocol Docs, Vectors & CI

- [`SPEC.md`](SPEC.md): Code-verified consensus and protocol specification (`localchain-testnet-v1` and planned mainnet targets, including **fixed consensus parameters** in code—no coin-weighted on-chain parameter voting on `localchain-mainnet-v1`).
- [`PRODUCTION_ROADMAP.md`](PRODUCTION_ROADMAP.md): Honest Phases 1–5 readiness checklist covering what is still missing before any public or real-value launch.
- [`localchain/wire.py`](localchain/wire.py) & [`chronocoin-rs/src/wire.rs`](chronocoin-rs/src/wire.rs): Canonical little-endian binary wire codec (`CC01` framing).
- [`scripts/gen_test_vectors.py`](scripts/gen_test_vectors.py) → `vectors/protocol_v1_vectors.json`: Deterministic cross-language protocol vectors.
- [`scripts/gen_negative_vectors.py`](scripts/gen_negative_vectors.py) → `vectors/negative_and_crypto_vectors.json`: Negative/malformed wire, header, tx, RandomX epoch-switch, ECDSA high-$s$/low-$s$, ML-DSA-65 tamper, and mempool fee-rate boundary vectors.
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml): GitHub Actions CI running portable Rust checks on Linux x86_64 and full Rust + Python checks on macOS arm64 (builds/caches native libs via `scripts/build_native.sh`).

## Rust Core (`chronocoin-rs/`) Highlights

- **Consensus & Chain Engine (`consensus.rs`, `chain.rs`):** Binary-native `ChainState`, block validator, cumulative-work `try_reorg()`, `BlockUndo` log with $O(\Delta)$ `disconnect_tip()` rollback, and bounded FIFO `OrphanPool` (`64`).
- **Storage (`storage.rs`):** Atomic append/replace `blocks.bin` with `sha256d` checksums and crash-tail truncation, plus deterministic atomic `state.bin` (`CS01`) snapshot index (`BTreeMap`, `sha256d` checksum, temp-file + `fsync` + `rename`).
- **Mempool & Compact Relay (`mempool.rs`, `compact.rs`):** Fee-rate-ordered PQC-aware mempool (`4 MiB` cap, `16`/sender, `100`/KB floor, lowest-fee-rate eviction) and compact block relay codec with 6-byte short txids and mempool reconstruction.
- **Binary TCP P2P (`p2p.rs`):** `CC01` framed `Hello` handshake (`chain_id`, `genesis_hash`), `GetBlocks`/`Block`, `GetHeaders`/`Headers` (header-first IBD), `GetCompactBlock`/`CompactBlock`/`GetBlockTxns`/`BlockTxns`, `GetPeers`/`Peers` gossip, inbound/outbound caps (`24`/`8`), `/16` IPv4 (`/32` IPv6) subnet bucketing (`4`/subnet), exponential reconnect backoff (`2s..300s`), and DNS seed resolver (`DEFAULT_DNS_SEEDS` empty until independent operators deploy seeds).
- **HD Wallet, Keystore & Fuzzing (`wallet.rs`, `bip39_english.txt`, `tests/fuzz_parsers.rs`):** Canonical 2,048-word BIP-39 English wordlist validator/encoder (SHA-256 `2f5eed53...dbda`), RFC 2104 HMAC-SHA256, PBKDF2-HMAC-SHA256 (`2,048` rounds), deterministic `v1` `secp256k1` + seeded `v2` `ML-DSA-65` (`fips204` `KeyGen_internal(ξ)`, parity-tested with `liboqs`), `CK01` encrypted keystore (`chmod 0600`), and zero-dependency adversarial parser fuzz harness.

## Verified 3-Machine Private-LAN Trial (2026-12-22)

A line topology (`Mac arm64 ↔ Win1 WSL2 x86_64 ↔ Win2 WSL2 x86_64`) ran the Python v0.3 prototype over HTTPS on a private home Wi-Fi network with all three nodes matching on `chain_id: "localchain-testnet-v1"`, `pow_backend: "randomx-native-light"`, `randomx_seed_mode: "epoch-rotated"`, and `ml_dsa_65_backend: "liboqs-fips204"` (`coincurve-libsecp256k1` on macOS, `openssl-cli` fallback on WSL2 Ubuntu 26.04 / Python 3.14).

- All three converged on genesis `d8ab109f781beba36df0e7d08481183530c1224fbc1e98f3db83c3215d672880` and mined height `2` (`total_work: 192`).
- An ML-DSA-65 (`v2 → v1`) transfer of `5.0` test coins propagated automatically **`Mac → Win1 → Win2`** at height `3` (`total_work: 256`) with no manual `/sync`.
- After taking `Win2` offline, sending `1.0` test coin back (`v1 → v2`, `coincurve` → `openssl-cli`), mining to height `4` (`total_work: 320`), and restarting `Win2`, all three nodes converged on the same tip and balances.
- Two bugs caught in the trial—missing RFC 5280 certificate extensions under Python 3.14 `VERIFY_X509_STRICT` and synchronous `_broadcast()` stalls when a peer disconnects—are fixed in `scripts/gen_testnet_certs.py` and `localchain/node.py`. This was a private-LAN smoke test, not a public adversarial or production test.

## Implemented Consensus Rules

- Hard 21,000,000-coin supply cap (`2,100,000,000,000,000` base units), 210-block compressed testnet halving schedule (separate from planned 210,000-block mainnet profile), and consensus-level supply invariant checks.
- Deterministic difficulty retargeting every `10` blocks, 11-block Median Time Past + future drift timestamp bounds (`7,200s`), and cumulative-work fork choice with multi-block reorgs.
- `chain_id` domain separation (`localchain-testnet-v1`), canonical low-$s$ ECDSA `secp256k1`, active ML-DSA-65 (`sig_version = 2`), and 4-byte `sha256d` address checksums.
- **Governance:** `propose` and `vote` (with start-height balance snapshots, 20% quorum, 67% supermajority) are **strictly test-only**. Planned mainnet (`localchain-mainnet-v1`) uses **fixed consensus parameters in code** with no coin-weighted on-chain parameter voting.

## Documented Commands

### Rust Node Core (`chronocoin-rs/`)
```bash
cd chronocoin-rs
cargo test

# Status (checks state.bin consistency against blocks.bin)
cargo run -- status --data-dir ./rs_data

# Generate / verify BIP-39 mnemonic & derive v1 account (+ v2 seed xi)
cargo run -- wallet new --words 12
cargo run -- wallet verify --mnemonic "<WORDS>"
CHRONOCOIN_KEYSTORE_PASS="<PASS>" cargo run -- wallet derive-v1 --mnemonic "<WORDS>" --account 0 --index 0 --out wallet_v1.bin
CHRONOCOIN_KEYSTORE_PASS="<PASS>" cargo run -- wallet derive-v2 --mnemonic "<WORDS>" --account 0 --index 0 --out wallet_v2.bin
CHRONOCOIN_KEYSTORE_PASS="<PASS>" cargo run -- wallet unlock --file wallet_v2.bin

# Keygen, mine, serve, and sync over CC01 binary TCP
cargo run -- keygen --version 2
cargo run -- mine --data-dir ./rs_data --miner <ADDR> --count 3
cargo run -- serve --data-dir ./rs_data --bind 127.0.0.1:18333
cargo run -- sync --data-dir ./rs_data_2 --peer 127.0.0.1:18333
```

### Python Prototype (`localchain/`)
```bash
# 1. Run unit & integration tests
.venv/bin/python -m unittest discover -s tests -v

# 2. Run automated 3-node end-to-end demo
PYTHONPATH=. .venv/bin/python scripts/run_testnet.py

# 3. Run a local node & open browser explorer
.venv/bin/python -m localchain.node --port 8001 --data-dir ./testnet_data
# Open http://localhost:8001/ in your browser
```

Wallet passphrases in the Python CLI are prompted interactively via `getpass` (or read from `LOCALCHAIN_WALLET_PASS` in non-TTY scripts; there is no `--passphrase` CLI flag):

```bash
# ECDSA secp256k1 wallet (prompts for passphrase, writes chmod 0600)
.venv/bin/python -m localchain.cli keygen --version 1 --out alice.json

# Post-quantum ML-DSA-65 (FIPS 204) wallet
.venv/bin/python -m localchain.cli keygen --version 2 --out alice_pqc.json

# Mine, send, and inspect supply
.venv/bin/python -m localchain.cli --node http://localhost:8001 mine --miner <ALICE_ADDR> --count 3
.venv/bin/python -m localchain.cli --node http://localhost:8001 send --wallet alice.json --to <BOB_ADDR> --amount-coins 10
.venv/bin/python -m localchain.cli --node http://localhost:8001 explore --supply
```

For multi-machine private-LAN setup, see `deploy/README_MULTI_MACHINE.md`.

## License

ChronoCoin is released under the MIT License. See [LICENSE](LICENSE).
