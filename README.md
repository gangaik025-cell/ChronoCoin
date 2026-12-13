# ChronoCoin Testnet Prototype

**Warning:** Educational testnet prototype using test coins with no real-world value.
Suitable only for a **controlled private-LAN trial after matching the setup on every machine**. Do NOT use for real money, do NOT deploy on the public internet, and do NOT treat as audited or production-ready.

## Stack & Dependencies

- **Python 3.9+** standard library (`http.server`, `sqlite3`, `ssl`, `urllib.request`, `hashlib`, `hmac`, `json`, `threading`, `unittest`)
- **ECDSA (`sig_version = 1`):** Pinned `coincurve==21.0.0` (`libsecp256k1`) in `.venv` for in-memory signing and low-$s$ verification (falls back to system OpenSSL if `coincurve` is not installed).
- **Post-Quantum (`sig_version = 2`):** `localchain/native/liboqs.{dylib,so}` (`ctypes`) implementing NIST FIPS 204 **ML-DSA-65** (`1,952`-byte public keys, `4,032`-byte secret keys, up to `3,309`-byte signatures).
- **PoW (`randomx_pow_hash`):** `localchain/native/librandomx.{dylib,so}` (`ctypes`) running **RandomX** in light mode (256 MiB cache, JIT/HardAES) with a single fixed testnet seed (`localchain-randomx-v1`). Falls back to a 1 MiB BLAKE2b scratchpad if the native library is absent.
- **Wallet Encryption:** `PBKDF2-HMAC-SHA256` (`600,000` iterations) + `AES-256-CBC` + `HMAC-SHA256` Encrypt-then-MAC (`0600` file permissions).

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

- **PoW & PQC Backend Compatibility:** Native RandomX (`randomx-native-light`) and the fallback (`blake2b-1mib-fallback`) compute **different proof-of-work hashes**, and a node without `liboqs` cannot verify `sig_version = 2` transactions. `sync_from_peers()` rejects peers whose `pow_backend` or `ml_dsa_65_backend` is missing or differs from the local node, and you should confirm `GET /status` matches on every machine before starting a trial.
- **Fixed RandomX Seed:** `randomx_pow_hash` currently uses one fixed seed key (`localchain-randomx-v1`). Epoch-based seed rotation (e.g., every 2,048 blocks) is not implemented yet and must be added and tested before making stronger security claims.
- **Private-LAN Transport Only:** Nodes support TLS (`--tls-cert`, `--tls-key`, `--tls-ca`), shared P2P/mine tokens (`--p2p-token`, `--mine-token`), and per-IP rate limiting (`--rate-limit`), but still use HTTP/HTTPS request-response without peer discovery, NAT traversal, or an external security audit.

## Implemented Features

- Hard 21,000,000-coin supply cap (`2,100,000,000,000,000` base units), 210-block compressed testnet halving schedule (separate from planned 210,000-block mainnet profile), and consensus-level supply invariant checks.
- Deterministic difficulty retargeting every `10` blocks wired to `active_rules["target_block_time_sec"]`, 11-block Median Time Past + future drift timestamp bounds, and cumulative-work fork choice with multi-block reorgs.
- `chain_id` domain separation (`localchain-testnet-v1`), canonical low-$s$ ECDSA `secp256k1`, active ML-DSA-65 (`sig_version = 2`), and 4-byte `sha256d` address checksums.
- HTTP/HTTPS JSON node (`localchain/node.py`) with SQLite WAL persistence (`chain_<port>.db`), mempool pruning on block/reorg, paginated `/chain` sync, multi-hop gossip, 1 MiB request cap, 512 KB block cap, `/mine` count cap, and HTML explorer at `/`.
- Test-only on-chain governance (`propose` and `vote` with start-height balance snapshots, 20% quorum, 67% supermajority; failed proposals leave `active_rules` unchanged).

## Documented Commands

### 1. Run Unit & Integration Tests
```bash
.venv/bin/python -m unittest discover -s tests -v
```

### 2. Run Automated 3-Node End-to-End Demo
```bash
PYTHONPATH=. .venv/bin/python scripts/run_testnet.py
```

### 3. Run a Local Node & Open Browser Explorer
```bash
.venv/bin/python -m localchain.node --port 8001 --data-dir ./testnet_data
# Open http://localhost:8001/ in your browser
```

### 4. CLI Wallet, Mining, Transactions & Governance
Wallet passphrases are prompted interactively via `getpass` (or read from `LOCALCHAIN_WALLET_PASS` in non-TTY scripts; there is no `--passphrase` CLI flag):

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
