# ChronoCoin Production Currency Roadmap

> **Honest Baseline (2026-12-26):** ChronoCoin currently has (1) a working **v0.3 private-LAN testnet prototype** (Python + native `librandomx` + native `liboqs`, passed 3-machine LAN convergence on 2026-12-22) and (2) an early **Rust node core (`chronocoin-rs/`)** with `CC01` binary codec, consensus rules, pure-Rust `secp256k1` low-S, native `liboqs`/`librandomx` FFI, binary-native `ChainState` with reorgs, atomic `BlockStore`, bounded PQC-aware mempool, CLI, and loopback binary TCP P2P.  
> **It is NOT ready for real money or the public internet.** Nothing below may be marked complete without verifiable artifacts, code, or independent external review.

## Phase 1 — Formal Consensus Specification *(In Progress)*
- [x] Draft code-verified `SPEC.md` from `localchain/chain.py`, `localchain/crypto.py`, and `localchain/node.py`.
- [x] Implement canonical little-endian `CC01` binary wire format (`localchain/wire.py` and `chronocoin-rs/src/wire.rs`).
- [x] Publish initial cross-language test vectors (`vectors/protocol_v1_vectors.json`) verified byte-for-byte in Python and Rust.
- [x] Expand test vectors to cover malformed frames/headers/txs, RandomX epoch switches, ECDSA low-S vs high-S, ML-DSA-65 tamper cases, and mempool fee-rate boundaries (`vectors/negative_and_crypto_vectors.json`).
- [x] Finalize mainnet governance policy decision: fixed consensus parameters in code (no coin-weighted on-chain voting on `localchain-mainnet-v1`; `propose`/`vote` remains test-only).

## Phase 2 — Production Node Core & Binary P2P Network *(In Progress)*
- [x] Scaffold Rust node core (`chronocoin-rs/`) with `secp256k1` low-S, native `liboqs` ML-DSA-65, native `librandomx` light mode, consensus validation, reorgs, and CLI (`status`, `mine`, `keygen`, `serve`, `sync`).
- [x] Replace HTTP/JSON + shared P2P tokens in `chronocoin-rs/` with `CC01` binary TCP framing, `Hello` handshake (`protocol_version`, `chain_id`, `genesis_hash`), `GetBlocks`/`Block` sync, `Tx` relay, `MAX_PEERS` cap, and misbehavior ban scoring (tested over `127.0.0.1` loopback).
- [x] Enforce RandomX consensus-only in `chronocoin-rs/` (no BLAKE2b fallback in Rust core).
- [x] Add peer address gossip (`GetPeers`/`Peers`), inbound/outbound connection caps (`24`/`8`), `/16` IPv4 (`/32` IPv6) subnet bucketing (basic eclipse/Sybil resistance), exponential reconnect backoff, and DNS seed resolver (`resolve_dns_seeds`, `bootstrap_from_dns_seeds`) in `chronocoin-rs/src/p2p.rs` *(public seed domains still pending Phase 4 operators)*.
- [x] Add DNS seed resolution logic for initial peer bootstrapping *(public DNS seed records empty until independent operators deploy them)*.
- [x] Implement header-first Initial Block Download (IBD) and bounded FIFO orphan block pool (`GetHeaders`/`Headers`, `validate_header_chain()`, `OrphanPool`).
- [x] Add compact block relay codec, mempool reconstruction, and TCP message wiring (`GetCompactBlock`/`CompactBlock`, `GetBlockTxns`/`BlockTxns` in `chronocoin-rs/src/compact.rs` and `chronocoin-rs/src/p2p.rs`).
- [ ] Cross-platform release builds (Linux x86_64, macOS arm64, Windows x86_64) verified on separate machines.

## Phase 3 — Storage, Fee Market & Wallet Hardening *(In Progress)*
- [x] Implement pure-stdlib atomic binary block log (`blocks.bin`) with `sha256d` checksums, torn crash-tail truncation, `fsync`, and atomic `rename` on reorg (`chronocoin-rs/src/storage.rs`).
- [ ] Upgrade to an indexed state database (e.g., RocksDB / LMDB) with fast O(1) persistent account lookups *(in-memory O(delta) `BlockUndo` log + `disconnect_tip()` rollback in `src/chain.rs`, plus deterministic atomic `state.bin` snapshot index with `sha256d` checksums in `src/storage.rs`)*.
- [x] Implement mempool eviction, minimum relay fee rate, per-sender cap, and PQC-aware byte weight accounting (`chronocoin-rs/src/mempool.rs`).
- [x] Add deterministic HD seed-phrase derivation (`chronocoin-rs/src/wallet.rs`: RFC 2104 HMAC-SHA256, PBKDF2 2,048-round stretching, embedded official BIP-39 English wordlist + SHA-256 checksum validator/encoder, full `v1` `secp256k1` keys + `v2` ML-DSA-65 `ξ` seed material) *(seeded `ML-DSA-65 KeyGen_internal(ξ)` — not exported by current `liboqs` — and reproducible signed release builds still pending)*.

## Phase 4 — Long-Running Public Adversarial Testnet *(Not Started)*
- [ ] Deploy public testnet across independent operators, ISPs, and jurisdictions (zero real-world value).
- [ ] Run continuous fuzzing (`cargo-fuzz`/libFuzzer CI) on every parser and differential Python-vs-Rust tests *(deterministic zero-dep adversarial fuzz harness added in `chronocoin-rs/tests/fuzz_parsers.rs` covering 2,000+ random, all-`0xff`, prefix-truncated, and bit-flipped inputs across every parser)*.
- [ ] Execute live attack drills: network partitions/reorgs, height-20+ RandomX epoch transitions, ML-DSA-65 spam floods, clock-skew nodes, and Sybil/eclipse probes.
- [ ] Publish and run an open bug bounty; log every issue found and fixed.

## Phase 5 — Independent Audits & Fair Genesis Launch *(Not Started)*
- [ ] Commission independent third-party security and cryptography audits (consensus math, P2P stack, RandomX/`liboqs` bindings, wallet encryption).
- [ ] Remediate every critical and high finding; publish audit reports and re-verify fixes.
- [ ] Conduct a verifiable, publicly announced genesis launch with reproducible binaries and zero hidden premine.
