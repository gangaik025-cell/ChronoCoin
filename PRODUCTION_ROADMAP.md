# ChronoCoin Production Currency Roadmap

> **Honest Baseline (2026-12-23):** ChronoCoin currently exists as a working **v0.3 private-LAN testnet prototype** (Python + native `librandomx` + native `liboqs`). It has passed 3-machine LAN convergence (`Mac arm64 ↔ Win1 WSL2 x86_64 ↔ Win2 WSL2 x86_64`), ML-DSA-65 (`v2`) multi-hop gossip, cross-backend ECDSA (`v1`), and disconnect/resync.  
> **It is NOT ready for real money or the public internet.** Nothing below may be marked complete without verifiable artifacts, code, or independent external review.

## Phase 1 — Formal Consensus Specification *(In Progress)*
- [x] Draft code-verified `SPEC.md` from `localchain/chain.py`, `localchain/crypto.py`, and `localchain/node.py`.
- [ ] Replace JSON hashing (`header_bytes()`, `signing_bytes()`, `tx_id()`) with a canonical little-endian binary wire format (v1 spec).
- [ ] Publish deterministic cross-language test vectors (`vectors/*.json`) covering valid/invalid blocks, txs, RandomX epoch switches, ECDSA low-S, and ML-DSA-65.
- [ ] Finalize mainnet governance policy decision (recommended: fixed consensus parameters rather than coin-weighted on-chain voting).

## Phase 2 — Production Node Core & Binary P2P Network *(Not Started)*
- [ ] Implement reference production node core in Rust (memory-safe, compiled binaries for Linux/macOS/Windows) validated differentially against Python test vectors.
- [ ] Replace HTTP/JSON + shared P2P tokens with a permissionless binary P2P protocol (persistent TCP/QUIC connections, length-prefixed framing, protocol version handshake).
- [ ] Add DNS seeds, peer address gossip, inbound/outbound connection caps, subnet bucketing (eclipse/Sybil resistance), exponential backoff, and misbehavior ban scoring.
- [ ] Implement header-first Initial Block Download (IBD), orphan block pool, and compact block relay.
- [ ] Enforce RandomX consensus-only (remove BLAKE2b fallback from consensus builds).

## Phase 3 — Storage, Fee Market & Wallet Hardening *(Not Started)*
- [ ] Replace single-table JSON-in-SQLite with an indexed, atomic state database (e.g., RocksDB / LMDB) with fast reorg rollback and crash recovery.
- [ ] Implement mempool eviction, minimum relay fee, dust/weight limits accounting for `3,309`B ML-DSA-65 signatures, and anti-spam protections.
- [ ] Build deterministic seed-phrase recovery (HD derivation for `v1` and `v2`) and reproducible, signed release builds.

## Phase 4 — Long-Running Public Adversarial Testnet *(Not Started)*
- [ ] Deploy public testnet across independent operators, ISPs, and jurisdictions (zero real-world value).
- [ ] Run continuous fuzzing on every parser (block, tx, P2P frame, DER/SPKI, ML-DSA-65) and differential Python-vs-Rust tests.
- [ ] Execute live attack drills: network partitions/reorgs, height-20+ RandomX epoch transitions, ML-DSA-65 spam floods, clock-skew nodes, and Sybil/eclipse probes.
- [ ] Publish and run an open bug bounty; log every issue found and fixed.

## Phase 5 — Independent Audits & Fair Genesis Launch *(Not Started)*
- [ ] Commission independent third-party security and cryptography audits (consensus math, P2P stack, RandomX/`liboqs` bindings, wallet encryption).
- [ ] Remediate every critical and high finding; publish audit reports and re-verify fixes.
- [ ] Conduct a verifiable, publicly announced genesis launch with reproducible binaries and zero hidden premine.
