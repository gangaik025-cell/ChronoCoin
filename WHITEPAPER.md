# ChronoCoin: A Peer-to-Peer Electronic Cash System with Post-Quantum Signature Agility

**ChronoCoin Project** · `chronocoin.world` · December 2026 (Testnet Working Paper v0.3)

> **Status Notice:** ChronoCoin is currently an experimental testnet prototype (`localchain-testnet-v1`). Test coins have zero real-world value. Items marked *Planned for Mainnet* are design targets not yet active on the prototype.

---

## Abstract

A purely peer-to-peer version of electronic cash would allow online payments to be sent directly from one party to another without going through a financial institution. Digital signatures provide part of the solution, but the main benefits are lost if a trusted third party is still required to prevent double-spending. We propose a peer-to-peer network using a memory-hard, CPU-oriented proof-of-work chain to establish a public, tamper-evident ordering of transactions, paired with versioned address commitments that support both classical ECDSA (`secp256k1`) and standardized post-quantum signatures (NIST FIPS 204 ML-DSA-65). The network requires minimal coordination, enforces a strict 21,000,000-coin issuance ceiling, and allows nodes to leave and rejoin at will by validating the heaviest cumulative-work chain.

---

## 1. Introduction

Commerce on the Internet has come to rely almost exclusively on financial institutions serving as trusted third parties to process electronic payments. While this model works well enough for most transactions, it suffers from the inherent weaknesses of trust-based mediation: reversible payments, mediation overhead, and custodial censorship risk.

What is needed is an electronic payment system based on cryptographic proof instead of trust, allowing any two willing parties to transact directly without a central clearinghouse. In addition to Bitcoin's original double-spend problem, any long-lived ledger faces two structural challenges:
1. **Hardware Centralization:** Pure SHA-256d proof-of-work favors specialized ASICs over general-purpose CPUs.
2. **Cryptographic Longevity:** Elliptic-curve signatures (`secp256k1`) are compact and fast today, but remain vulnerable to Shor's algorithm on a sufficiently capable quantum computer.

ChronoCoin addresses both by combining Nakamoto consensus with memory-hard RandomX proof-of-work and versioned, crypto-agile addresses capable of carrying both ECDSA and NIST FIPS 204 ML-DSA-65 signatures on the same ledger.

---

## 2. Transactions and Versioned Addresses

We define an electronic coin as an account balance authorized by a chain of digitally signed transactions. Each owner transfers value by signing a canonical payload bound to:
- `chain_id` (domain separation preventing cross-chain replay, e.g., `localchain-testnet-v1`)
- `tx_type` (`transfer`, `propose`, or `vote`)
- `sender` and `recipient` addresses
- `amount` and `fee` (in integer base units, `1 coin = 10^8 units`)
- `nonce` (strictly sequential per-sender counter preventing same-chain replay)
- `sig_version` and `public_key`

```text
+-------------------------------------------------------------------+
|                        ChronoCoin Transaction                     |
|  chain_id | tx_type | sender | recipient | amount | fee | nonce   |
+-------------------------------------------------------------------+
         |                                                ^
         v  SHA-256 / Signing Bytes                       |
+----------------------------------+                      |
| sig_version = 1: ECDSA secp256k1 |----------------------+
| sig_version = 2: ML-DSA-65 PQC   |   Signed Authorization
+----------------------------------+
```

Every address encodes its signature version, a 20-byte public-key commitment, and a 4-byte double-SHA-256 checksum:

```text
lc1v<sig_version>_<20B sha256(sig_version || pubkey)><4B sha256d_checksum>
```

Consensus rejects any transaction whose `sig_version` is not in the active spendable set, preventing funds from being burned to unspendable future-version addresses.

---

## 3. Timestamp Server and Merkle Commitments

To prevent double-spending without a central authority, transactions must be publicly announced and ordered in a single agreed history. A **Timestamp Server** works by taking a double-SHA-256 Merkle root of a batch of valid transactions, binding it to the hash of the previous block (`prev_hash`), and publishing the block header.

Each block timestamp proves that the included transactions existed at the time the block was hashed. To prevent miners from manipulating timestamps to game difficulty, every block timestamp $T_h$ at height $h$ must satisfy:

$$\text{MTP}_{11}(h-1) < T_h \le T_{\text{local}} + 7200\text{ s}$$

where $\text{MTP}_{11}$ is the Median Time Past of the preceding 11 blocks and $7200\text{ s}$ (2 hours) is the maximum allowed future drift.

---

## 4. Proof-of-Work and Difficulty Retargeting

To implement a distributed timestamp server on a peer-to-peer basis, ChronoCoin uses a **RandomX** proof-of-work puzzle instead of pure SHA-256d. RandomX executes randomly generated programs against a memory-hard dataset/cache, narrowing the efficiency gap between general-purpose CPUs and specialized hardware.

A block is valid only if its RandomX proof-of-work hash satisfies the consensus target:

$$\text{int}(\text{RandomX}(\text{header\_bytes})) \le \text{target}$$

### Difficulty Retargeting
Every `10` blocks on the testnet, the network compares the actual elapsed time of the epoch against the expected target time (`10 * target_block_time_sec`) and adjusts the target proportionally, clamped to `[0.25x, 4.0x]` per epoch and bounded above by `MAX_TARGET_HEX` (4x easier than genesis) so hash-rate drops can recover without runaway difficulty spikes.

*Prototype Limitation:* The current testnet executes RandomX in light mode (256 MiB cache) with a single fixed seed key (`localchain-randomx-v1`). Deterministic epoch seed rotation (e.g., every 2,048 blocks) is planned before any public mainnet launch.

---

## 5. Network and Fork Choice

The steps to run the peer-to-peer network are:
1. New transactions are validated (signature, nonce, balance, address checksum, `chain_id`) and broadcast to connected peers.
2. Each node collects valid pending transactions into a candidate block, enforcing a `512 KB` consensus block-size cap.
3. Each node works on finding a valid RandomX nonce for its block.
4. When a node finds a valid proof-of-work, it broadcasts the block to peers and prunes confirmed or conflicting transactions from its mempool.
5. Peers accept the block only if all consensus rules, targets, timestamps, and transactions verify, then relay it multi-hop across the network.

Nodes always consider the chain with the greatest **cumulative work** ($\sum 2^{256} / (\text{target} + 1)$) to be the canonical chain. If a node falls behind or encounters a heavier fork, it downloads blocks via paginated `/chain` requests, validates the entire branch from genesis, atomically replaces its SQLite WAL state on success, and re-prunes its mempool.

---

## 6. Monetary Policy and Halving Schedule

By convention, the first transaction in each block is a special coinbase transaction that mints new coins to the miner and collects transaction fees. Total supply is strictly capped at **21,000,000 coins** (`2,100,000,000,000,000` base units):

$$\text{subsidy}(e) = \left\lfloor \frac{50 \times 10^8}{2^e} \right\rfloor, \quad e = \left\lfloor \frac{\text{height}}{\text{halving\_interval}} \right\rfloor$$

- **Testnet Schedule:** Halves every `210` blocks to exercise halving transitions rapidly during local testing.
- **Planned Mainnet Schedule:** Halves every `210,000` blocks, mirroring Bitcoin's ~4-year issuance curve.

Once the block subsidy drops to zero, miner incentives transition entirely to transaction fees, keeping total issued coins strictly at or below 21,000,000 without inflation.

---

## 7. Post-Quantum Signature Agility

Because quantum computers running Shor's algorithm would break ECDSA `secp256k1` keys, ChronoCoin treats signature algorithms as versioned upgrades:
- **`sig_version = 1` (ECDSA secp256k1 + SHA-256):** Compact 88-byte SPKI public keys and ~70-byte low-$s$ DER signatures for everyday efficiency.
- **`sig_version = 2` (NIST FIPS 204 ML-DSA-65):** Lattice-based post-quantum signatures (`1,952`-byte public keys, `4,032`-byte secret keys, up to `3,309`-byte signatures) powered by `liboqs`.

Users can hold funds in `lc1v1_...` addresses today and transfer seamlessly to `lc1v2_...` post-quantum addresses on the same chain. Nodes verify backend compatibility (`pow_backend` and `ml_dsa_65_backend`) during peer sync so incompatible nodes never desync.

---

## 8. Authenticated Wallets and Storage Durability

Private keys in the CLI wallet are encrypted at rest using **PBKDF2-HMAC-SHA256** (`600,000` iterations) + **AES-256-CBC** + **HMAC-SHA256** in an Encrypt-then-MAC construction, stored with `0600` file permissions and interactive passphrase prompts. Node state is persisted in SQLite with `PRAGMA journal_mode=WAL` and `PRAGMA synchronous=FULL` so mid-reorg crashes roll back atomically without corrupting chain history.

---

## 9. On-Chain Governance Boundaries

The testnet includes `propose` and `vote` transactions for non-fundamental parameters (`min_fee`, `target_block_time_sec`). Voting weight is snapshotted at the proposal's start height to prevent post-vote coin-transfer manipulation, requiring a 20% quorum and 67% supermajority. Crucially, on-chain voting cannot override hard consensus invariants (such as the 21M cap) or prevent software forks if operators disagree.

---

## 10. Current Prototype Status and Roadmap

ChronoCoin v0.3 is an un-audited experimental testnet suitable for local development and controlled private-LAN trials with matching native backends. Before any public mainnet launch, the project requires:
1. Deterministic RandomX epoch seed rotation (2,048-block cycle)
2. Persistent duplex P2P networking and decentralized peer discovery
3. Multi-week open public testnet validation
4. Independent cryptographic and consensus security audit
