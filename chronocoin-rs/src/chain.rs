//! Full binary-native chain state, block validator, mempool, undo log, and fork-choice reorg engine.
//!
//! Uses `CC01` canonical binary encoding (`wire.rs`) for `tx_id`, `block_hash`,
//! `signing_bytes`, and PoW headers—completely eliminating JSON parser ambiguity.

use std::collections::{HashMap, VecDeque};
use std::fmt;

use crate::consensus::{
    check_timestamp_bounds, merkle_root, next_target, pow_meets_target, validate_coinbase_amount,
    ConsensusError,
};
use crate::constants::{
    block_subsidy, DEFAULT_MIN_FEE, DEFAULT_RANDOMX_SEED_KEY, DEFAULT_TARGET_BLOCK_TIME_SEC,
    DEFAULT_TARGET_HEX, MAX_BLOCK_BYTES,
};
use crate::crypto::{encode_address, sha256d, verify_address, verify_ecdsa_secp256k1_low_s};
use crate::mempool::{Mempool, MempoolError};
use crate::native::{MlDsa65, RandomXLight};
use crate::wire::{
    decode_hash32_hex, encode_header_v1, encode_tx_v1, BlockHeaderV1, TxType, TxV1, WireError,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    Wire(WireError),
    Consensus(ConsensusError),
    BlockTooLarge { bytes: usize, max: usize },
    EmptyBlock,
    BadHeight { expected: u64, got: u64 },
    BadPrevHash,
    BadMerkleRoot,
    BadChainId,
    BadCoinbasePosition,
    BadSenderAddress,
    BadRecipientAddress,
    KeyAddressMismatch,
    BadFee { min: u64, got: u64 },
    ZeroAmount,
    BadNonce { expected: u64, got: u64 },
    InsufficientBalance { have: u64, need: u64 },
    UnsupportedSigVersion(u16),
    SignatureRejected(&'static str),
    NativeCryptoError(&'static str),
    Mempool(MempoolError),
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ChainError {}

impl From<WireError> for ChainError {
    fn from(e: WireError) -> Self {
        ChainError::Wire(e)
    }
}

impl From<ConsensusError> for ChainError {
    fn from(e: ConsensusError) -> Self {
        ChainError::Consensus(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockV1 {
    pub header: BlockHeaderV1,
    pub txs: Vec<TxV1>,
}

/// Per-block reverse state delta enabling O(delta) tip rollback without replaying from genesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockUndo {
    pub prev_balances: Vec<(String, Option<u64>)>,
    pub prev_nonces: Vec<(String, Option<u64>)>,
    pub prev_total_issued: u64,
    pub prev_total_work: u128,
}

/// Canonical binary signing bytes: `encode_tx_v1` with empty `signature`.
pub fn tx_signing_bytes(tx: &TxV1) -> Result<Vec<u8>, WireError> {
    let mut unsigned = tx.clone();
    unsigned.signature.clear();
    encode_tx_v1(&unsigned)
}

/// Double SHA-256 of canonical binary tx bytes.
pub fn tx_id(tx: &TxV1) -> Result<[u8; 32], WireError> {
    Ok(sha256d(&tx_signing_bytes_with_sig(tx)?))
}

fn tx_signing_bytes_with_sig(tx: &TxV1) -> Result<Vec<u8>, WireError> {
    encode_tx_v1(tx)
}

/// Double SHA-256 of canonical binary block header bytes.
pub fn block_hash(header: &BlockHeaderV1) -> Result<[u8; 32], WireError> {
    Ok(sha256d(&encode_header_v1(header)?))
}

/// Approximate exact `floor(2^256 / (target + 1))` using 256-bit long division.
pub fn block_work(target: &[u8; 32]) -> u128 {
    let mut div = *target;
    let mut carry = 1u16;
    for b in div.iter_mut().rev() {
        let sum = (*b as u16) + carry;
        *b = sum as u8;
        carry = sum >> 8;
        if carry == 0 {
            break;
        }
    }
    if carry > 0 {
        return 0;
    }
    if div.iter().all(|&b| b == 0) {
        return u128::MAX;
    }
    let mut rem = [0u8; 33];
    let mut q = [0u8; 32];
    for bit_idx in 0..=256 {
        let mut c = if bit_idx == 0 { 1u8 } else { 0u8 };
        for b in rem.iter_mut().rev() {
            let next_c = *b >> 7;
            *b = (*b << 1) | c;
            c = next_c;
        }
        let ge = rem[0] > 0 || rem[1..] >= div[..];
        if ge {
            let mut borrow = 0i16;
            for i in (0..32).rev() {
                let diff = (rem[i + 1] as i16) - (div[i] as i16) - borrow;
                if diff < 0 {
                    rem[i + 1] = (diff + 256) as u8;
                    borrow = 1;
                } else {
                    rem[i + 1] = diff as u8;
                    borrow = 0;
                }
            }
            if borrow > 0 {
                rem[0] = rem[0].wrapping_sub(1);
            }
            if bit_idx > 0 {
                let q_pos = bit_idx - 1;
                q[q_pos / 8] |= 1 << (7 - (q_pos % 8));
            } else {
                return u128::MAX;
            }
        }
    }
    if q[..16].iter().any(|&b| b != 0) {
        u128::MAX
    } else {
        u128::from_be_bytes(q[16..32].try_into().unwrap())
    }
}

pub struct ChainState {
    pub chain_id: String,
    pub halving_interval: u64,
    pub randomx_seed_interval: u64,
    pub target_block_time_sec: u64,
    pub min_fee: u64,
    pub blocks: Vec<BlockV1>,
    pub balances: HashMap<String, u64>,
    pub nonces: HashMap<String, u64>,
    pub total_issued: u64,
    pub total_work: u128,
    pub mempool: Mempool,
    pub undo_log: Vec<BlockUndo>,
}

impl ChainState {
    pub fn new(
        chain_id: impl Into<String>,
        halving_interval: u64,
        randomx_seed_interval: u64,
        target_block_time_sec: u64,
        min_fee: u64,
    ) -> Self {
        let mut s = Self {
            chain_id: chain_id.into(),
            halving_interval,
            randomx_seed_interval,
            target_block_time_sec,
            min_fee,
            blocks: Vec::new(),
            balances: HashMap::new(),
            nonces: HashMap::new(),
            total_issued: 0,
            total_work: 0,
            mempool: Mempool::default(),
            undo_log: Vec::new(),
        };
        let genesis = s.make_genesis_block();
        s.total_work = block_work(&genesis.header.target);
        s.blocks.push(genesis);
        s
    }

    pub fn testnet(halving_interval: u64, randomx_seed_interval: u64) -> Self {
        Self::new(
            crate::constants::TESTNET_CHAIN_ID,
            halving_interval,
            randomx_seed_interval,
            DEFAULT_TARGET_BLOCK_TIME_SEC,
            DEFAULT_MIN_FEE,
        )
    }

    pub fn make_genesis_block(&self) -> BlockV1 {
        let coinbase = TxV1 {
            chain_id: self.chain_id.clone(),
            tx_type: TxType::Coinbase,
            sig_version: 0,
            sender: "COINBASE".to_string(),
            recipient: "lc1v0_000000000000000000000000000000000000000000000000".to_string(),
            amount: 0,
            fee: 0,
            nonce: 0,
            public_key: vec![],
            signature: vec![],
            payload_bytes: b"ChronoCoin Rust v1 Genesis - No Real Value".to_vec(),
        };
        let id = tx_id(&coinbase).expect("genesis coinbase tx_id");
        let mr = merkle_root(&[id]);
        let target = decode_hash32_hex(DEFAULT_TARGET_HEX).expect("valid DEFAULT_TARGET_HEX");
        let header = BlockHeaderV1 {
            version: 1,
            height: 0,
            prev_hash: [0u8; 32],
            timestamp: 1_700_000_000,
            merkle_root: mr,
            target,
            nonce: 0,
            miner: "GENESIS".to_string(),
        };
        BlockV1 {
            header,
            txs: vec![coinbase],
        }
    }

    pub fn tip_hash(&self) -> [u8; 32] {
        block_hash(&self.blocks.last().expect("non-empty chain").header).expect("valid tip")
    }

    pub fn height(&self) -> u64 {
        (self.blocks.len() - 1) as u64
    }

    /// Deterministic RandomX epoch seed key per `SPEC.md` Section 4.
    pub fn expected_pow_seed(&self, height: u64) -> Vec<u8> {
        if self.randomx_seed_interval == 0 || height < self.randomx_seed_interval {
            return DEFAULT_RANDOMX_SEED_KEY.to_vec();
        }
        let anchor_height = ((height / self.randomx_seed_interval) * self.randomx_seed_interval) - 1;
        let anchor_hash = block_hash(&self.blocks[anchor_height as usize].header)
            .expect("valid epoch anchor block");
        hex::encode(anchor_hash).into_bytes()
    }

    pub fn expected_target(&self, height: u64) -> [u8; 32] {
        if height <= crate::constants::RETARGET_INTERVAL {
            return decode_hash32_hex(DEFAULT_TARGET_HEX).expect("valid DEFAULT_TARGET_HEX");
        }
        let prev = &self.blocks[(height - 1) as usize].header;
        let win_start = &self.blocks[(height - crate::constants::RETARGET_INTERVAL) as usize].header;
        next_target(
            height,
            prev.target,
            prev.timestamp,
            win_start.timestamp,
            self.target_block_time_sec,
        )
    }

    fn verify_tx_against(
        &self,
        tx: &TxV1,
        balances: &HashMap<String, u64>,
        nonces: &HashMap<String, u64>,
        mldsa: Option<&MlDsa65>,
    ) -> Result<(), ChainError> {
        if tx.chain_id != self.chain_id {
            return Err(ChainError::BadChainId);
        }
        if tx.tx_type != TxType::Transfer {
            return Err(ChainError::BadCoinbasePosition);
        }
        if tx.fee < self.min_fee {
            return Err(ChainError::BadFee {
                min: self.min_fee,
                got: tx.fee,
            });
        }
        if tx.amount == 0 {
            return Err(ChainError::ZeroAmount);
        }
        let (sender_ver, _) = verify_address(&tx.sender).ok_or(ChainError::BadSenderAddress)?;
        verify_address(&tx.recipient).ok_or(ChainError::BadRecipientAddress)?;
        if u16::from(sender_ver) != tx.sig_version {
            return Err(ChainError::KeyAddressMismatch);
        }
        let derived = encode_address(sender_ver, &tx.public_key);
        if derived != tx.sender {
            return Err(ChainError::KeyAddressMismatch);
        }
        let expected_nonce = *nonces.get(&tx.sender).unwrap_or(&0);
        if tx.nonce != expected_nonce {
            return Err(ChainError::BadNonce {
                expected: expected_nonce,
                got: tx.nonce,
            });
        }
        let have = *balances.get(&tx.sender).unwrap_or(&0);
        let need = tx.amount.saturating_add(tx.fee);
        if have < need {
            return Err(ChainError::InsufficientBalance { have, need });
        }
        let sign_bytes = tx_signing_bytes(tx)?;
        match tx.sig_version {
            1 => verify_ecdsa_secp256k1_low_s(&tx.public_key, &sign_bytes, &tx.signature)
                .map_err(ChainError::SignatureRejected)?,
            2 => {
                let oqs = mldsa.ok_or(ChainError::NativeCryptoError(
                    "ML-DSA-65 backend not provided",
                ))?;
                oqs.verify(&tx.public_key, &sign_bytes, &tx.signature)
                    .map_err(ChainError::SignatureRejected)?;
            }
            other => return Err(ChainError::UnsupportedSigVersion(other)),
        }
        Ok(())
    }

    pub fn submit_tx(&mut self, tx: TxV1, mldsa: Option<&MlDsa65>) -> Result<[u8; 32], ChainError> {
        self.verify_tx_against(&tx, &self.balances, &self.nonces, mldsa)?;
        let id = tx_id(&tx)?;
        self.mempool.insert(id, tx).map_err(ChainError::Mempool)?;
        Ok(id)
    }

    pub fn add_block(
        &mut self,
        block: BlockV1,
        now_utc: u64,
        rx: &mut RandomXLight,
        mldsa: Option<&MlDsa65>,
    ) -> Result<[u8; 32], ChainError> {
        let header_bytes = encode_header_v1(&block.header)?;
        let mut total_bytes = header_bytes.len();
        for tx in &block.txs {
            total_bytes += encode_tx_v1(tx)?.len();
        }
        if total_bytes > MAX_BLOCK_BYTES {
            return Err(ChainError::BlockTooLarge {
                bytes: total_bytes,
                max: MAX_BLOCK_BYTES,
            });
        }
        if block.txs.is_empty() {
            return Err(ChainError::EmptyBlock);
        }

        let expected_height = self.height() + 1;
        if block.header.height != expected_height {
            return Err(ChainError::BadHeight {
                expected: expected_height,
                got: block.header.height,
            });
        }
        if block.header.prev_hash != self.tip_hash() {
            return Err(ChainError::BadPrevHash);
        }
        let expected_target = self.expected_target(expected_height);
        if block.header.target != expected_target {
            return Err(ChainError::Consensus(ConsensusError::BadTarget));
        }

        let prev_ts: Vec<u64> = self.blocks.iter().map(|b| b.header.timestamp).collect();
        check_timestamp_bounds(block.header.timestamp, &prev_ts, now_utc)?;

        let seed = self.expected_pow_seed(expected_height);
        let pow_hash = rx
            .hash(&header_bytes, &seed)
            .map_err(ChainError::NativeCryptoError)?;
        if !pow_meets_target(&pow_hash, &expected_target) {
            return Err(ChainError::Consensus(ConsensusError::PowTargetNotMet));
        }

        let mut tx_ids = Vec::with_capacity(block.txs.len());
        for tx in &block.txs {
            tx_ids.push(tx_id(tx)?);
        }
        if merkle_root(&tx_ids) != block.header.merkle_root {
            return Err(ChainError::BadMerkleRoot);
        }

        let coinbase = &block.txs[0];
        if coinbase.tx_type != TxType::Coinbase {
            return Err(ChainError::BadCoinbasePosition);
        }
        if coinbase.chain_id != self.chain_id {
            return Err(ChainError::BadChainId);
        }
        verify_address(&coinbase.recipient).ok_or(ChainError::BadRecipientAddress)?;

        let mut staged_balances = self.balances.clone();
        let mut staged_nonces = self.nonces.clone();
        let mut touched_bal_keys: Vec<String> = Vec::with_capacity(1 + block.txs.len() * 2);
        let mut touched_nonce_keys: Vec<String> = Vec::with_capacity(block.txs.len());
        let mut total_fees: u64 = 0;

        for tx in &block.txs[1..] {
            self.verify_tx_against(tx, &staged_balances, &staged_nonces, mldsa)?;
            if !touched_bal_keys.contains(&tx.sender) {
                touched_bal_keys.push(tx.sender.clone());
            }
            if !touched_bal_keys.contains(&tx.recipient) {
                touched_bal_keys.push(tx.recipient.clone());
            }
            if !touched_nonce_keys.contains(&tx.sender) {
                touched_nonce_keys.push(tx.sender.clone());
            }
            let need = tx.amount.saturating_add(tx.fee);
            *staged_balances.entry(tx.sender.clone()).or_insert(0) -= need;
            *staged_balances.entry(tx.recipient.clone()).or_insert(0) += tx.amount;
            *staged_nonces.entry(tx.sender.clone()).or_insert(0) += 1;
            total_fees = total_fees.saturating_add(tx.fee);
        }

        validate_coinbase_amount(
            expected_height,
            self.halving_interval,
            self.total_issued,
            total_fees,
            coinbase.amount,
        )?;
        let subsidy = block_subsidy(expected_height, self.halving_interval, self.total_issued);
        if !touched_bal_keys.contains(&coinbase.recipient) {
            touched_bal_keys.push(coinbase.recipient.clone());
        }
        *staged_balances.entry(coinbase.recipient.clone()).or_insert(0) += coinbase.amount;

        let undo = BlockUndo {
            prev_balances: touched_bal_keys
                .into_iter()
                .map(|k| {
                    let v = self.balances.get(&k).copied();
                    (k, v)
                })
                .collect(),
            prev_nonces: touched_nonce_keys
                .into_iter()
                .map(|k| {
                    let v = self.nonces.get(&k).copied();
                    (k, v)
                })
                .collect(),
            prev_total_issued: self.total_issued,
            prev_total_work: self.total_work,
        };

        let new_hash = sha256d(&header_bytes);
        self.balances = staged_balances;
        self.nonces = staged_nonces;
        self.total_issued = self.total_issued.saturating_add(subsidy);
        self.total_work = self.total_work.saturating_add(block_work(&expected_target));
        self.blocks.push(block);
        self.undo_log.push(undo);
        self.prune_mempool(mldsa);
        Ok(new_hash)
    }

    /// Roll back the tip block in O(delta) using its recorded `BlockUndo`.
    /// Returns `None` if at genesis.
    pub fn disconnect_tip(&mut self) -> Option<BlockV1> {
        if self.blocks.len() <= 1 {
            return None;
        }
        let undo = self.undo_log.pop()?;
        let removed = self.blocks.pop()?;
        for (k, prev) in undo.prev_balances {
            match prev {
                Some(v) => {
                    self.balances.insert(k, v);
                }
                None => {
                    self.balances.remove(&k);
                }
            }
        }
        for (k, prev) in undo.prev_nonces {
            match prev {
                Some(v) => {
                    self.nonces.insert(k, v);
                }
                None => {
                    self.nonces.remove(&k);
                }
            }
        }
        self.total_issued = undo.prev_total_issued;
        self.total_work = undo.prev_total_work;
        Some(removed)
    }

    pub fn prune_mempool(&mut self, mldsa: Option<&MlDsa65>) {
        let mut keep = Mempool::new(
            self.mempool.max_bytes,
            self.mempool.max_per_sender,
            self.mempool.min_fee_per_kb,
        );
        for (id, tx) in self.mempool.iter() {
            if self
                .verify_tx_against(tx, &self.balances, &self.nonces, mldsa)
                .is_ok()
            {
                let _ = keep.insert(*id, tx.clone());
            }
        }
        self.mempool = keep;
    }

    /// Validate a full candidate chain from genesis and switch iff strictly higher `total_work`.
    pub fn try_reorg(
        &mut self,
        candidate_blocks: Vec<BlockV1>,
        now_utc: u64,
        rx: &mut RandomXLight,
        mldsa: Option<&MlDsa65>,
    ) -> Result<bool, ChainError> {
        if candidate_blocks.is_empty() {
            return Err(ChainError::EmptyBlock);
        }
        let mut alt = ChainState::new(
            self.chain_id.clone(),
            self.halving_interval,
            self.randomx_seed_interval,
            self.target_block_time_sec,
            self.min_fee,
        );
        if block_hash(&candidate_blocks[0].header)? != block_hash(&alt.blocks[0].header)? {
            return Err(ChainError::BadPrevHash);
        }
        for b in candidate_blocks.into_iter().skip(1) {
            alt.add_block(b, now_utc, rx, mldsa)?;
        }
        if alt.total_work > self.total_work {
            let old_mempool = std::mem::take(&mut self.mempool);
            *self = alt;
            self.mempool = old_mempool;
            self.prune_mempool(mldsa);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Mine a valid RandomX block on top of the current tip (for tests/local dev).
    pub fn mine_next_block(
        &self,
        miner_addr: &str,
        txs: Vec<TxV1>,
        timestamp: u64,
        rx: &mut RandomXLight,
    ) -> Result<BlockV1, ChainError> {
        let height = self.height() + 1;
        let total_fees: u64 = txs.iter().map(|t| t.fee).sum();
        let subsidy = block_subsidy(height, self.halving_interval, self.total_issued);
        let coinbase = TxV1 {
            chain_id: self.chain_id.clone(),
            tx_type: TxType::Coinbase,
            sig_version: 0,
            sender: "COINBASE".to_string(),
            recipient: miner_addr.to_string(),
            amount: subsidy.saturating_add(total_fees),
            fee: 0,
            nonce: height,
            public_key: vec![],
            signature: vec![],
            payload_bytes: vec![],
        };
        let mut all_txs = Vec::with_capacity(1 + txs.len());
        all_txs.push(coinbase);
        all_txs.extend(txs);

        let mut ids = Vec::with_capacity(all_txs.len());
        for t in &all_txs {
            ids.push(tx_id(t)?);
        }
        let target = self.expected_target(height);
        let seed = self.expected_pow_seed(height);
        let mut header = BlockHeaderV1 {
            version: 1,
            height,
            prev_hash: self.tip_hash(),
            timestamp,
            merkle_root: merkle_root(&ids),
            target,
            nonce: 0,
            miner: miner_addr.to_string(),
        };
        loop {
            let hb = encode_header_v1(&header)?;
            let pow = rx.hash(&hb, &seed).map_err(ChainError::NativeCryptoError)?;
            if pow_meets_target(&pow, &target) {
                return Ok(BlockV1 {
                    header,
                    txs: all_txs,
                });
            }
            header.nonce = header.nonce.wrapping_add(1);
        }
    }

    /// Validate a contiguous sequence of headers starting at `self.height() + 1`
    /// (height, `prev_hash`, retarget target, MTP/future bounds, and RandomX PoW)
    /// without downloading full transaction bodies. Returns total added work.
    pub fn validate_header_chain(
        &self,
        headers: &[BlockHeaderV1],
        now_utc: u64,
        rx: &mut RandomXLight,
    ) -> Result<u128, ChainError> {
        if headers.is_empty() {
            return Ok(0);
        }
        let mut prev_ts: Vec<u64> = self.blocks.iter().map(|b| b.header.timestamp).collect();
        let mut expected_height = self.height() + 1;
        let mut expected_prev = self.tip_hash();
        let mut added_work: u128 = 0;

        let mut header_history: Vec<BlockHeaderV1> =
            self.blocks.iter().map(|b| b.header.clone()).collect();

        for h in headers {
            if h.height != expected_height {
                return Err(ChainError::BadHeight {
                    expected: expected_height,
                    got: h.height,
                });
            }
            if h.prev_hash != expected_prev {
                return Err(ChainError::BadPrevHash);
            }
            let expected_target = if expected_height <= crate::constants::RETARGET_INTERVAL {
                decode_hash32_hex(DEFAULT_TARGET_HEX).expect("valid DEFAULT_TARGET_HEX")
            } else {
                let prev = &header_history[(expected_height - 1) as usize];
                let win_start =
                    &header_history[(expected_height - crate::constants::RETARGET_INTERVAL) as usize];
                next_target(
                    expected_height,
                    prev.target,
                    prev.timestamp,
                    win_start.timestamp,
                    self.target_block_time_sec,
                )
            };
            if h.target != expected_target {
                return Err(ChainError::Consensus(ConsensusError::BadTarget));
            }
            check_timestamp_bounds(h.timestamp, &prev_ts, now_utc)?;

            let seed = if self.randomx_seed_interval == 0
                || expected_height < self.randomx_seed_interval
            {
                DEFAULT_RANDOMX_SEED_KEY.to_vec()
            } else {
                let anchor_h =
                    ((expected_height / self.randomx_seed_interval) * self.randomx_seed_interval) - 1;
                hex::encode(block_hash(&header_history[anchor_h as usize])?).into_bytes()
            };
            let hb = encode_header_v1(h)?;
            let pow = rx.hash(&hb, &seed).map_err(ChainError::NativeCryptoError)?;
            if !pow_meets_target(&pow, &expected_target) {
                return Err(ChainError::Consensus(ConsensusError::PowTargetNotMet));
            }

            added_work = added_work.saturating_add(block_work(&expected_target));
            prev_ts.push(h.timestamp);
            expected_prev = sha256d(&hb);
            header_history.push(h.clone());
            expected_height += 1;
        }
        Ok(added_work)
    }
}

/// Default cap on buffered out-of-order orphan blocks (DoS bound).
pub const MAX_ORPHAN_BLOCKS: usize = 64;

/// Bounded FIFO orphan block pool keyed by `block_hash`.
#[derive(Debug, Clone, Default)]
pub struct OrphanPool {
    by_hash: HashMap<[u8; 32], BlockV1>,
    order: VecDeque<[u8; 32]>,
    pub max_orphans: usize,
}

impl OrphanPool {
    pub fn new(max_orphans: usize) -> Self {
        Self {
            by_hash: HashMap::new(),
            order: VecDeque::new(),
            max_orphans: max_orphans.max(1),
        }
    }

    pub fn with_default_cap() -> Self {
        Self::new(MAX_ORPHAN_BLOCKS)
    }

    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }

    pub fn contains_hash(&self, hash: &[u8; 32]) -> bool {
        self.by_hash.contains_key(hash)
    }

    /// Insert an orphan block, evicting the oldest entry if at capacity.
    pub fn insert(&mut self, block: BlockV1) -> Result<bool, WireError> {
        let hash = block_hash(&block.header)?;
        if self.by_hash.contains_key(&hash) {
            return Ok(false);
        }
        while self.by_hash.len() >= self.max_orphans {
            if let Some(oldest) = self.order.pop_front() {
                self.by_hash.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(hash);
        self.by_hash.insert(hash, block);
        Ok(true)
    }

    /// Remove and return all buffered orphan blocks whose `prev_hash == parent_hash`.
    pub fn take_children(&mut self, parent_hash: &[u8; 32]) -> Vec<BlockV1> {
        let child_hashes: Vec<[u8; 32]> = self
            .by_hash
            .iter()
            .filter(|(_, b)| &b.header.prev_hash == parent_hash)
            .map(|(h, _)| *h)
            .collect();
        let mut out = Vec::with_capacity(child_hashes.len());
        for h in child_hashes {
            if let Some(b) = self.by_hash.remove(&h) {
                out.push(b);
            }
        }
        if !out.is_empty() {
            self.order.retain(|h| self.by_hash.contains_key(h));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_block(height: u64, prev_hash: [u8; 32], nonce: u64) -> BlockV1 {
        BlockV1 {
            header: BlockHeaderV1 {
                version: 1,
                height,
                prev_hash,
                timestamp: 1_700_000_000 + height,
                merkle_root: [0u8; 32],
                target: decode_hash32_hex(DEFAULT_TARGET_HEX).unwrap(),
                nonce,
                miner: "TEST".to_string(),
            },
            txs: vec![],
        }
    }

    #[test]
    fn orphan_pool_evicts_oldest_and_drains_children() {
        let mut pool = OrphanPool::new(2);
        let b1 = dummy_block(1, [0x11; 32], 1);
        let h1 = block_hash(&b1.header).unwrap();
        let b2 = dummy_block(2, h1, 2);
        let b3 = dummy_block(3, [0x33; 32], 3);

        assert!(pool.insert(b1.clone()).unwrap());
        assert!(!pool.insert(b1).unwrap());
        assert!(pool.insert(b2).unwrap());
        assert_eq!(pool.len(), 2);

        assert!(pool.insert(b3).unwrap());
        assert_eq!(pool.len(), 2);
        assert!(!pool.contains_hash(&h1));

        let children = pool.take_children(&h1);
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].header.height, 2);
        assert_eq!(pool.len(), 1);
    }
}
