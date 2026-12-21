"""Core blockchain consensus, supply cap, difficulty retargeting, and governance."""

from dataclasses import dataclass, field, asdict
import json
import time
from typing import Any, Dict, List, Tuple

from .crypto import (
    ACTIVE_SPENDABLE_SIG_VERSIONS,
    DEFAULT_RANDOMX_SEED_KEY,
    SIG_VERSION_ECDSA_SECP256K1,
    derive_address,
    is_valid_address,
    randomx_pow_hash,
    sha256d,
    verify_signature,
)

# Network domain separation & explicit testnet vs planned mainnet profiles
CHAIN_ID = "localchain-testnet-v1"
NETWORK_PROFILES = {
    "testnet": {
        "chain_id": CHAIN_ID,
        "halving_interval": 210,
        "randomx_seed_interval": 20,
        "approx_schedule_coins": 21_000,
        "active": True,
    },
    "mainnet_planned": {
        "chain_id": "localchain-mainnet-v1",
        "halving_interval": 210_000,
        "randomx_seed_interval": 2048,
        "approx_schedule_coins": 20_999_999.9769,
        "active": False,
    },
}

# Monetary policy constants (satoshi-style 10^8 base units per coin)
COIN = 100_000_000
MAX_COINS = 21_000_000
MAX_SUPPLY = MAX_COINS * COIN  # 2,100,000,000,000,000 base units
INITIAL_REWARD = 50 * COIN     # 5,000,000,000 base units

# Compressed intervals for local testnet observability (mainnet: 210,000 / 2,048)
TESTNET_HALVING_INTERVAL = NETWORK_PROFILES["testnet"]["halving_interval"]
TESTNET_RANDOMX_SEED_INTERVAL = NETWORK_PROFILES["testnet"]["randomx_seed_interval"]

# Consensus block-size cap (512 KB, safely below 1 MiB HTTP body limit)
MAX_BLOCK_BYTES = 512_000

# Starting target vs easier PoW limit so difficulty can adjust both up and down
DEFAULT_TARGET_HEX = "03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
MAX_TARGET_HEX = "0fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
RETARGET_INTERVAL = 10
MTP_WINDOW = 11
MAX_FUTURE_DRIFT_SEC = 7200

# Governance constants (test-only)
QUORUM_PCT = 20        # >= 20% of snapshot issued supply must vote
APPROVAL_PCT = 67      # >= 67% of cast weight must vote "yes"
GOVERNABLE_PARAMS = {"min_fee", "target_block_time_sec"}


def block_work(target_hex: str) -> int:
    """Compute approximate PoW work for a given target."""
    target_int = int(target_hex, 16)
    if target_int <= 0:
        return 0
    return (1 << 256) // (target_int + 1)


def block_subsidy(height: int, total_issued: int) -> int:
    """Compute block subsidy at `height`, strictly capped by MAX_SUPPLY."""
    if height < 0:
        return 0
    halvings = height // TESTNET_HALVING_INTERVAL
    if halvings >= 64:
        return 0
    subsidy = INITIAL_REWARD >> halvings
    remaining = max(0, MAX_SUPPLY - total_issued)
    return min(subsidy, remaining)


def verify_theoretical_max_supply() -> Dict[str, Any]:
    """Verify the issuance schedule mathematically cannot exceed 21,000,000 coins."""
    total = 0
    halving = 0
    epochs = []
    while True:
        reward = INITIAL_REWARD >> halving
        if reward == 0:
            break
        epoch_supply = reward * TESTNET_HALVING_INTERVAL
        if total + epoch_supply > MAX_SUPPLY:
            epoch_supply = MAX_SUPPLY - total
        total += epoch_supply
        epochs.append({
            "halving_epoch": halving,
            "reward_units": reward,
            "epoch_units": epoch_supply,
        })
        halving += 1
        if total >= MAX_SUPPLY:
            break

    return {
        "active_profile": "testnet",
        "network_profiles": NETWORK_PROFILES,
        "max_supply_coins": MAX_COINS,
        "max_supply_units": MAX_SUPPLY,
        "testnet_halving_interval": TESTNET_HALVING_INTERVAL,
        "testnet_schedule_total_units": total,
        "testnet_schedule_total_coins": total / COIN,
        "strictly_under_cap": total <= MAX_SUPPLY,
        "epochs_count": len(epochs),
    }


def compute_merkle_root(tx_ids: List[str]) -> str:
    """Compute Bitcoin-style double-SHA256 Merkle root from hex tx_ids."""
    if not tx_ids:
        return sha256d(b"").hex()
    layer = [bytes.fromhex(txid) for txid in tx_ids]
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        next_layer = []
        for i in range(0, len(layer), 2):
            next_layer.append(sha256d(layer[i] + layer[i + 1]))
        layer = next_layer
    return layer[0].hex()


@dataclass
class Transaction:
    tx_type: str  # "coinbase", "transfer", "propose", "vote"
    sender: str
    recipient: str
    amount: int
    fee: int
    nonce: int
    sig_version: int = SIG_VERSION_ECDSA_SECP256K1
    public_key: str = ""
    signature: str = ""
    payload: Dict[str, Any] = field(default_factory=dict)
    chain_id: str = CHAIN_ID

    def signing_bytes(self) -> bytes:
        body = {
            "chain_id": self.chain_id,
            "tx_type": self.tx_type,
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "fee": self.fee,
            "nonce": self.nonce,
            "sig_version": self.sig_version,
            "public_key": self.public_key,
            "payload": self.payload,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def tx_id(self) -> str:
        full = {
            "signing": json.loads(self.signing_bytes().decode("utf-8")),
            "signature": self.signature,
        }
        raw = json.dumps(full, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return sha256d(raw).hex()

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["tx_id"] = self.tx_id()
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Transaction":
        if not isinstance(data, dict):
            raise TypeError("Transaction must be a JSON object")
        for str_field in ("tx_type", "sender", "recipient"):
            if not isinstance(data.get(str_field), str):
                raise TypeError(f"{str_field} must be a string")
        for opt_str in ("public_key", "signature"):
            val = data.get(opt_str, "")
            if not isinstance(val, str):
                raise TypeError(f"{opt_str} must be a string")
        chain_id = data.get("chain_id", CHAIN_ID)
        if not isinstance(chain_id, str):
            raise TypeError("chain_id must be a string")
        for int_field in ("amount", "fee", "nonce"):
            val = data.get(int_field)
            if isinstance(val, bool) or not isinstance(val, int):
                raise TypeError(f"{int_field} must be an integer")
        sig_ver = data.get("sig_version", SIG_VERSION_ECDSA_SECP256K1)
        if isinstance(sig_ver, bool) or not isinstance(sig_ver, int):
            raise TypeError("sig_version must be an integer")
        payload = data.get("payload", {})
        if not isinstance(payload, dict):
            raise TypeError("payload must be a JSON object")
        return cls(
            tx_type=data["tx_type"],
            sender=data["sender"],
            recipient=data["recipient"],
            amount=data["amount"],
            fee=data["fee"],
            nonce=data["nonce"],
            sig_version=sig_ver,
            public_key=data.get("public_key", ""),
            signature=data.get("signature", ""),
            payload=payload,
            chain_id=chain_id,
        )


@dataclass
class Block:
    height: int
    prev_hash: str
    timestamp: int
    merkle_root: str
    target_hex: str
    nonce: int
    miner: str
    transactions: List[Transaction]
    block_hash: str = ""
    pow_hash: str = ""

    def header_bytes(self) -> bytes:
        header = {
            "height": self.height,
            "prev_hash": self.prev_hash,
            "timestamp": self.timestamp,
            "merkle_root": self.merkle_root,
            "target_hex": self.target_hex,
            "nonce": self.nonce,
            "miner": self.miner,
        }
        return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def compute_hashes(self, seed_key: bytes = DEFAULT_RANDOMX_SEED_KEY) -> Tuple[str, str]:
        hb = self.header_bytes()
        b_hash = sha256d(hb).hex()
        p_hash = randomx_pow_hash(hb, seed_key=seed_key).hex()
        return b_hash, p_hash

    def serialized_size(self) -> int:
        return len(json.dumps(self.to_dict(), separators=(",", ":")).encode("utf-8"))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "height": self.height,
            "prev_hash": self.prev_hash,
            "timestamp": self.timestamp,
            "merkle_root": self.merkle_root,
            "target_hex": self.target_hex,
            "nonce": self.nonce,
            "miner": self.miner,
            "block_hash": self.block_hash,
            "pow_hash": self.pow_hash,
            "transactions": [tx.to_dict() for tx in self.transactions],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Block":
        if not isinstance(data, dict):
            raise TypeError("Block must be a JSON object")
        raw_txs = data.get("transactions")
        if not isinstance(raw_txs, list):
            raise TypeError("transactions must be a list")
        for str_field in ("prev_hash", "merkle_root", "target_hex", "miner"):
            if not isinstance(data.get(str_field), str):
                raise TypeError(f"{str_field} must be a string")
        for opt_str in ("block_hash", "pow_hash"):
            val = data.get(opt_str, "")
            if not isinstance(val, str):
                raise TypeError(f"{opt_str} must be a string")
        for int_field in ("height", "timestamp", "nonce"):
            val = data.get(int_field)
            if isinstance(val, bool) or not isinstance(val, int):
                raise TypeError(f"{int_field} must be an integer")
        txs = [Transaction.from_dict(t) for t in raw_txs]
        return cls(
            height=data["height"],
            prev_hash=data["prev_hash"],
            timestamp=data["timestamp"],
            merkle_root=data["merkle_root"],
            target_hex=data["target_hex"],
            nonce=data["nonce"],
            miner=data["miner"],
            transactions=txs,
            block_hash=data.get("block_hash", ""),
            pow_hash=data.get("pow_hash", ""),
        )


def make_genesis_block() -> Block:
    genesis_tx = Transaction(
        tx_type="coinbase",
        sender="COINBASE",
        recipient="lc1v0_000000000000000000000000000000000000000000000000",
        amount=0,
        fee=0,
        nonce=0,
        sig_version=0,
        payload={"note": "LocalChain Testnet Genesis - No Real Value"},
    )
    merkle = compute_merkle_root([genesis_tx.tx_id()])
    blk = Block(
        height=0,
        prev_hash="0" * 64,
        timestamp=1700000000,
        merkle_root=merkle,
        target_hex=DEFAULT_TARGET_HEX,
        nonce=0,
        miner="GENESIS",
        transactions=[genesis_tx],
    )
    blk.block_hash, blk.pow_hash = blk.compute_hashes()
    return blk


class ChainState:
    """In-memory deterministic state derived by replaying validated blocks."""

    def __init__(self) -> None:
        self.blocks: List[Block] = []
        self.balances: Dict[str, int] = {}
        self.nonces: Dict[str, int] = {}
        self.total_issued: int = 0
        self.total_work: int = 0
        self.active_rules: Dict[str, Any] = {
            "min_fee": 100,
            "target_block_time_sec": 5,
            "allowed_sig_versions": list(ACTIVE_SPENDABLE_SIG_VERSIONS),
        }
        self.proposals: Dict[str, Dict[str, Any]] = {}
        self._seen_tx_ids: set = set()

        genesis = make_genesis_block()
        self.blocks.append(genesis)
        self.total_work = block_work(genesis.target_hex)

    def copy(self) -> "ChainState":
        clone = ChainState()
        clone.blocks = [Block.from_dict(b.to_dict()) for b in self.blocks]
        clone.balances = dict(self.balances)
        clone.nonces = dict(self.nonces)
        clone.total_issued = self.total_issued
        clone.total_work = self.total_work
        clone.active_rules = {
            k: (list(v) if isinstance(v, list) else v)
            for k, v in self.active_rules.items()
        }
        clone.proposals = json.loads(json.dumps(self.proposals))
        clone._seen_tx_ids = set(self._seen_tx_ids)
        return clone

    @property
    def tip(self) -> Block:
        return self.blocks[-1]

    @property
    def height(self) -> int:
        return len(self.blocks) - 1

    @staticmethod
    def is_valid_address(addr: Any) -> bool:
        return is_valid_address(addr, ACTIVE_SPENDABLE_SIG_VERSIONS)

    def median_time_past(self, up_to_height: int) -> int:
        """Compute Bitcoin-style Median Time Past over the last MTP_WINDOW blocks."""
        start = max(0, up_to_height - MTP_WINDOW + 1)
        stamps = sorted(b.timestamp for b in self.blocks[start : up_to_height + 1])
        return stamps[len(stamps) // 2]

    def validate_tx_against_state(
        self,
        tx: Transaction,
        temp_balances: Dict[str, int],
        temp_nonces: Dict[str, int],
    ) -> Tuple[bool, str]:
        if not isinstance(tx.sender, str) or not isinstance(tx.recipient, str):
            return False, "ERR_INVALID_ADDRESS_TYPE"
        if not isinstance(tx.public_key, str) or not isinstance(tx.signature, str):
            return False, "ERR_INVALID_KEY_OR_SIG_TYPE"
        if not isinstance(tx.payload, dict):
            return False, "ERR_INVALID_PAYLOAD_TYPE"
        if tx.chain_id != CHAIN_ID:
            return False, f"ERR_BAD_CHAIN_ID: expected {CHAIN_ID}, got {tx.chain_id}"
        if tx.tx_id() in self._seen_tx_ids:
            return False, "ERR_DUPLICATE_TX"
        if tx.tx_type == "coinbase":
            return False, "ERR_UNEXPECTED_COINBASE"
        if tx.sig_version not in self.active_rules["allowed_sig_versions"]:
            return False, f"ERR_UNSUPPORTED_SIG_VERSION: {tx.sig_version}"
        if tx.amount < 0 or tx.fee < self.active_rules["min_fee"]:
            return False, f"ERR_INVALID_AMOUNT_OR_FEE (min_fee={self.active_rules['min_fee']})"

        expected_addr = derive_address(tx.sig_version, tx.public_key)
        if expected_addr != tx.sender:
            return False, "ERR_SENDER_PUBKEY_MISMATCH"

        ok, reason = verify_signature(
            tx.sig_version, tx.public_key, tx.signing_bytes(), tx.signature
        )
        if not ok:
            return False, reason

        expected_nonce = temp_nonces.get(tx.sender, 0)
        if tx.nonce != expected_nonce:
            return False, f"ERR_BAD_NONCE: expected {expected_nonce}, got {tx.nonce}"

        total_cost = tx.amount + tx.fee
        if temp_balances.get(tx.sender, 0) < total_cost:
            return False, "ERR_INSUFFICIENT_BALANCE"

        if tx.tx_type == "transfer":
            if not is_valid_address(tx.recipient, self.active_rules["allowed_sig_versions"]):
                return False, "ERR_INVALID_RECIPIENT_ADDRESS"
        elif tx.tx_type == "propose":
            if tx.amount != 0:
                return False, "ERR_NONZERO_GOVERNANCE_AMOUNT"
            pid = tx.payload.get("proposal_id")
            pkey = tx.payload.get("param_key")
            pval = tx.payload.get("param_value")
            dur = int(tx.payload.get("voting_duration_blocks", 0))
            if not pid or pid in self.proposals:
                return False, "ERR_INVALID_OR_DUPLICATE_PROPOSAL_ID"
            if pkey not in GOVERNABLE_PARAMS:
                return False, f"ERR_NON_GOVERNABLE_PARAM: {pkey}"
            if not isinstance(pval, int) or isinstance(pval, bool) or pval <= 0:
                return False, "ERR_INVALID_PARAM_VALUE"
            if dur < 2 or dur > 1000:
                return False, "ERR_INVALID_VOTING_DURATION"
        elif tx.tx_type == "vote":
            if tx.amount != 0:
                return False, "ERR_NONZERO_GOVERNANCE_AMOUNT"
            pid = tx.payload.get("proposal_id")
            choice = tx.payload.get("choice")
            if pid not in self.proposals:
                return False, "ERR_UNKNOWN_PROPOSAL"
            prop = self.proposals[pid]
            if prop["status"] != "ACTIVE":
                return False, "ERR_PROPOSAL_NOT_ACTIVE"
            if choice not in ("yes", "no"):
                return False, "ERR_INVALID_VOTE_CHOICE"
            if prop["snapshot_balances"].get(tx.sender, 0) <= 0:
                return False, "ERR_ZERO_SNAPSHOT_BALANCE_CANNOT_VOTE"
        else:
            return False, f"ERR_UNKNOWN_TX_TYPE: {tx.tx_type}"

        return True, "OK"

    def expected_target_hex(self, height: int) -> str:
        """Deterministically derive the consensus-required PoW target for `height`.

        Retargets at height = k * RETARGET_INTERVAL + 1 (e.g. 11, 21, 31...)
        using the previous RETARGET_INTERVAL block intervals and active_rules["target_block_time_sec"],
        clamped to [0.25x, 4x] per epoch and bounded above by MAX_TARGET_HEX (easier floor).
        """
        if height <= RETARGET_INTERVAL:
            return DEFAULT_TARGET_HEX

        if height % RETARGET_INTERVAL != 1:
            return self.blocks[height - 1].target_hex

        first_blk = self.blocks[height - RETARGET_INTERVAL]
        last_blk = self.blocks[height - 1]
        prev_target = int(last_blk.target_hex, 16)
        actual_time = max(1, last_blk.timestamp - first_blk.timestamp)
        expected_time = max(1, (RETARGET_INTERVAL - 1) * int(self.active_rules["target_block_time_sec"]))

        # Clamp adjustment factor to [0.25, 4.0]
        if actual_time * 4 < expected_time:
            actual_time = max(1, expected_time // 4)
        elif actual_time > expected_time * 4:
            actual_time = expected_time * 4

        new_target = (prev_target * actual_time) // expected_time
        max_target = int(MAX_TARGET_HEX, 16)
        if new_target > max_target:
            new_target = max_target
        if new_target < 1:
            new_target = 1
        return f"{new_target:064x}"

    def expected_pow_seed(self, height: int) -> bytes:
        """Deterministically derive the RandomX epoch seed key for `height`.

        Blocks 0..(interval-1) use DEFAULT_RANDOMX_SEED_KEY. Each subsequent
        epoch anchors to the last block hash of the previous epoch so seed
        rotation is deterministic across nodes and reorgs.
        """
        interval = TESTNET_RANDOMX_SEED_INTERVAL
        if height < interval:
            return DEFAULT_RANDOMX_SEED_KEY
        seed_height = (height // interval) * interval - 1
        return self.blocks[seed_height].block_hash.encode("ascii")

    def apply_block(self, block: Block) -> Tuple[bool, str]:
        expected_height = self.height + 1
        if block.height != expected_height:
            return False, f"ERR_BAD_HEIGHT: expected {expected_height}, got {block.height}"
        if block.prev_hash != self.tip.block_hash:
            return False, "ERR_BAD_PREV_HASH"
        if not block.transactions:
            return False, "ERR_EMPTY_BLOCK_NO_COINBASE"
        if block.serialized_size() > MAX_BLOCK_BYTES:
            return False, f"ERR_BLOCK_TOO_LARGE: max {MAX_BLOCK_BYTES} bytes"

        # Timestamp bounds: strictly > Median Time Past and <= now + drift
        mtp = self.median_time_past(self.height)
        if block.timestamp <= mtp:
            return False, f"ERR_BAD_TIMESTAMP_MTP: must be > {mtp}"
        if block.timestamp > int(time.time()) + MAX_FUTURE_DRIFT_SEC:
            return False, "ERR_BAD_TIMESTAMP_FUTURE"

        # Enforce consensus-derived target (never trust block.target_hex alone)
        if not isinstance(block.target_hex, str) or len(block.target_hex) != 64:
            return False, "ERR_MALFORMED_TARGET_HEX"
        expected_target = self.expected_target_hex(block.height)
        if block.target_hex.lower() != expected_target.lower():
            return (
                False,
                f"ERR_BAD_TARGET: expected {expected_target}, got {block.target_hex}",
            )

        # Check Merkle root
        tx_ids = [tx.tx_id() for tx in block.transactions]
        if block.merkle_root != compute_merkle_root(tx_ids):
            return False, "ERR_BAD_MERKLE_ROOT"

        # Check PoW against consensus-derived target and epoch seed
        seed_key = self.expected_pow_seed(block.height)
        b_hash, p_hash = block.compute_hashes(seed_key=seed_key)
        if int(p_hash, 16) > int(expected_target, 16):
            return False, "ERR_POW_TARGET_NOT_MET"
        block.block_hash = b_hash
        block.pow_hash = p_hash

        # Validate non-coinbase transactions against cloned state
        temp_balances = dict(self.balances)
        temp_nonces = dict(self.nonces)
        total_fees = 0
        seen_in_block = set()

        for tx in block.transactions[1:]:
            tid = tx.tx_id()
            if tid in seen_in_block:
                return False, "ERR_DUPLICATE_TX_IN_BLOCK"
            ok, reason = self.validate_tx_against_state(tx, temp_balances, temp_nonces)
            if not ok:
                return False, reason
            seen_in_block.add(tid)
            temp_balances[tx.sender] -= (tx.amount + tx.fee)
            if tx.tx_type == "transfer":
                temp_balances[tx.recipient] = temp_balances.get(tx.recipient, 0) + tx.amount
            temp_nonces[tx.sender] = temp_nonces.get(tx.sender, 0) + 1
            total_fees += tx.fee

        # Validate coinbase
        coinbase = block.transactions[0]
        if coinbase.tx_type != "coinbase":
            return False, "ERR_FIRST_TX_NOT_COINBASE"
        expected_subsidy = block_subsidy(block.height, self.total_issued)
        if self.total_issued + expected_subsidy > MAX_SUPPLY:
            return False, "ERR_SUPPLY_CAP_EXCEEDED"
        if coinbase.amount != expected_subsidy + total_fees:
            return (
                False,
                f"ERR_BAD_COINBASE_AMOUNT: expected {expected_subsidy + total_fees}, got {coinbase.amount}",
            )

        # Commit balances, nonces, supply, and cumulative work
        temp_balances[coinbase.recipient] = temp_balances.get(coinbase.recipient, 0) + coinbase.amount
        self.balances = temp_balances
        self.nonces = temp_nonces
        self.total_issued += expected_subsidy
        self.total_work += block_work(expected_target)
        self._seen_tx_ids.update(seen_in_block)
        self._seen_tx_ids.add(coinbase.tx_id())

        # Process governance proposals & votes in this block
        for tx in block.transactions[1:]:
            if tx.tx_type == "propose":
                pid = tx.payload["proposal_id"]
                self.proposals[pid] = {
                    "proposal_id": pid,
                    "title": tx.payload.get("title", pid),
                    "proposer": tx.sender,
                    "param_key": tx.payload["param_key"],
                    "param_value": tx.payload["param_value"],
                    "start_height": block.height,
                    "end_height": block.height + int(tx.payload["voting_duration_blocks"]),
                    "snapshot_balances": dict(self.balances),
                    "snapshot_total_issued": self.total_issued,
                    "votes": {},  # voter_addr -> "yes"|"no"
                    "status": "ACTIVE",
                    "result": None,
                }
            elif tx.tx_type == "vote":
                pid = tx.payload["proposal_id"]
                self.proposals[pid]["votes"][tx.sender] = tx.payload["choice"]

        # Tally any proposals ending at this height using start_height balance snapshot
        for pid, prop in self.proposals.items():
            if prop["status"] == "ACTIVE" and block.height >= prop["end_height"]:
                yes_weight = 0
                no_weight = 0
                snap_balances = prop["snapshot_balances"]
                snap_supply = prop["snapshot_total_issued"]
                for voter, choice in prop["votes"].items():
                    weight = snap_balances.get(voter, 0)
                    if choice == "yes":
                        yes_weight += weight
                    else:
                        no_weight += weight
                participating = yes_weight + no_weight
                quorum_met = (
                    snap_supply > 0
                    and participating * 100 >= snap_supply * QUORUM_PCT
                )
                approval_met = (
                    participating > 0
                    and yes_weight * 100 >= participating * APPROVAL_PCT
                )
                if quorum_met and approval_met:
                    prop["status"] = "PASSED"
                    self.active_rules[prop["param_key"]] = prop["param_value"]
                else:
                    prop["status"] = "FAILED"
                prop["result"] = {
                    "tallied_at_height": block.height,
                    "snapshot_total_issued": snap_supply,
                    "participating_weight": participating,
                    "yes_weight": yes_weight,
                    "no_weight": no_weight,
                    "quorum_met": quorum_met,
                    "approval_met": approval_met,
                }

        self.blocks.append(block)
        return True, "OK"

    def mine_next_block(self, miner_address: str, mempool: List[Transaction]) -> Block:
        """Assemble valid mempool txs (within MAX_BLOCK_BYTES) and mine a new block."""
        next_height = self.height + 1
        temp_balances = dict(self.balances)
        temp_nonces = dict(self.nonces)
        included: List[Transaction] = []
        total_fees = 0
        approx_size = 512  # Header + coinbase overhead budget

        for tx in mempool:
            try:
                tx_size = len(json.dumps(tx.to_dict(), separators=(",", ":")).encode("utf-8"))
                if approx_size + tx_size + 256 > MAX_BLOCK_BYTES:
                    continue
                ok, _ = self.validate_tx_against_state(tx, temp_balances, temp_nonces)
            except (TypeError, ValueError, KeyError):
                ok = False
            if ok:
                included.append(tx)
                approx_size += tx_size + 2
                temp_balances[tx.sender] -= (tx.amount + tx.fee)
                if tx.tx_type == "transfer":
                    temp_balances[tx.recipient] = temp_balances.get(tx.recipient, 0) + tx.amount
                temp_nonces[tx.sender] = temp_nonces.get(tx.sender, 0) + 1
                total_fees += tx.fee

        subsidy = block_subsidy(next_height, self.total_issued)
        coinbase = Transaction(
            tx_type="coinbase",
            sender="COINBASE",
            recipient=miner_address,
            amount=subsidy + total_fees,
            fee=0,
            nonce=next_height,
            sig_version=0,
        )
        all_txs = [coinbase] + included
        merkle = compute_merkle_root([t.tx_id() for t in all_txs])

        target_hex = self.expected_target_hex(next_height)
        blk = Block(
            height=next_height,
            prev_hash=self.tip.block_hash,
            timestamp=max(int(time.time()), self.tip.timestamp + 1),
            merkle_root=merkle,
            target_hex=target_hex,
            nonce=0,
            miner=miner_address,
            transactions=all_txs,
        )
        target_int = int(target_hex, 16)
        seed_key = self.expected_pow_seed(next_height)
        while True:
            b_hash, p_hash = blk.compute_hashes(seed_key=seed_key)
            if int(p_hash, 16) <= target_int:
                blk.block_hash = b_hash
                blk.pow_hash = p_hash
                break
            blk.nonce += 1

        ok, reason = self.apply_block(blk)
        if not ok:
            raise RuntimeError(f"Mined invalid block: {reason}")
        return blk

    def verify_supply_invariant(self) -> Dict[str, Any]:
        """Audit all blocks from genesis to tip to verify total_issued <= MAX_SUPPLY."""
        replayed_issued = 0
        for blk in self.blocks[1:]:
            replayed_issued += block_subsidy(blk.height, replayed_issued)
        circulating_balances = sum(self.balances.values())
        return {
            "height": self.height,
            "total_issued_units": self.total_issued,
            "total_issued_coins": self.total_issued / COIN,
            "replayed_issued_units": replayed_issued,
            "sum_of_balances_units": circulating_balances,
            "max_supply_units": MAX_SUPPLY,
            "max_supply_coins": MAX_COINS,
            "within_cap": self.total_issued <= MAX_SUPPLY and circulating_balances <= MAX_SUPPLY,
        }
