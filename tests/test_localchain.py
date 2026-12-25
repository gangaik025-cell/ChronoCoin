"""Unit and integration tests for LocalChain testnet prototype."""

import unittest

from localchain.chain import (
    COIN,
    MAX_COINS,
    MAX_SUPPLY,
    ChainState,
    Transaction,
    block_subsidy,
    verify_theoretical_max_supply,
)
from localchain.crypto import (
    SIG_VERSION_ECDSA_SECP256K1,
    SIG_VERSION_ML_DSA_65_STUB,
    generate_keypair,
    sign_message,
    verify_signature,
)


class TestLocalChain(unittest.TestCase):
    def test_supply_cap_math_and_consensus(self):
        sched = verify_theoretical_max_supply()
        self.assertTrue(sched["strictly_under_cap"])
        self.assertEqual(sched["max_supply_coins"], 21_000_000)
        self.assertEqual(block_subsidy(0, MAX_SUPPLY), 0)
        self.assertEqual(block_subsidy(0, MAX_SUPPLY - 123), 123)

    def test_ecdsa_and_mldsa65_sign_verify(self):
        from localchain.crypto import SIG_VERSION_ML_DSA_65, get_crypto_backend_info

        backends = get_crypto_backend_info()
        self.assertEqual(backends["ecdsa_secp256k1_backend"], "coincurve-libsecp256k1")
        self.assertEqual(backends["ml_dsa_65_backend"], "liboqs-fips204")
        self.assertEqual(backends["pow_backend"], "randomx-native-light")

        kp = generate_keypair(SIG_VERSION_ECDSA_SECP256K1)
        msg = b"localchain-test-tx"
        sig = sign_message(SIG_VERSION_ECDSA_SECP256K1, kp["private_key_pem"], msg)
        ok, _ = verify_signature(SIG_VERSION_ECDSA_SECP256K1, kp["public_key_hex"], msg, sig)
        self.assertTrue(ok)

        ok_tamper, _ = verify_signature(
            SIG_VERSION_ECDSA_SECP256K1, kp["public_key_hex"], b"tampered", sig
        )
        self.assertFalse(ok_tamper)

        # Real NIST FIPS 204 ML-DSA-65 (sig_version=2)
        pqc = generate_keypair(SIG_VERSION_ML_DSA_65)
        self.assertEqual(len(bytes.fromhex(pqc["public_key_hex"])), 1952)
        pqc_sig = sign_message(SIG_VERSION_ML_DSA_65, pqc["private_key_pem"], msg)
        ok_pqc, reason_pqc = verify_signature(SIG_VERSION_ML_DSA_65, pqc["public_key_hex"], msg, pqc_sig)
        self.assertTrue(ok_pqc, reason_pqc)

        ok_pqc_tamper, _ = verify_signature(
            SIG_VERSION_ML_DSA_65, pqc["public_key_hex"], b"tampered", pqc_sig
        )
        self.assertFalse(ok_pqc_tamper)

        # Unknown signature version must still be rejected
        ok_unk, reason_unk = verify_signature(99, "00", msg, "00")
        self.assertFalse(ok_unk)
        self.assertIn("ERR_UNKNOWN_SIG_VERSION", reason_unk)

    def test_transfer_nonce_and_insufficient_balance(self):
        alice = generate_keypair(1)
        bob = generate_keypair(1)
        chain = ChainState()
        chain.mine_next_block(alice["address"], [])
        self.assertEqual(chain.balances[alice["address"]], 50 * COIN)

        tx = Transaction(
            tx_type="transfer",
            sender=alice["address"],
            recipient=bob["address"],
            amount=10 * COIN,
            fee=100,
            nonce=0,
            sig_version=1,
            public_key=alice["public_key_hex"],
        )
        tx.signature = sign_message(1, alice["private_key_pem"], tx.signing_bytes())
        chain.mine_next_block(alice["address"], [tx])
        self.assertEqual(chain.balances[bob["address"]], 10 * COIN)

        # Replay with same nonce=0 must fail
        ok, reason = chain.validate_tx_against_state(
            tx, dict(chain.balances), dict(chain.nonces)
        )
        self.assertFalse(ok)

    def test_governance_failed_proposal_keeps_rules_unchanged(self):
        alice = generate_keypair(1)
        bob = generate_keypair(1)
        chain = ChainState()
        # Mine 3 blocks to Alice (150 coins), 1 to Bob (50 coins) -> total 200 coins
        chain.mine_next_block(alice["address"], [])
        chain.mine_next_block(alice["address"], [])
        chain.mine_next_block(alice["address"], [])
        chain.mine_next_block(bob["address"], [])

        initial_fee = chain.active_rules["min_fee"]
        # Bob proposes changing min_fee to 500, voting duration 2 blocks
        prop_tx = Transaction(
            tx_type="propose",
            sender=bob["address"],
            recipient="",
            amount=0,
            fee=100,
            nonce=0,
            sig_version=1,
            public_key=bob["public_key_hex"],
            payload={
                "proposal_id": "prop-fail-1",
                "title": "Raise min fee to 500",
                "param_key": "min_fee",
                "param_value": 500,
                "voting_duration_blocks": 2,
            },
        )
        prop_tx.signature = sign_message(1, bob["private_key_pem"], prop_tx.signing_bytes())
        chain.mine_next_block(alice["address"], [prop_tx])

        # Bob votes YES (50 coins), Alice votes NO (200+ coins) -> fails approval!
        v_bob = Transaction(
            tx_type="vote",
            sender=bob["address"],
            recipient="",
            amount=0,
            fee=100,
            nonce=1,
            sig_version=1,
            public_key=bob["public_key_hex"],
            payload={"proposal_id": "prop-fail-1", "choice": "yes"},
        )
        v_bob.signature = sign_message(1, bob["private_key_pem"], v_bob.signing_bytes())

        v_alice = Transaction(
            tx_type="vote",
            sender=alice["address"],
            recipient="",
            amount=0,
            fee=100,
            nonce=0,
            sig_version=1,
            public_key=alice["public_key_hex"],
            payload={"proposal_id": "prop-fail-1", "choice": "no"},
        )
        v_alice.signature = sign_message(1, alice["private_key_pem"], v_alice.signing_bytes())

        chain.mine_next_block(alice["address"], [v_bob, v_alice])
        chain.mine_next_block(alice["address"], [])

        self.assertEqual(chain.proposals["prop-fail-1"]["status"], "FAILED")
        self.assertEqual(chain.active_rules["min_fee"], initial_fee)

    def test_governance_passing_proposal_updates_rules(self):
        alice = generate_keypair(1)
        chain = ChainState()
        chain.mine_next_block(alice["address"], [])

        prop_tx = Transaction(
            tx_type="propose",
            sender=alice["address"],
            recipient="",
            amount=0,
            fee=100,
            nonce=0,
            sig_version=1,
            public_key=alice["public_key_hex"],
            payload={
                "proposal_id": "prop-pass-1",
                "title": "Lower min fee to 50",
                "param_key": "min_fee",
                "param_value": 50,
                "voting_duration_blocks": 2,
            },
        )
        prop_tx.signature = sign_message(1, alice["private_key_pem"], prop_tx.signing_bytes())
        chain.mine_next_block(alice["address"], [prop_tx])

        v_alice = Transaction(
            tx_type="vote",
            sender=alice["address"],
            recipient="",
            amount=0,
            fee=100,
            nonce=1,
            sig_version=1,
            public_key=alice["public_key_hex"],
            payload={"proposal_id": "prop-pass-1", "choice": "yes"},
        )
        v_alice.signature = sign_message(1, alice["private_key_pem"], v_alice.signing_bytes())
        chain.mine_next_block(alice["address"], [v_alice])
        chain.mine_next_block(alice["address"], [])

        self.assertEqual(chain.proposals["prop-pass-1"]["status"], "PASSED")
        self.assertEqual(chain.active_rules["min_fee"], 50)

    def test_adversarial_all_f_target_rejected(self):
        import shutil
        import tempfile
        from localchain.chain import Block
        from localchain.node import NodeEngine

        alice = generate_keypair(1)
        miner_chain = ChainState()
        valid_blk = miner_chain.mine_next_block(alice["address"], [])

        # Adversarial attack: set target to all 'f's and recompute hashes
        forged = Block.from_dict(valid_blk.to_dict())
        forged.target_hex = "f" * 64
        forged.block_hash, forged.pow_hash = forged.compute_hashes()

        fresh_chain = ChainState()
        ok, reason = fresh_chain.apply_block(forged)
        self.assertFalse(ok)
        self.assertIn("ERR_BAD_TARGET", reason)
        self.assertEqual(fresh_chain.height, 0)

        # Also verify a fresh NodeEngine rejects the forged block
        tmp = tempfile.mkdtemp(prefix="lc_adv_")
        try:
            node = NodeEngine(port=9099, data_dir=tmp, peers=[])
            ok_node, reason_node = node.receive_block(forged.to_dict())
            self.assertFalse(ok_node)
            self.assertIn("ERR_BAD_TARGET", reason_node)
            self.assertEqual(node.state.height, 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

        # Even a non-consensus harder target must be rejected
        harder = Block.from_dict(valid_blk.to_dict())
        harder.target_hex = "00" + "f" * 62
        harder.block_hash, harder.pow_hash = harder.compute_hashes()
        ok_harder, reason_harder = fresh_chain.apply_block(harder)
        self.assertFalse(ok_harder)
        self.assertIn("ERR_BAD_TARGET", reason_harder)

    def test_vote_snapshot_prevents_post_vote_weight_shift(self):
        alice = generate_keypair(1)
        bob = generate_keypair(1)
        chain = ChainState()
        # Alice: 150 coins, Bob: 50 coins
        chain.mine_next_block(alice["address"], [])
        chain.mine_next_block(alice["address"], [])
        chain.mine_next_block(alice["address"], [])
        chain.mine_next_block(bob["address"], [])

        prop_tx = Transaction(
            tx_type="propose",
            sender=bob["address"],
            recipient="",
            amount=0,
            fee=100,
            nonce=0,
            sig_version=1,
            public_key=bob["public_key_hex"],
            payload={
                "proposal_id": "prop-snap-1",
                "title": "Raise min fee to 999",
                "param_key": "min_fee",
                "param_value": 999,
                "voting_duration_blocks": 2,
            },
        )
        prop_tx.signature = sign_message(1, bob["private_key_pem"], prop_tx.signing_bytes())
        chain.mine_next_block(alice["address"], [prop_tx])

        # Bob votes YES, Alice votes NO, AND Alice transfers 120 coins to Bob before tally
        v_bob = Transaction(
            tx_type="vote",
            sender=bob["address"],
            recipient="",
            amount=0,
            fee=100,
            nonce=1,
            sig_version=1,
            public_key=bob["public_key_hex"],
            payload={"proposal_id": "prop-snap-1", "choice": "yes"},
        )
        v_bob.signature = sign_message(1, bob["private_key_pem"], v_bob.signing_bytes())

        v_alice = Transaction(
            tx_type="vote",
            sender=alice["address"],
            recipient="",
            amount=0,
            fee=100,
            nonce=0,
            sig_version=1,
            public_key=alice["public_key_hex"],
            payload={"proposal_id": "prop-snap-1", "choice": "no"},
        )
        v_alice.signature = sign_message(1, alice["private_key_pem"], v_alice.signing_bytes())

        shift_tx = Transaction(
            tx_type="transfer",
            sender=alice["address"],
            recipient=bob["address"],
            amount=120 * COIN,
            fee=100,
            nonce=1,
            sig_version=1,
            public_key=alice["public_key_hex"],
        )
        shift_tx.signature = sign_message(1, alice["private_key_pem"], shift_tx.signing_bytes())

        chain.mine_next_block(alice["address"], [v_bob, v_alice, shift_tx])
        chain.mine_next_block(alice["address"], [])

        # Snapshot weight at proposal start (~50 YES vs ~200 NO) must hold, so proposal FAILS
        self.assertEqual(chain.proposals["prop-snap-1"]["status"], "FAILED")
        self.assertEqual(chain.active_rules["min_fee"], 100)

    def test_p256_key_rejected_by_sig_version_1(self):
        import os
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            priv = os.path.join(tmpdir, "p256_priv.pem")
            pub = os.path.join(tmpdir, "p256_pub.der")
            msg_path = os.path.join(tmpdir, "msg.bin")
            sig_path = os.path.join(tmpdir, "sig.bin")

            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", priv], check=True)
            subprocess.run(["openssl", "ec", "-in", priv, "-pubout", "-outform", "DER", "-out", pub], check=True, stderr=subprocess.DEVNULL)
            msg = b"cross-curve-test"
            with open(msg_path, "wb") as f:
                f.write(msg)
            subprocess.run(["openssl", "dgst", "-sha256", "-sign", priv, "-out", sig_path, msg_path], check=True)

            with open(pub, "rb") as f:
                pub_hex = f.read().hex()
            with open(sig_path, "rb") as f:
                sig_hex = f.read().hex()

        ok, reason = verify_signature(SIG_VERSION_ECDSA_SECP256K1, pub_hex, msg, sig_hex)
        self.assertFalse(ok)
        self.assertIn("ERR_INVALID_CURVE", reason)

    def test_negative_height_block_rejected_without_index_error(self):
        import shutil
        import tempfile
        from localchain.node import NodeEngine

        tmp = tempfile.mkdtemp(prefix="lc_neg_")
        try:
            node = NodeEngine(port=9100, data_dir=tmp, peers=[])
            bad_blk = node.state.tip.to_dict()
            bad_blk["height"] = -1
            ok, reason = node.receive_block(bad_blk)
            self.assertFalse(ok)
            self.assertEqual(reason, "ERR_NEGATIVE_HEIGHT")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_malformed_recipient_list_rejected_and_does_not_poison_mining(self):
        import shutil
        import tempfile
        from localchain.node import NodeEngine

        alice = generate_keypair(1)
        tmp = tempfile.mkdtemp(prefix="lc_poison_")
        try:
            node = NodeEngine(port=9101, data_dir=tmp, peers=[])
            node.mine(alice["address"], count=1)

            # Validly signed transfer whose recipient is a JSON list
            bad_tx = Transaction(
                tx_type="transfer",
                sender=alice["address"],
                recipient=["not", "an", "address"],  # type: ignore[arg-type]
                amount=1 * COIN,
                fee=100,
                nonce=0,
                sig_version=1,
                public_key=alice["public_key_hex"],
            )
            bad_tx.signature = sign_message(1, alice["private_key_pem"], bad_tx.signing_bytes())
            ok, reason = node.submit_tx(bad_tx.to_dict())
            self.assertFalse(ok)
            self.assertIn("ERR_MALFORMED_TX", reason)
            self.assertEqual(len(node.mempool), 0)

            # Invalid address string format is also rejected
            typo_tx = Transaction(
                tx_type="transfer",
                sender=alice["address"],
                recipient="not-a-valid-address",
                amount=1 * COIN,
                fee=100,
                nonce=0,
                sig_version=1,
                public_key=alice["public_key_hex"],
            )
            typo_tx.signature = sign_message(1, alice["private_key_pem"], typo_tx.signing_bytes())
            ok_typo, reason_typo = node.submit_tx(typo_tx.to_dict())
            self.assertFalse(ok_typo)
            self.assertEqual(reason_typo, "ERR_INVALID_RECIPIENT_ADDRESS")

            # Even if a malformed tx is injected directly into mempool, mining safely skips it
            node.mempool.append(bad_tx)
            mined = node.mine(alice["address"], count=1)
            self.assertEqual(len(mined), 1)
            self.assertEqual(node.state.height, 2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_multihop_gossip_linear_topology_A_B_C(self):
        import shutil
        import tempfile
        from localchain.node import NodeEngine

        tmp = tempfile.mkdtemp(prefix="lc_line_")
        try:
            a = NodeEngine(port=9201, data_dir=tmp, peers=["http://b"])
            b = NodeEngine(port=9202, data_dir=tmp, peers=["http://a", "http://c"])
            c = NodeEngine(port=9203, data_dir=tmp, peers=["http://b"])
            nodes_by_url = {"http://a": a, "http://b": b, "http://c": c}

            def wire_broadcast(node):
                def _local_broadcast(path, payload):
                    for peer_url in node.peers:
                        peer = nodes_by_url[peer_url]
                        if path == "/blocks":
                            peer.receive_block(payload)
                        elif path == "/tx":
                            peer.submit_tx(payload)
                node._broadcast = _local_broadcast

            for n in (a, b, c):
                wire_broadcast(n)

            alice = generate_keypair(1)
            bob = generate_keypair(1)
            # A mines a block -> must propagate A -> B -> C
            a.mine(alice["address"], count=1)
            self.assertEqual([a.state.height, b.state.height, c.state.height], [1, 1, 1])

            # Submit tx on A -> must propagate A -> B -> C mempools
            tx = Transaction(
                tx_type="transfer",
                sender=alice["address"],
                recipient=bob["address"],
                amount=5 * COIN,
                fee=100,
                nonce=0,
                sig_version=1,
                public_key=alice["public_key_hex"],
            )
            tx.signature = sign_message(1, alice["private_key_pem"], tx.signing_bytes())
            ok, _ = a.submit_tx(tx.to_dict())
            self.assertTrue(ok)
            self.assertEqual([len(a.mempool), len(b.mempool), len(c.mempool)], [1, 1, 1])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_malformed_block_null_target_rejected_cleanly(self):
        import shutil
        import tempfile
        from localchain.chain import Block
        from localchain.node import NodeEngine

        tmp = tempfile.mkdtemp(prefix="lc_null_")
        try:
            node = NodeEngine(port=9102, data_dir=tmp, peers=[])
            bad_blk = node.state.tip.to_dict()
            bad_blk["height"] = 1
            bad_blk["target_hex"] = None
            ok, reason = node.receive_block(bad_blk)
            self.assertFalse(ok)
            self.assertIn("ERR_MALFORMED_BLOCK", reason)

            # Direct ChainState.apply_block check with target_hex = None
            blk_obj = Block.from_dict(node.state.tip.to_dict())
            blk_obj.height = 1
            blk_obj.prev_hash = node.state.tip.block_hash
            blk_obj.timestamp = node.state.tip.timestamp + 1
            blk_obj.target_hex = None  # type: ignore[assignment]
            ok_cs, reason_cs = node.state.apply_block(blk_obj)
            self.assertFalse(ok_cs)
            self.assertEqual(reason_cs, "ERR_MALFORMED_TARGET_HEX")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_chain_id_domain_separation_rejects_foreign_chain_tx(self):
        alice = generate_keypair(1)
        bob = generate_keypair(1)
        chain = ChainState()
        chain.mine_next_block(alice["address"], [])

        foreign_tx = Transaction(
            tx_type="transfer",
            sender=alice["address"],
            recipient=bob["address"],
            amount=1 * COIN,
            fee=100,
            nonce=0,
            sig_version=1,
            public_key=alice["public_key_hex"],
            chain_id="other-chain-v9",
        )
        foreign_tx.signature = sign_message(1, alice["private_key_pem"], foreign_tx.signing_bytes())
        ok, reason = chain.validate_tx_against_state(
            foreign_tx, dict(chain.balances), dict(chain.nonces)
        )
        self.assertFalse(ok)
        self.assertIn("ERR_BAD_CHAIN_ID", reason)

    def test_ecdsa_low_s_canonicalization_rejects_high_s_malleability(self):
        from localchain.crypto import SECP256K1_N, _encode_der_ecdsa, _parse_der_ecdsa

        kp = generate_keypair(1)
        msg = b"low-s-test"
        sig_hex = sign_message(1, kp["private_key_pem"], msg)
        r, s = _parse_der_ecdsa(bytes.fromhex(sig_hex))
        high_s_hex = _encode_der_ecdsa(r, SECP256K1_N - s).hex()

        ok, reason = verify_signature(1, kp["public_key_hex"], msg, high_s_hex)
        self.assertFalse(ok)
        self.assertEqual(reason, "ERR_NON_CANONICAL_LOW_S")

    def test_address_checksum_catches_single_char_typo(self):
        from localchain.crypto import is_valid_address

        kp = generate_keypair(1)
        addr = kp["address"]
        self.assertTrue(is_valid_address(addr))
        flipped = addr[:-1] + ("0" if addr[-1] != "0" else "1")
        self.assertFalse(is_valid_address(flipped))

    def test_wallet_encryption_roundtrip(self):
        from localchain.crypto import decrypt_private_key, encrypt_private_key

        kp = generate_keypair(1)
        enc = encrypt_private_key(kp["private_key_pem"], "test-pass-123")
        dec = decrypt_private_key(enc, "test-pass-123")
        self.assertEqual(dec, kp["private_key_pem"])
        with self.assertRaises(ValueError):
            decrypt_private_key(enc, "wrong-pass")

    def test_difficulty_retargeting_and_timestamp_bounds(self):
        from localchain.chain import DEFAULT_TARGET_HEX, RETARGET_INTERVAL, Block

        alice = generate_keypair(1)
        chain = ChainState()
        for _ in range(RETARGET_INTERVAL + 1):
            chain.mine_next_block(alice["address"], [])

        # Blocks were mined 1s apart vs target 5s -> target at height 11 must tighten
        self.assertLess(
            int(chain.blocks[RETARGET_INTERVAL + 1].target_hex, 16),
            int(DEFAULT_TARGET_HEX, 16),
        )

        # Backdated timestamp <= median_time_past must be rejected
        bad_blk = Block.from_dict(chain.tip.to_dict())
        bad_blk.height = chain.height + 1
        bad_blk.prev_hash = chain.tip.block_hash
        bad_blk.timestamp = chain.median_time_past(chain.height)
        ok, reason = chain.apply_block(bad_blk)
        self.assertFalse(ok)
        self.assertIn("ERR_BAD_TIMESTAMP_MTP", reason)

        # Future-dated timestamp > now + MAX_FUTURE_DRIFT_SEC must be rejected
        import time
        future_blk = Block.from_dict(chain.tip.to_dict())
        future_blk.height = chain.height + 1
        future_blk.prev_hash = chain.tip.block_hash
        future_blk.timestamp = int(time.time()) + 10_000
        ok_f, reason_f = chain.apply_block(future_blk)
        self.assertFalse(ok_f)
        self.assertEqual(reason_f, "ERR_BAD_TIMESTAMP_FUTURE")

    def test_retarget_downward_on_slow_mining_and_boundaries(self):
        from localchain.chain import DEFAULT_TARGET_HEX, MAX_TARGET_HEX, RETARGET_INTERVAL

        alice = generate_keypair(1)
        chain = ChainState()
        # Epoch 1 (heights 1..10): fast mining (1s apart) -> height 11 tightens target
        for _ in range(RETARGET_INTERVAL + 1):
            chain.mine_next_block(alice["address"], [])
        tight_target = chain.blocks[11].target_hex
        self.assertLess(int(tight_target, 16), int(DEFAULT_TARGET_HEX, 16))
        # Within epoch (height 12), target stays equal to height 11
        self.assertEqual(chain.expected_target_hex(12), tight_target)

        # Simulate sudden miner loss in epoch 2: set block 20 timestamp 500s after block 10
        # without mutating PoW by checking expected_target_hex directly at boundary 21
        for h in range(12, 21):
            chain.mine_next_block(alice["address"], [])
        chain.blocks[20].timestamp = chain.blocks[11].timestamp + 500
        easier_target = chain.expected_target_hex(21)
        self.assertGreater(int(easier_target, 16), int(tight_target, 16))
        self.assertLessEqual(int(easier_target, 16), int(MAX_TARGET_HEX, 16))

    def test_mempool_pruned_on_conflicting_confirmed_tx(self):
        import shutil
        import tempfile
        from localchain.node import NodeEngine

        alice = generate_keypair(1)
        bob = generate_keypair(1)
        charlie = generate_keypair(1)
        tmp = tempfile.mkdtemp(prefix="lc_prune_")
        try:
            node_a = NodeEngine(port=9401, data_dir=tmp, peers=[])
            node_b = NodeEngine(port=9402, data_dir=tmp, peers=[])

            blk1 = node_a.mine(alice["address"], count=1)[0]
            ok_b, _ = node_b.receive_block(blk1)
            self.assertTrue(ok_b)

            # Submit conflicting nonce=0 tx to node_b's mempool
            tx_b = Transaction(
                tx_type="transfer",
                sender=alice["address"],
                recipient=bob["address"],
                amount=2 * COIN,
                fee=100,
                nonce=0,
                sig_version=1,
                public_key=alice["public_key_hex"],
            )
            tx_b.signature = sign_message(1, alice["private_key_pem"], tx_b.signing_bytes())
            ok_mem, _ = node_b.submit_tx(tx_b.to_dict())
            self.assertTrue(ok_mem)
            self.assertEqual(len(node_b.mempool), 1)

            # Meanwhile node_a confirms a different nonce=0 tx to Charlie
            tx_a = Transaction(
                tx_type="transfer",
                sender=alice["address"],
                recipient=charlie["address"],
                amount=3 * COIN,
                fee=100,
                nonce=0,
                sig_version=1,
                public_key=alice["public_key_hex"],
            )
            tx_a.signature = sign_message(1, alice["private_key_pem"], tx_a.signing_bytes())
            node_a.submit_tx(tx_a.to_dict())
            blk2 = node_a.mine(alice["address"], count=1)[0]

            # node_b receives blk2 -> must prune stale tx_b from mempool
            ok_blk2, _ = node_b.receive_block(blk2)
            self.assertTrue(ok_blk2)
            self.assertEqual(len(node_b.mempool), 0)

            # Alice's next nonce=1 tx is now accepted cleanly on node_b
            tx_next = Transaction(
                tx_type="transfer",
                sender=alice["address"],
                recipient=bob["address"],
                amount=1 * COIN,
                fee=100,
                nonce=1,
                sig_version=1,
                public_key=alice["public_key_hex"],
            )
            tx_next.signature = sign_message(1, alice["private_key_pem"], tx_next.signing_bytes())
            ok_next, _ = node_b.submit_tx(tx_next.to_dict())
            self.assertTrue(ok_next)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_wallet_etm_tamper_detection(self):
        import base64
        from localchain.crypto import decrypt_private_key, encrypt_private_key

        kp = generate_keypair(1)
        enc = encrypt_private_key(kp["private_key_pem"], "strong-pass-123")
        raw_ct = bytearray(base64.b64decode(enc["ciphertext_b64"]))
        raw_ct[0] ^= 0xFF
        enc["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")

        with self.assertRaises(ValueError) as ctx:
            decrypt_private_key(enc, "strong-pass-123")
        self.assertIn("ERR_WALLET_TAMPERED", str(ctx.exception))

    def test_unspendable_v99_checksummed_address_rejected(self):
        from localchain.crypto import derive_address, is_valid_address

        kp = generate_keypair(1)
        v99_addr = derive_address(99, kp["public_key_hex"])
        self.assertFalse(is_valid_address(v99_addr))

        chain = ChainState()
        chain.mine_next_block(kp["address"], [])
        tx = Transaction(
            tx_type="transfer",
            sender=kp["address"],
            recipient=v99_addr,
            amount=1 * COIN,
            fee=100,
            nonce=0,
            sig_version=1,
            public_key=kp["public_key_hex"],
        )
        tx.signature = sign_message(1, kp["private_key_pem"], tx.signing_bytes())
        ok, reason = chain.validate_tx_against_state(tx, dict(chain.balances), dict(chain.nonces))
        self.assertFalse(ok)
        self.assertEqual(reason, "ERR_INVALID_RECIPIENT_ADDRESS")

    def test_mldsa65_transfer_and_randomx_pow(self):
        from localchain.crypto import SIG_VERSION_ML_DSA_65, decrypt_private_key, encrypt_private_key

        alice_pqc = generate_keypair(SIG_VERSION_ML_DSA_65)
        bob_ecdsa = generate_keypair(SIG_VERSION_ECDSA_SECP256K1)

        # Verify EtM wallet encryption works for ML-DSA-65 private keys too
        enc = encrypt_private_key(alice_pqc["private_key_pem"], "pq-pass-123")
        self.assertEqual(decrypt_private_key(enc, "pq-pass-123"), alice_pqc["private_key_pem"])

        chain = ChainState()
        chain.mine_next_block(alice_pqc["address"], [])
        self.assertEqual(chain.balances[alice_pqc["address"]], 50 * COIN)

        tx = Transaction(
            tx_type="transfer",
            sender=alice_pqc["address"],
            recipient=bob_ecdsa["address"],
            amount=12 * COIN,
            fee=100,
            nonce=0,
            sig_version=SIG_VERSION_ML_DSA_65,
            public_key=alice_pqc["public_key_hex"],
        )
        tx.signature = sign_message(SIG_VERSION_ML_DSA_65, alice_pqc["private_key_pem"], tx.signing_bytes())
        chain.mine_next_block(alice_pqc["address"], [tx])
        self.assertEqual(chain.balances[bob_ecdsa["address"]], 12 * COIN)

    def test_oversized_block_rejected(self):
        from localchain.chain import MAX_BLOCK_BYTES, Block

        alice = generate_keypair(1)
        chain = ChainState()
        blk = chain.mine_next_block(alice["address"], [])
        # Build an oversized block > MAX_BLOCK_BYTES
        huge_blk = Block.from_dict(blk.to_dict())
        huge_blk.height = chain.height + 1
        huge_blk.prev_hash = chain.tip.block_hash
        huge_blk.timestamp = chain.tip.timestamp + 1
        huge_blk.transactions[0].payload = {"pad": "x" * (MAX_BLOCK_BYTES + 1024)}
        ok, reason = chain.apply_block(huge_blk)
        self.assertFalse(ok)
        self.assertIn("ERR_BLOCK_TOO_LARGE", reason)

    def test_sqlite_persistence_and_mine_limit(self):
        import shutil
        import tempfile
        from localchain.node import MAX_MINE_COUNT, NodeEngine

        alice = generate_keypair(1)
        tmp = tempfile.mkdtemp(prefix="lc_db_")
        try:
            n1 = NodeEngine(port=9301, data_dir=tmp, peers=[])
            n1.mine(alice["address"], count=2)
            self.assertEqual(n1.state.height, 2)

            # Reload from SQLite DB
            n2 = NodeEngine(port=9301, data_dir=tmp, peers=[])
            self.assertEqual(n2.state.height, 2)
            self.assertEqual(n2.state.balances[alice["address"]], 100 * COIN)

            with self.assertRaises(ValueError):
                n2.mine(alice["address"], count=MAX_MINE_COUNT + 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_fork_choice_reorgs_to_higher_work_and_persists(self):
        import shutil
        import tempfile
        from localchain.node import NodeEngine

        alice = generate_keypair(1)
        bob = generate_keypair(1)
        tmp = tempfile.mkdtemp(prefix="lc_reorg_")
        try:
            node = NodeEngine(port=9501, data_dir=tmp, peers=[])
            local_blocks = node.mine(alice["address"], count=2)
            local_tip = node.state.tip.block_hash

            # Build a competing branch from genesis with more accumulated work.
            remote_chain = ChainState()
            remote_blocks = [remote_chain.mine_next_block(bob["address"], []) for _ in range(3)]
            self.assertGreater(remote_chain.total_work, node.state.total_work)

            # The first competing block cannot directly extend our tip, so sync is
            # responsible for discovering and installing the higher-work branch.
            class FakePeer:
                def __init__(self):
                    self.requests = []

                def __call__(self, url, timeout=0):
                    self.requests.append(url)
                    if url.endswith("/status"):
                        from localchain.crypto import get_crypto_backend_info
                        payload = {"height": remote_chain.height, "total_work": remote_chain.total_work, "crypto_backends": get_crypto_backend_info()}
                    elif "/chain?" in url:
                        from urllib.parse import urlparse, parse_qs
                        q = parse_qs(urlparse(url).query)
                        start = int(q["from_height"][0])
                        limit = int(q["limit"][0])
                        payload = [b.to_dict() for b in remote_chain.blocks[start:start+limit]]
                    else:
                        raise AssertionError(f"unexpected URL: {url}")
                    class Response:
                        def __enter__(self): return self
                        def __exit__(self, *args): return False
                        def read(self, n=-1):
                            import json
                            data = json.dumps(payload).encode()
                            return data if n < 0 else data[:n]
                    return Response()

            import unittest.mock as mock
            fake_peer = FakePeer()
            node.peers = ["http://fake-peer"]
            with mock.patch("localchain.node.urllib.request.urlopen", side_effect=fake_peer):
                self.assertTrue(node.sync_from_peers())

            self.assertEqual(node.state.height, 3)
            self.assertEqual(node.state.tip.block_hash, remote_chain.tip.block_hash)
            self.assertNotEqual(node.state.tip.block_hash, local_tip)
            self.assertTrue(any("/chain?from_height=1" in u for u in fake_peer.requests))

            reopened = NodeEngine(port=9501, data_dir=tmp, peers=[])
            self.assertEqual(reopened.state.height, 3)
            self.assertEqual(reopened.state.tip.block_hash, remote_chain.tip.block_hash)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_paginated_sync_discards_malformed_or_truncated_peer_page(self):
        import json
        import shutil
        import tempfile
        import unittest.mock as mock
        from localchain.node import NodeEngine

        alice = generate_keypair(1)
        bob = generate_keypair(1)
        tmp = tempfile.mkdtemp(prefix="lc_bad_peer_")
        try:
            node = NodeEngine(port=9502, data_dir=tmp, peers=["http://bad-peer"])
            node.mine(alice["address"], count=1)
            before_hash = node.state.tip.block_hash
            peer_chain = ChainState()
            peer_blocks = [peer_chain.mine_next_block(bob["address"], []) for _ in range(3)]

            class Response:
                def __init__(self, body): self.body = body
                def __enter__(self): return self
                def __exit__(self, *args): return False
                def read(self, n=-1): return self.body if n < 0 else self.body[:n]

            def fake_urlopen(url, timeout=0):
                if url.endswith("/status"):
                    from localchain.crypto import get_crypto_backend_info
                    body = json.dumps({"height": 3, "total_work": peer_chain.total_work, "crypto_backends": get_crypto_backend_info()}).encode()
                    return Response(body)
                if "from_height=1" in url:
                    # Valid JSON but invalid block fields: should invalidate the candidate.
                    return Response(b'[{"height":1,"broken":true}]')
                raise AssertionError(f"unexpected URL: {url}")

            with mock.patch("localchain.node.urllib.request.urlopen", side_effect=fake_urlopen):
                self.assertFalse(node.sync_from_peers())
            self.assertEqual(node.state.height, 1)
            self.assertEqual(node.state.tip.block_hash, before_hash)

            def truncated_urlopen(url, timeout=0):
                if url.endswith("/status"):
                    from localchain.crypto import get_crypto_backend_info
                    body = json.dumps({"height": 3, "total_work": peer_chain.total_work, "crypto_backends": get_crypto_backend_info()}).encode()
                    return Response(body)
                return Response(b'[{"height":')

            with mock.patch("localchain.node.urllib.request.urlopen", side_effect=truncated_urlopen):
                self.assertFalse(node.sync_from_peers())
            self.assertEqual(node.state.height, 1)
            self.assertEqual(node.state.tip.block_hash, before_hash)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_sqlite_chain_replacement_rolls_back_on_mid_write_failure(self):
        import shutil
        import tempfile
        import unittest.mock as mock
        from localchain.node import NodeEngine

        alice = generate_keypair(1)
        bob = generate_keypair(1)
        tmp = tempfile.mkdtemp(prefix="lc_db_crash_")
        try:
            node = NodeEngine(port=9503, data_dir=tmp, peers=[])
            node.mine(alice["address"], count=2)
            old_tip = node.state.tip.block_hash
            replacement = ChainState()
            for _ in range(3):
                replacement.mine_next_block(bob["address"], [])
            real_connect = node._connect

            class FailingConnection:
                def __init__(self, conn): self.conn, self.inserts = conn, 0
                def __enter__(self): self.conn.__enter__(); return self
                def __exit__(self, *args): return self.conn.__exit__(*args)
                def execute(self, *args, **kwargs): return self.conn.execute(*args, **kwargs)
                def executemany(self, sql, seq):
                    rows = list(seq)
                    self.conn.execute("DELETE FROM blocks")
                    self.conn.execute("INSERT INTO blocks (height, block_json) VALUES (?, ?)", rows[0])
                    raise sqlite3.OperationalError("simulated crash during chain replacement")
                def commit(self): return self.conn.commit()

            import sqlite3
            with mock.patch.object(node, "_connect", side_effect=lambda: FailingConnection(real_connect())):
                with self.assertRaises(sqlite3.OperationalError):
                    node._replace_chain_db(replacement.blocks)

            # The SQLite context manager should roll back DELETE and partial INSERT.
            reopened = NodeEngine(port=9503, data_dir=tmp, peers=[])
            self.assertEqual(reopened.state.height, 2)
            self.assertEqual(reopened.state.tip.block_hash, old_tip)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_multi_block_reorg_and_sqlite_consistency(self):
        import io
        import json
        import shutil
        import tempfile
        import unittest.mock as mock
        from urllib.parse import parse_qs, urlparse
        from localchain.node import NodeEngine

        alice = generate_keypair(1)
        bob = generate_keypair(1)
        charlie = generate_keypair(1)
        tmp = tempfile.mkdtemp(prefix="lc_reorg_")
        try:
            node_a = NodeEngine(port=9501, data_dir=tmp, peers=[])
            node_b = NodeEngine(port=9502, data_dir=tmp, peers=[])

            # Common ancestor block 1
            blk1 = node_a.mine(alice["address"], count=1)[0]
            ok_b, _ = node_b.receive_block(blk1)
            self.assertTrue(ok_b)

            # Fork A: 2 more blocks (heights 2..3) with Alice -> Bob
            tx_a = Transaction(
                tx_type="transfer",
                sender=alice["address"],
                recipient=bob["address"],
                amount=10 * COIN,
                fee=100,
                nonce=0,
                sig_version=1,
                public_key=alice["public_key_hex"],
            )
            tx_a.signature = sign_message(1, alice["private_key_pem"], tx_a.signing_bytes())
            node_a.submit_tx(tx_a.to_dict())
            node_a.mine(alice["address"], count=2)
            self.assertEqual(node_a.state.height, 3)

            # Fork B: 4 more blocks (heights 2..5) with Alice -> Charlie (heavier chain)
            tx_b = Transaction(
                tx_type="transfer",
                sender=alice["address"],
                recipient=charlie["address"],
                amount=15 * COIN,
                fee=100,
                nonce=0,
                sig_version=1,
                public_key=alice["public_key_hex"],
            )
            tx_b.signature = sign_message(1, alice["private_key_pem"], tx_b.signing_bytes())
            node_b.submit_tx(tx_b.to_dict())
            node_b.mine(alice["address"], count=4)
            self.assertEqual(node_b.state.height, 5)

            # Wire node_a -> node_b via simulated paginated HTTP urlopen
            node_a.peers = ["http://peer-b"]

            def fake_urlopen(url, timeout=5):
                parsed = urlparse(url)
                if parsed.path == "/status":
                    from localchain.crypto import get_crypto_backend_info
                    payload = {
                        "height": node_b.state.height,
                        "total_work": node_b.state.total_work,
                        "crypto_backends": get_crypto_backend_info(),
                    }
                elif parsed.path == "/chain":
                    qs = parse_qs(parsed.query)
                    fh = int(qs.get("from_height", ["0"])[0])
                    lim = int(qs.get("limit", ["50"])[0])
                    payload = [b.to_dict() for b in node_b.state.blocks[fh : fh + lim]]
                else:
                    raise ValueError(f"Unexpected URL: {url}")
                resp = mock.MagicMock()
                resp.read.return_value = json.dumps(payload).encode("utf-8")
                resp.__enter__.return_value = resp
                resp.__exit__.return_value = False
                return resp

            with mock.patch("localchain.node.urllib.request.urlopen", side_effect=fake_urlopen):
                synced = node_a.sync_from_peers()

            self.assertTrue(synced)
            self.assertEqual(node_a.state.height, 5)
            self.assertEqual(node_a.state.tip.block_hash, node_b.state.tip.block_hash)
            # Reverted tx_a (Bob has 0) and applied tx_b (Charlie has 15 coins)
            self.assertEqual(node_a.state.balances.get(bob["address"], 0), 0)
            self.assertEqual(node_a.state.balances.get(charlie["address"], 0), 15 * COIN)

            # Verify SQLite DB persisted the reorg cleanly on reload
            reloaded = NodeEngine(port=9501, data_dir=tmp, peers=[])
            self.assertEqual(reloaded.state.height, 5)
            self.assertEqual(reloaded.state.tip.block_hash, node_b.state.tip.block_hash)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_hostile_peer_paginated_sync_resilience(self):
        import json
        import shutil
        import tempfile
        import unittest.mock as mock
        from localchain.node import NodeEngine

        alice = generate_keypair(1)
        tmp = tempfile.mkdtemp(prefix="lc_hostile_")
        try:
            node = NodeEngine(port=9503, data_dir=tmp, peers=["http://hostile"])
            node.mine(alice["address"], count=1)
            orig_tip = node.state.tip.block_hash

            # Case 1: Truncated / empty page
            def hostile_empty(url, timeout=5):
                resp = mock.MagicMock()
                if "/status" in url:
                    from localchain.crypto import get_crypto_backend_info
                    resp.read.return_value = json.dumps({"height": 5, "total_work": 10**80, "crypto_backends": get_crypto_backend_info()}).encode("utf-8")
                else:
                    resp.read.return_value = b"[]"
                resp.__enter__.return_value = resp
                resp.__exit__.return_value = False
                return resp

            with mock.patch("localchain.node.urllib.request.urlopen", side_effect=hostile_empty):
                self.assertFalse(node.sync_from_peers())
            self.assertEqual(node.state.tip.block_hash, orig_tip)

            # Case 2: Invalid JSON / garbage bytes
            def hostile_garbage(url, timeout=5):
                resp = mock.MagicMock()
                if "/status" in url:
                    from localchain.crypto import get_crypto_backend_info
                    resp.read.return_value = json.dumps({"height": 5, "total_work": 10**80, "crypto_backends": get_crypto_backend_info()}).encode("utf-8")
                else:
                    resp.read.return_value = b"{corrupt-json"
                resp.__enter__.return_value = resp
                resp.__exit__.return_value = False
                return resp

            with mock.patch("localchain.node.urllib.request.urlopen", side_effect=hostile_garbage):
                self.assertFalse(node.sync_from_peers())
            self.assertEqual(node.state.tip.block_hash, orig_tip)

            # Case 3: Forged block in page (bad prev_hash)
            bad_blk = node.state.tip.to_dict()
            bad_blk["height"] = 1
            bad_blk["prev_hash"] = "f" * 64

            def hostile_forged(url, timeout=5):
                resp = mock.MagicMock()
                if "/status" in url:
                    from localchain.crypto import get_crypto_backend_info
                    resp.read.return_value = json.dumps({"height": 1, "total_work": 10**80, "crypto_backends": get_crypto_backend_info()}).encode("utf-8")
                else:
                    resp.read.return_value = json.dumps([bad_blk]).encode("utf-8")
                resp.__enter__.return_value = resp
                resp.__exit__.return_value = False
                return resp

            with mock.patch("localchain.node.urllib.request.urlopen", side_effect=hostile_forged):
                self.assertFalse(node.sync_from_peers())
            self.assertEqual(node.state.tip.block_hash, orig_tip)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_sqlite_crash_recovery(self):
        import os
        import shutil
        import sqlite3
        import tempfile
        from localchain.node import NodeEngine

        alice = generate_keypair(1)
        tmp = tempfile.mkdtemp(prefix="lc_crash_")
        try:
            n1 = NodeEngine(port=9504, data_dir=tmp, peers=[])
            n1.mine(alice["address"], count=3)
            tip_hash = n1.state.tip.block_hash

            # Reload cleanly under WAL mode
            n2 = NodeEngine(port=9504, data_dir=tmp, peers=[])
            self.assertEqual(n2.state.height, 3)
            self.assertEqual(n2.state.tip.block_hash, tip_hash)

            # Corrupt a stored block in SQLite and confirm reload fails loudly
            db_path = os.path.join(tmp, "chain_9504.db")
            with sqlite3.connect(db_path) as conn:
                conn.execute(
                    "UPDATE blocks SET block_json = ? WHERE height = 2",
                    ('{"height":2,"prev_hash":"0","timestamp":1,"merkle_root":"0","target_hex":"0","nonce":0,"miner":"x","transactions":[]}',),
                )
                conn.commit()
            with self.assertRaises(RuntimeError):
                NodeEngine(port=9504, data_dir=tmp, peers=[])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_p2p_and_mine_auth_tokens(self):
        import json
        import shutil
        import tempfile
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer
        from localchain.node import NodeEngine, make_handler

        alice = generate_keypair(1)
        tmp = tempfile.mkdtemp(prefix="lc_auth_")
        try:
            engine = NodeEngine(
                port=0,
                data_dir=tmp,
                peers=[],
                p2p_token="secret-p2p-token",
                mine_token="secret-mine-token",
                rate_limit_per_min=0,
            )
            server = ThreadingHTTPServer(("localhost", 0), make_handler(engine))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                req = urllib.request.Request(
                    f"http://localhost:{port}/mine",
                    data=json.dumps({"miner": alice["address"], "count": 1}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 401)

                req_ok = urllib.request.Request(
                    f"http://localhost:{port}/mine",
                    data=json.dumps({"miner": alice["address"], "count": 1}).encode(),
                    headers={
                        "Content-Type": "application/json",
                        "X-LocalChain-Mine-Token": "secret-mine-token",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req_ok, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)

                req_tx = urllib.request.Request(
                    f"http://localhost:{port}/tx",
                    data=json.dumps({}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_tx:
                    urllib.request.urlopen(req_tx, timeout=5)
                self.assertEqual(ctx_tx.exception.code, 401)
            finally:
                server.shutdown()
                server.server_close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_tls_https_node_communication(self):
        import json
        import os
        import shutil
        import ssl
        import tempfile
        import threading
        import urllib.request
        from http.server import ThreadingHTTPServer
        from localchain.node import NodeEngine, make_handler
        from scripts.gen_testnet_certs import generate_ca, generate_node_cert

        tmp = tempfile.mkdtemp(prefix="lc_tls_")
        try:
            cert_dir = os.path.join(tmp, "certs")
            generate_ca(cert_dir)
            generate_node_cert(cert_dir, "node1", "DNS:localhost", cert_dir)

            engine = NodeEngine(
                port=0,
                data_dir=tmp,
                peers=[],
                tls_ca=os.path.join(cert_dir, "ca.crt"),
                rate_limit_per_min=0,
            )
            server = ThreadingHTTPServer(("localhost", 0), make_handler(engine))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(
                certfile=os.path.join(cert_dir, "node1.crt"),
                keyfile=os.path.join(cert_dir, "node1.key"),
            )
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                client_ctx = ssl.create_default_context(cafile=os.path.join(cert_dir, "ca.crt"))
                with urllib.request.urlopen(f"https://localhost:{port}/status", timeout=5, context=client_ctx) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["height"], 0)
                self.assertEqual(data["crypto_backends"]["pow_backend"], "randomx-native-light")
            finally:
                server.shutdown()
                server.server_close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_rate_limiter_returns_429(self):
        import shutil
        import tempfile
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer
        from localchain.node import NodeEngine, make_handler

        tmp = tempfile.mkdtemp(prefix="lc_rate_")
        try:
            engine = NodeEngine(port=0, data_dir=tmp, peers=[], rate_limit_per_min=3)
            server = ThreadingHTTPServer(("localhost", 0), make_handler(engine))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                for _ in range(3):
                    with urllib.request.urlopen(f"http://localhost:{port}/status", timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://localhost:{port}/status", timeout=5)
                self.assertEqual(ctx.exception.code, 429)
            finally:
                server.shutdown()
                server.server_close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_sync_rejects_missing_or_mismatched_crypto_backends(self):
        import json
        import shutil
        import tempfile
        import unittest.mock as mock
        from localchain.crypto import get_crypto_backend_info
        from localchain.node import NodeEngine

        tmp = tempfile.mkdtemp(prefix="lc_backend_guard_")
        try:
            node = NodeEngine(port=9510, data_dir=tmp, peers=["http://peer"])
            local_backends = get_crypto_backend_info()
            chain_requested = False

            bad_statuses = [
                {"height": 5, "total_work": 10**80},  # missing crypto_backends entirely
                {"height": 5, "total_work": 10**80, "crypto_backends": {"pow_backend": local_backends["pow_backend"]}},  # missing ml_dsa_65_backend
                {"height": 5, "total_work": 10**80, "crypto_backends": {"ml_dsa_65_backend": local_backends["ml_dsa_65_backend"]}},  # missing pow_backend
                {"height": 5, "total_work": 10**80, "crypto_backends": {"pow_backend": "blake2b-1mib-fallback", "ml_dsa_65_backend": local_backends["ml_dsa_65_backend"]}},  # mismatched pow
                {"height": 5, "total_work": 10**80, "crypto_backends": {"pow_backend": local_backends["pow_backend"], "ml_dsa_65_backend": "uninstalled-stub"}},  # mismatched ML-DSA
            ]

            for status_payload in bad_statuses:
                def fake_urlopen(url, timeout=0, _payload=status_payload):
                    nonlocal chain_requested
                    if "/chain" in url:
                        chain_requested = True
                        raise AssertionError("/chain must not be requested from incompatible peer")
                    resp = mock.MagicMock()
                    resp.read.return_value = json.dumps(_payload).encode("utf-8")
                    resp.__enter__.return_value = resp
                    resp.__exit__.return_value = False
                    return resp

                with mock.patch("localchain.node.urllib.request.urlopen", side_effect=fake_urlopen):
                    self.assertFalse(node.sync_from_peers())
                self.assertFalse(chain_requested)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_native_library_path_resolution(self):
        import os
        import shutil
        import tempfile
        from localchain.crypto import _resolve_native_lib

        tmp = tempfile.mkdtemp(prefix="lc_nativeres_")
        try:
            for fname in ("liboqs.dylib", "librandomx.so", "oqs.dll", "randomx.dll"):
                with open(os.path.join(tmp, fname), "wb") as f:
                    f.write(b"")
            self.assertEqual(_resolve_native_lib("oqs", "darwin", tmp), os.path.join(tmp, "liboqs.dylib"))
            self.assertEqual(_resolve_native_lib("randomx", "linux", tmp), os.path.join(tmp, "librandomx.so"))
            self.assertEqual(_resolve_native_lib("oqs", "win32", tmp), os.path.join(tmp, "oqs.dll"))
            self.assertEqual(_resolve_native_lib("randomx", "win32", tmp), os.path.join(tmp, "randomx.dll"))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


    def test_randomx_epoch_seed_rotation(self):
        from localchain.chain import TESTNET_RANDOMX_SEED_INTERVAL, ChainState
        from localchain.crypto import (
            DEFAULT_RANDOMX_SEED_KEY,
            get_crypto_backend_info,
            randomx_pow_hash,
        )

        self.assertEqual(get_crypto_backend_info()["randomx_seed_mode"], "epoch-rotated")

        h1 = randomx_pow_hash(b"header-bytes", seed_key=b"epoch-seed-a")
        h2 = randomx_pow_hash(b"header-bytes", seed_key=b"epoch-seed-b")
        h1_again = randomx_pow_hash(b"header-bytes", seed_key=b"epoch-seed-a")
        self.assertNotEqual(h1, h2)
        self.assertEqual(h1, h1_again)

        alice = generate_keypair(1)
        chain = ChainState()
        self.assertEqual(chain.expected_pow_seed(0), DEFAULT_RANDOMX_SEED_KEY)
        self.assertEqual(
            chain.expected_pow_seed(TESTNET_RANDOMX_SEED_INTERVAL - 1),
            DEFAULT_RANDOMX_SEED_KEY,
        )
        # Mine up to the end of epoch 0
        for _ in range(TESTNET_RANDOMX_SEED_INTERVAL - 1):
            chain.mine_next_block(alice["address"], [])
        epoch0_last_hash = chain.blocks[TESTNET_RANDOMX_SEED_INTERVAL - 1].block_hash.encode("ascii")
        self.assertEqual(chain.expected_pow_seed(TESTNET_RANDOMX_SEED_INTERVAL), epoch0_last_hash)
        self.assertEqual(chain.expected_pow_seed(TESTNET_RANDOMX_SEED_INTERVAL + 1), epoch0_last_hash)
        # Mine the first block of epoch 1 and verify consensus accepts it
        blk = chain.mine_next_block(alice["address"], [])
        self.assertEqual(blk.height, TESTNET_RANDOMX_SEED_INTERVAL)

    def test_cli_https_and_auth_tokens(self):
        import os
        import shutil
        import ssl
        import tempfile
        import threading
        from http.server import ThreadingHTTPServer
        from localchain.cli import _get, _post
        from localchain.node import NodeEngine, make_handler
        from scripts.gen_testnet_certs import generate_ca, generate_node_cert

        alice = generate_keypair(1)
        tmp = tempfile.mkdtemp(prefix="lc_cli_tls_")
        try:
            cert_dir = os.path.join(tmp, "certs")
            generate_ca(cert_dir)
            generate_node_cert(cert_dir, "node1", "DNS:localhost", cert_dir)
            ca_crt = os.path.join(cert_dir, "ca.crt")

            engine = NodeEngine(
                port=0,
                data_dir=tmp,
                peers=[],
                p2p_token="cli-p2p-secret",
                mine_token="cli-mine-secret",
                tls_ca=ca_crt,
                rate_limit_per_min=0,
            )
            server = ThreadingHTTPServer(("localhost", 0), make_handler(engine))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(
                certfile=os.path.join(cert_dir, "node1.crt"),
                keyfile=os.path.join(cert_dir, "node1.key"),
            )
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                status = _get(f"https://localhost:{port}/status", tls_ca=ca_crt)
                self.assertEqual(status["height"], 0)
                self.assertEqual(status["crypto_backends"]["randomx_seed_mode"], "epoch-rotated")

                unauth = _post(
                    f"https://localhost:{port}/mine",
                    {"miner": alice["address"], "count": 1},
                    tls_ca=ca_crt,
                )
                self.assertIn("Unauthorized", unauth.get("error", ""))

                ok_mine = _post(
                    f"https://localhost:{port}/mine",
                    {"miner": alice["address"], "count": 1},
                    tls_ca=ca_crt,
                    headers={"X-LocalChain-Mine-Token": "cli-mine-secret"},
                )
                self.assertEqual(ok_mine.get("mined_count"), 1)
            finally:
                server.shutdown()
                server.server_close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


    def test_peer_discovery_and_validation_caps(self):
        import json
        import shutil
        import tempfile
        import unittest.mock as mock
        from localchain.crypto import get_crypto_backend_info
        from localchain.node import NodeEngine

        tmp = tempfile.mkdtemp(prefix="lc_peer_disc_")
        try:
            node = NodeEngine(
                port=9520,
                data_dir=tmp,
                peers=["https://peer-a:8001/"],
                self_url="https://self-node:8001",
                max_peers=3,
            )
            self.assertEqual(node.get_peers(), ["https://peer-a:8001"])
            self.assertFalse(node.add_peer("ftp://bad-scheme:8001"))
            self.assertFalse(node.add_peer("not-a-url"))
            self.assertFalse(node.add_peer("https://self-node:8001/"))
            self.assertFalse(node.add_peer("https://peer-a:8001"))

            def fake_urlopen(url, timeout=0):
                resp = mock.MagicMock()
                if url.endswith("/status"):
                    payload = {
                        "height": 0,
                        "total_work": 64,
                        "crypto_backends": get_crypto_backend_info(),
                    }
                elif url.endswith("/peers"):
                    payload = {
                        "peers": [
                            "https://self-node:8001",
                            "https://peer-b:8001/",
                            "javascript:alert(1)",
                            "https://peer-c:8001",
                            "https://peer-overflow:8001",
                        ]
                    }
                else:
                    raise AssertionError(f"unexpected URL: {url}")
                resp.read.return_value = json.dumps(payload).encode("utf-8")
                resp.__enter__.return_value = resp
                resp.__exit__.return_value = False
                return resp

            with mock.patch("localchain.node.urllib.request.urlopen", side_effect=fake_urlopen):
                node.sync_from_peers()

            # Capped at max_peers=3, excluding self, duplicates, and invalid schemes
            self.assertEqual(
                node.get_peers(),
                ["https://peer-a:8001", "https://peer-b:8001", "https://peer-c:8001"],
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_background_auto_sync_loop_stops_cleanly(self):
        import shutil
        import tempfile
        import threading
        import unittest.mock as mock
        from localchain.node import NodeEngine

        tmp = tempfile.mkdtemp(prefix="lc_autosync_")
        try:
            node = NodeEngine(port=9521, data_dir=tmp, peers=[])
            called = threading.Event()
            with mock.patch.object(node, "sync_from_peers", side_effect=lambda: called.set() or False):
                node.start_background_sync(interval_sec=0.05)
                self.assertTrue(called.wait(timeout=1.5), "background sync did not trigger")
                node.stop_background_sync(timeout=1.5)
                self.assertIsNone(node._sync_thread)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


    def test_wire_roundtrip_and_strict_bounds(self):
        from localchain.chain import CHAIN_ID, DEFAULT_TARGET_HEX
        from localchain.wire import (
            decode_frame_v1,
            decode_header_v1,
            decode_tx_v1,
            encode_frame_v1,
            encode_header_v1,
            encode_tx_v1,
        )

        hb = encode_header_v1(
            version=1,
            height=42,
            prev_hash="11" * 32,
            timestamp=1700001234,
            merkle_root="22" * 32,
            target_hex=DEFAULT_TARGET_HEX,
            nonce=999,
            miner="GENESIS",
        )
        hdr = decode_header_v1(hb)
        self.assertEqual(hdr["height"], 42)
        self.assertEqual(hdr["nonce"], 999)
        self.assertEqual(hdr["miner"], "GENESIS")
        with self.assertRaises(ValueError):
            decode_header_v1(hb + b"\x00")
        with self.assertRaises(ValueError):
            decode_header_v1(hb[:-1])

        tb = encode_tx_v1(
            chain_id=CHAIN_ID,
            tx_type="transfer",
            sender="lc1v1_" + "aa" * 24,
            recipient="lc1v2_" + "bb" * 24,
            amount=500_000_000,
            fee=100,
            nonce=3,
            sig_version=2,
            public_key_hex="cc" * 64,
            signature_hex="dd" * 64,
            payload_bytes=b"memo",
        )
        tx = decode_tx_v1(tb)
        self.assertEqual(tx["tx_type"], "transfer")
        self.assertEqual(tx["sig_version"], 2)
        self.assertEqual(tx["amount"], 500_000_000)
        self.assertEqual(tx["payload_bytes"], b"memo")
        with self.assertRaises(ValueError):
            decode_tx_v1(tb + b"\x01")
        with self.assertRaises(ValueError):
            decode_tx_v1(tb[:-2])

        fb = encode_frame_v1(0x02, tb)
        msg_type, payload = decode_frame_v1(fb)
        self.assertEqual(msg_type, 0x02)
        self.assertEqual(payload, tb)
        with self.assertRaises(ValueError):
            decode_frame_v1(b"XXXX" + fb[4:])
        with self.assertRaises(ValueError):
            decode_frame_v1(fb + b"\x00")

    def test_negative_and_crypto_vectors_parity(self):
        import json
        import os
        from localchain.crypto import (
            SIG_VERSION_ECDSA_SECP256K1,
            SIG_VERSION_ML_DSA_65,
            randomx_pow_hash,
            verify_signature,
        )
        from localchain.wire import decode_frame_v1, decode_header_v1, decode_tx_v1

        vec_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "vectors",
            "negative_and_crypto_vectors.json",
        )
        with open(vec_path, "r", encoding="utf-8") as f:
            v = json.load(f)

        for name, hx in v["bad_frames"].items():
            with self.assertRaises(ValueError, msg=f"bad_frames.{name}"):
                decode_frame_v1(bytes.fromhex(hx))
        for name, hx in v["bad_headers"].items():
            with self.assertRaises(ValueError, msg=f"bad_headers.{name}"):
                decode_header_v1(bytes.fromhex(hx))
        for name, hx in v["bad_txs"].items():
            with self.assertRaises(ValueError, msg=f"bad_txs.{name}"):
                decode_tx_v1(bytes.fromhex(hx))

        rxv = v["randomx_epoch_vectors"]
        hdr = bytes.fromhex(rxv["header_hex"])
        self.assertEqual(
            randomx_pow_hash(hdr, rxv["epoch0_seed_ascii"].encode("ascii")).hex(),
            rxv["epoch0_hash_hex"],
        )
        self.assertEqual(
            randomx_pow_hash(hdr, rxv["epoch1_seed_ascii"].encode("ascii")).hex(),
            rxv["epoch1_hash_hex"],
        )

        ec = v["ecdsa_vectors"]
        msg = ec["message_utf8"].encode("utf-8")
        tampered = ec["tampered_message_utf8"].encode("utf-8")
        self.assertTrue(verify_signature(SIG_VERSION_ECDSA_SECP256K1, ec["public_key_spki_hex"], msg, ec["valid_low_s_der_hex"])[0])
        self.assertFalse(verify_signature(SIG_VERSION_ECDSA_SECP256K1, ec["public_key_spki_hex"], msg, ec["invalid_high_s_der_hex"])[0])
        self.assertFalse(verify_signature(SIG_VERSION_ECDSA_SECP256K1, ec["public_key_spki_hex"], tampered, ec["valid_low_s_der_hex"])[0])

        pq = v["mldsa65_vectors"]
        self.assertTrue(verify_signature(SIG_VERSION_ML_DSA_65, pq["public_key_hex"], msg, pq["valid_signature_hex"])[0])
        self.assertFalse(verify_signature(SIG_VERSION_ML_DSA_65, pq["public_key_hex"], msg, pq["flipped_bit_signature_hex"])[0])
        self.assertFalse(verify_signature(SIG_VERSION_ML_DSA_65, pq["public_key_hex"], tampered, pq["valid_signature_hex"])[0])


if __name__ == "__main__":
    unittest.main()
