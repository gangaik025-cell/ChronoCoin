"""End-to-end 3-node local testnet runner and verification script."""

import json
import os
import shutil
import tempfile
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

from localchain.chain import COIN, Transaction
from localchain.crypto import generate_keypair, sign_message
from localchain.node import NodeEngine, make_handler


def _get(url: str):
    with urllib.request.urlopen(url, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _post(url: str, payload):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    tmpdir = tempfile.mkdtemp(prefix="localchain_testnet_")
    ports = [8101, 8102, 8103]
    servers = []
    try:
        for port in ports:
            peers = [f"http://localhost:{p}" for p in ports if p != port]
            engine = NodeEngine(port=port, data_dir=tmpdir, peers=peers)
            srv = ThreadingHTTPServer(("localhost", port), make_handler(engine))
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            servers.append(srv)

        time.sleep(0.2)
        print("1. Started 3 local nodes on ports 8101, 8102, 8103")

        alice = generate_keypair(1)
        bob = generate_keypair(1)
        print(f"2. Generated wallets:\n   Alice: {alice['address']}\n   Bob:   {bob['address']}")

        # Mine 3 blocks on node 8101 (Alice) and 1 block on node 8102 (Bob)
        _post("http://localhost:8101/mine", {"miner": alice["address"], "count": 3})
        _post("http://localhost:8102/mine", {"miner": bob["address"], "count": 1})
        time.sleep(0.2)

        # Submit transfer Alice -> Bob on node 8101, then mine on node 8103
        acct_a = _get(f"http://localhost:8101/balance/{alice['address']}")
        tx = Transaction(
            tx_type="transfer",
            sender=alice["address"],
            recipient=bob["address"],
            amount=10 * COIN,
            fee=100,
            nonce=acct_a["nonce"],
            sig_version=1,
            public_key=alice["public_key_hex"],
        )
        tx.signature = sign_message(1, alice["private_key_pem"], tx.signing_bytes())
        _post("http://localhost:8101/tx/broadcast", tx.to_dict())
        _post("http://localhost:8103/mine", {"miner": alice["address"], "count": 1})
        time.sleep(0.2)

        # Governance test: failed proposal leaves active_rules unchanged
        acct_b = _get(f"http://localhost:8101/balance/{bob['address']}")
        prop = Transaction(
            tx_type="propose",
            sender=bob["address"],
            recipient="",
            amount=0,
            fee=100,
            nonce=acct_b["nonce"],
            sig_version=1,
            public_key=bob["public_key_hex"],
            payload={
                "proposal_id": "prop-fee-500",
                "title": "Raise min_fee to 500",
                "param_key": "min_fee",
                "param_value": 500,
                "voting_duration_blocks": 2,
            },
        )
        prop.signature = sign_message(1, bob["private_key_pem"], prop.signing_bytes())
        _post("http://localhost:8101/tx/broadcast", prop.to_dict())
        _post("http://localhost:8101/mine", {"miner": alice["address"], "count": 1})

        # Bob votes yes (50 coins), Alice votes no (200+ coins)
        acct_a = _get(f"http://localhost:8101/balance/{alice['address']}")
        acct_b = _get(f"http://localhost:8101/balance/{bob['address']}")
        v_b = Transaction(
            tx_type="vote",
            sender=bob["address"],
            recipient="",
            amount=0,
            fee=100,
            nonce=acct_b["nonce"],
            sig_version=1,
            public_key=bob["public_key_hex"],
            payload={"proposal_id": "prop-fee-500", "choice": "yes"},
        )
        v_b.signature = sign_message(1, bob["private_key_pem"], v_b.signing_bytes())
        v_a = Transaction(
            tx_type="vote",
            sender=alice["address"],
            recipient="",
            amount=0,
            fee=100,
            nonce=acct_a["nonce"],
            sig_version=1,
            public_key=alice["public_key_hex"],
            payload={"proposal_id": "prop-fee-500", "choice": "no"},
        )
        v_a.signature = sign_message(1, alice["private_key_pem"], v_a.signing_bytes())
        _post("http://localhost:8102/tx/broadcast", v_b.to_dict())
        _post("http://localhost:8102/tx/broadcast", v_a.to_dict())
        _post("http://localhost:8102/mine", {"miner": alice["address"], "count": 2})
        time.sleep(0.2)

        for p in ports:
            st = _get(f"http://localhost:{p}/status")
            print(f"   Node {p}: height={st['height']} tip={st['tip_hash'][:12]}... min_fee={st['active_rules']['min_fee']}")

        props = _get("http://localhost:8103/proposals")
        supply = _get("http://localhost:8103/supply")
        print("3. Proposal outcome:", json.dumps(props["prop-fee-500"]["status"]), "result:", json.dumps(props["prop-fee-500"]["result"]))
        print("4. Supply verification:", json.dumps({
            "height": supply["height"],
            "total_issued_coins": supply["total_issued_coins"],
            "max_supply_coins": supply["max_supply_coins"],
            "within_cap": supply["within_cap"],
            "schedule_strictly_under_cap": supply["theoretical_schedule"]["strictly_under_cap"],
        }, indent=2))
    finally:
        for srv in servers:
            srv.shutdown()
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
