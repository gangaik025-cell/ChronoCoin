"""Command-line wallet (with authenticated EtM encryption), governance, and explorer."""

import argparse
import getpass
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any, Dict

from .chain import COIN, Transaction, verify_theoretical_max_supply
from .crypto import (
    decrypt_private_key,
    encrypt_private_key,
    generate_keypair,
    is_valid_address,
    sign_message,
)


def _get(url: str) -> Dict[str, Any]:
    with urllib.request.urlopen(url, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _post(url: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read().decode("utf-8"))


def _prompt_passphrase(prompt_msg: str) -> str:
    """Prompt interactively by default; use env var only for non-TTY automation."""
    if sys.stdin.isatty():
        return getpass.getpass(prompt_msg)
    return os.environ.get("LOCALCHAIN_WALLET_PASS", "")


def _load_private_key(wallet: Dict[str, Any]) -> str:
    if wallet.get("encrypted"):
        pw = _prompt_passphrase("Wallet passphrase: ")
        if not pw:
            raise ValueError("Encrypted wallet requires interactive passphrase or LOCALCHAIN_WALLET_PASS")
        return decrypt_private_key(wallet["encrypted_payload"], pw)
    return wallet["private_key_pem"]


def main() -> None:
    parser = argparse.ArgumentParser(description="ChronoCoin Testnet CLI")
    parser.add_argument("--node", default="http://localhost:8001")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate a versioned wallet keypair")
    p_kg.add_argument("--version", type=int, default=1, help="1=ECDSA secp256k1, 2=ML-DSA-65 (FIPS 204)")
    p_kg.add_argument("--out", help="Optional path to save wallet JSON (chmod 0600)")
    p_kg.add_argument("--insecure-plaintext", action="store_true", help="Save unencrypted test key")

    p_mine = sub.add_parser("mine", help="Mine blocks on target node")
    p_mine.add_argument("--miner", required=True)
    p_mine.add_argument("--count", type=int, default=1)

    p_send = sub.add_parser("send", help="Send test coins")
    p_send.add_argument("--wallet", required=True)
    p_send.add_argument("--to", required=True)
    p_send.add_argument("--amount-coins", type=float, required=True)
    p_send.add_argument("--fee-units", type=int, default=100)

    p_prop = sub.add_parser("propose", help="Submit a test-only governance proposal")
    p_prop.add_argument("--wallet", required=True)
    p_prop.add_argument("--id", required=True)
    p_prop.add_argument("--title", required=True)
    p_prop.add_argument("--param", required=True, choices=["min_fee", "target_block_time_sec"])
    p_prop.add_argument("--value", type=int, required=True)
    p_prop.add_argument("--duration", type=int, default=3)
    p_prop.add_argument("--fee-units", type=int, default=100)

    p_vote = sub.add_parser("vote", help="Vote on an active proposal")
    p_vote.add_argument("--wallet", required=True)
    p_vote.add_argument("--id", required=True)
    p_vote.add_argument("--choice", required=True, choices=["yes", "no"])
    p_vote.add_argument("--fee-units", type=int, default=100)

    p_exp = sub.add_parser("explore", help="Inspect chain status, blocks, balances, or supply")
    p_exp.add_argument("--block", type=int)
    p_exp.add_argument("--balance")
    p_exp.add_argument("--proposals", action="store_true")
    p_exp.add_argument("--supply", action="store_true")

    args = parser.parse_args()

    if args.cmd == "keygen":
        kp = generate_keypair(args.version)
        out_obj: Dict[str, Any] = {
            "sig_version": kp["sig_version"],
            "algorithm": kp["algorithm"],
            "public_key_hex": kp["public_key_hex"],
            "address": kp["address"],
        }
        if args.out:
            if args.insecure_plaintext:
                out_obj["encrypted"] = False
                out_obj["private_key_pem"] = kp["private_key_pem"]
            else:
                pw = _prompt_passphrase("Set wallet passphrase: ")
                if not pw:
                    raise SystemExit("Passphrase required (or pass --insecure-plaintext for disposable test keys).")
                out_obj["encrypted"] = True
                out_obj["encrypted_payload"] = encrypt_private_key(kp["private_key_pem"], pw)
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(out_obj, f, indent=2)
            os.chmod(args.out, 0o600)
        print(json.dumps({"address": kp["address"], "sig_version": kp["sig_version"], "algorithm": kp["algorithm"], "encrypted": out_obj.get("encrypted", False)}, indent=2))

    elif args.cmd == "mine":
        res = _post(f"{args.node}/mine", {"miner": args.miner, "count": args.count})
        print(json.dumps({"mined_count": res.get("mined_count"), "heights": [b["height"] for b in res.get("blocks", [])], "error": res.get("error")}, indent=2))

    elif args.cmd in ("send", "propose", "vote"):
        with open(args.wallet, "r", encoding="utf-8") as f:
            w = json.load(f)
        priv_pem = _load_private_key(w)
        acct = _get(f"{args.node}/balance/{w['address']}")
        nonce = acct["nonce"]

        if args.cmd == "send":
            if not is_valid_address(args.to):
                raise SystemExit(f"Invalid or unspendable recipient address: {args.to}")
            tx = Transaction(
                tx_type="transfer",
                sender=w["address"],
                recipient=args.to,
                amount=int(round(args.amount_coins * COIN)),
                fee=args.fee_units,
                nonce=nonce,
                sig_version=w["sig_version"],
                public_key=w["public_key_hex"],
            )
        elif args.cmd == "propose":
            tx = Transaction(
                tx_type="propose",
                sender=w["address"],
                recipient="",
                amount=0,
                fee=args.fee_units,
                nonce=nonce,
                sig_version=w["sig_version"],
                public_key=w["public_key_hex"],
                payload={
                    "proposal_id": args.id,
                    "title": args.title,
                    "param_key": args.param,
                    "param_value": args.value,
                    "voting_duration_blocks": args.duration,
                },
            )
        else:
            tx = Transaction(
                tx_type="vote",
                sender=w["address"],
                recipient="",
                amount=0,
                fee=args.fee_units,
                nonce=nonce,
                sig_version=w["sig_version"],
                public_key=w["public_key_hex"],
                payload={"proposal_id": args.id, "choice": args.choice},
            )

        tx.signature = sign_message(w["sig_version"], priv_pem, tx.signing_bytes())
        res = _post(f"{args.node}/tx/broadcast", tx.to_dict())
        print(json.dumps(res, indent=2))

    elif args.cmd == "explore":
        if args.block is not None:
            print(json.dumps(_get(f"{args.node}/block/{args.block}"), indent=2))
        elif args.balance:
            print(json.dumps(_get(f"{args.node}/balance/{args.balance}"), indent=2))
        elif args.proposals:
            print(json.dumps(_get(f"{args.node}/proposals"), indent=2))
        elif args.supply:
            try:
                print(json.dumps(_get(f"{args.node}/supply"), indent=2))
            except urllib.error.URLError:
                print(json.dumps(verify_theoretical_max_supply(), indent=2))
        else:
            print(json.dumps(_get(f"{args.node}/status"), indent=2))


if __name__ == "__main__":
    main()
