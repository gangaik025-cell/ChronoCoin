"""HTTP/HTTPS JSON node with SQLite WAL storage, mempool pruning, paginated sync, auth, and rate limiting."""

import argparse
from collections import defaultdict, deque
import hmac
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlparse
from typing import Any, Deque, Dict, List, Optional, Tuple

from .chain import Block, CHAIN_ID, COIN, ChainState, Transaction, verify_theoretical_max_supply
from .crypto import get_crypto_backend_info

MAX_HTTP_BODY_BYTES = 1_048_576  # 1 MiB request cap
MAX_MINE_COUNT = 20              # Cap blocks mined per HTTP request
SYNC_PAGE_SIZE = 50              # Paginated chain sync page size
MAX_SYNC_PAGE_SIZE = 100
DEFAULT_RATE_LIMIT_PER_MIN = 120
DEFAULT_SYNC_INTERVAL_SEC = 10.0
MAX_PEERS = 32

logger = logging.getLogger("localchain.node")


class NodeEngine:
    def __init__(
        self,
        port: int,
        data_dir: str,
        peers: List[str],
        p2p_token: str = "",
        mine_token: str = "",
        tls_ca: str = "",
        rate_limit_per_min: int = DEFAULT_RATE_LIMIT_PER_MIN,
        allow_unauthenticated_mine: bool = True,
        self_url: str = "",
        max_peers: int = MAX_PEERS,
    ) -> None:
        self.port = port
        self.data_dir = data_dir
        self._peers_lock = threading.Lock()
        self.self_url = self_url.rstrip("/")
        self.max_peers = max(1, max_peers)
        self.peers: List[str] = []
        for p in peers:
            self.add_peer(p)
        self.p2p_token = p2p_token
        self.mine_token = mine_token
        self.allow_unauthenticated_mine = allow_unauthenticated_mine
        self.rate_limit_per_min = rate_limit_per_min
        self._rate_buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._rate_lock = threading.Lock()
        self._sync_stop = threading.Event()
        self._sync_thread: Optional[threading.Thread] = None
        self._ssl_ctx: Optional[ssl.SSLContext] = (
            ssl.create_default_context(cafile=tls_ca) if tls_ca else None
        )

        self.lock = threading.RLock()
        self.state = ChainState()
        self.mempool: List[Transaction] = []

        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, f"chain_{port}.db")
        self._init_db()
        self._load_if_exists()

    def add_peer(self, url: str) -> bool:
        """Validate, normalize, and register a peer URL up to max_peers."""
        if not isinstance(url, str):
            return False
        cleaned = url.strip().rstrip("/")
        if not cleaned:
            return False
        parsed = urlparse(cleaned)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        if self.self_url and cleaned == self.self_url:
            return False
        with self._peers_lock:
            if cleaned in self.peers or len(self.peers) >= self.max_peers:
                return False
            self.peers.append(cleaned)
            return True

    def get_peers(self) -> List[str]:
        with self._peers_lock:
            return list(self.peers)

    def start_background_sync(self, interval_sec: float = DEFAULT_SYNC_INTERVAL_SEC) -> None:
        """Start periodic background sync + peer exchange loop."""
        if interval_sec <= 0 or (self._sync_thread is not None and self._sync_thread.is_alive()):
            return
        self._sync_stop.clear()

        def _loop() -> None:
            while not self._sync_stop.wait(interval_sec):
                try:
                    self.sync_from_peers()
                except Exception as exc:  # pragma: no cover - defensive loop guard
                    logger.warning("Background sync iteration failed: %s", exc)

        self._sync_thread = threading.Thread(target=_loop, name="localchain-autosync", daemon=True)
        self._sync_thread.start()

    def stop_background_sync(self, timeout: float = 2.0) -> None:
        self._sync_stop.set()
        if self._sync_thread is not None:
            self._sync_thread.join(timeout=timeout)
            self._sync_thread = None

    def check_rate_limit(self, client_ip: str) -> bool:
        """Sliding 60s window per-IP rate limiter. Returns True if allowed."""
        if self.rate_limit_per_min <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        with self._rate_lock:
            q = self._rate_buckets[client_ip]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.rate_limit_per_min:
                return False
            q.append(now)
            return True

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path, check_same_thread=False)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, block_json TEXT NOT NULL)"
            )
            conn.commit()

    def _load_if_exists(self) -> None:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT block_json FROM blocks ORDER BY height ASC"
            ).fetchall()
        if not rows:
            self._replace_chain_db(self.state.blocks)
            return
        new_state = ChainState()
        for (raw_json,) in rows[1:]:
            blk = Block.from_dict(json.loads(raw_json))
            ok, reason = new_state.apply_block(blk)
            if not ok:
                raise RuntimeError(f"Corrupt local chain DB {self.db_path}: {reason}")
        self.state = new_state

    def _append_block_db(self, blk: Block) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO blocks (height, block_json) VALUES (?, ?)",
                (blk.height, json.dumps(blk.to_dict())),
            )
            conn.commit()

    def _replace_chain_db(self, blocks: List[Block]) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM blocks")
            conn.executemany(
                "INSERT INTO blocks (height, block_json) VALUES (?, ?)",
                [(b.height, json.dumps(b.to_dict())) for b in blocks],
            )
            conn.commit()

    def _prune_mempool(self) -> None:
        """Revalidate all pending mempool transactions against current chain state."""
        temp_b = dict(self.state.balances)
        temp_n = dict(self.state.nonces)
        kept: List[Transaction] = []
        for tx in self.mempool:
            try:
                ok, _ = self.state.validate_tx_against_state(tx, temp_b, temp_n)
            except (TypeError, ValueError, KeyError):
                ok = False
            if ok:
                kept.append(tx)
                temp_b[tx.sender] = temp_b.get(tx.sender, 0) - (tx.amount + tx.fee)
                if tx.tx_type == "transfer":
                    temp_b[tx.recipient] = temp_b.get(tx.recipient, 0) + tx.amount
                temp_n[tx.sender] = temp_n.get(tx.sender, 0) + 1
        self.mempool = kept

    def _urlopen(self, req_or_url: Any, timeout: float = 3.0) -> Any:
        if self._ssl_ctx is not None:
            return urllib.request.urlopen(req_or_url, timeout=timeout, context=self._ssl_ctx)
        return urllib.request.urlopen(req_or_url, timeout=timeout)

    def _p2p_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers: Dict[str, str] = dict(extra or {})
        if self.p2p_token:
            headers["X-LocalChain-Token"] = self.p2p_token
        return headers

    def submit_tx(self, tx_dict: Dict[str, Any], broadcast: bool = True) -> Tuple[bool, str]:
        _ = broadcast
        try:
            tx = Transaction.from_dict(tx_dict)
        except (KeyError, ValueError, TypeError) as exc:
            return False, f"ERR_MALFORMED_TX: {exc}"

        with self.lock:
            tid = tx.tx_id()
            if any(t.tx_id() == tid for t in self.mempool):
                return False, "ERR_ALREADY_IN_MEMPOOL"
            temp_b = dict(self.state.balances)
            temp_n = dict(self.state.nonces)
            for m in self.mempool:
                temp_b[m.sender] = temp_b.get(m.sender, 0) - (m.amount + m.fee)
                if m.tx_type == "transfer":
                    temp_b[m.recipient] = temp_b.get(m.recipient, 0) + m.amount
                temp_n[m.sender] = temp_n.get(m.sender, 0) + 1
            ok, reason = self.state.validate_tx_against_state(tx, temp_b, temp_n)
            if not ok:
                return False, reason
            self.mempool.append(tx)

        # Relay newly admitted transactions to peers (duplicate check stops cycles)
        self._broadcast("/tx", tx.to_dict())
        return True, tid

    def mine(self, miner_address: str, count: int = 1) -> List[Dict[str, Any]]:
        if count < 1 or count > MAX_MINE_COUNT:
            raise ValueError(f"count must be between 1 and {MAX_MINE_COUNT}")
        mined = []
        for _ in range(count):
            with self.lock:
                blk = self.state.mine_next_block(miner_address, self.mempool)
                self._prune_mempool()
                self._append_block_db(blk)
                blk_dict = blk.to_dict()
            mined.append(blk_dict)
            self._broadcast("/blocks", blk_dict)
        return mined

    def receive_block(self, blk_dict: Dict[str, Any]) -> Tuple[bool, str]:
        try:
            blk = Block.from_dict(blk_dict)
        except (KeyError, ValueError, TypeError) as exc:
            return False, f"ERR_MALFORMED_BLOCK: {exc}"

        if blk.height < 0:
            return False, "ERR_NEGATIVE_HEIGHT"

        relay_blk = None
        with self.lock:
            if 0 <= blk.height <= self.state.height and blk.block_hash == self.state.blocks[blk.height].block_hash:
                return True, "ALREADY_KNOWN"
            if blk.height == self.state.height + 1 and blk.prev_hash == self.state.tip.block_hash:
                try:
                    ok, reason = self.state.apply_block(blk)
                except (KeyError, ValueError, TypeError, AttributeError) as exc:
                    return False, f"ERR_MALFORMED_BLOCK: {exc}"
                if ok:
                    self._prune_mempool()
                    self._append_block_db(blk)
                    relay_blk = blk.to_dict()
                else:
                    return False, reason

        if relay_blk is not None:
            self._broadcast("/blocks", relay_blk)
            return True, "OK"

        synced = self.sync_from_peers()
        if synced:
            return True, "SYNCED_HEAVIEST_CHAIN"
        return False, "ERR_ORPHAN_OR_LESS_WORK"

    def _discover_peers_from(self, peer: str) -> None:
        try:
            peers_req = (
                urllib.request.Request(f"{peer}/peers", headers=self._p2p_headers())
                if self.p2p_token
                else f"{peer}/peers"
            )
            with self._urlopen(peers_req, timeout=2) as resp:
                payload = json.loads(resp.read(MAX_HTTP_BODY_BYTES).decode("utf-8"))
            if isinstance(payload, dict) and isinstance(payload.get("peers"), list):
                for candidate_url in payload["peers"]:
                    if self.add_peer(candidate_url):
                        logger.info("Discovered new peer %s via %s", candidate_url, peer)
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                logger.warning("Peer discovery failed from %s: %s", peer, exc)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError, TypeError, AssertionError) as exc:
            logger.debug("Peer discovery skipped for %s: %s", peer, exc)

    def sync_from_peers(self) -> bool:
        updated = False
        for peer in self.get_peers():
            try:
                status_req = (
                    urllib.request.Request(f"{peer}/status", headers=self._p2p_headers())
                    if self.p2p_token
                    else f"{peer}/status"
                )
                with self._urlopen(status_req, timeout=3) as resp:
                    peer_status = json.loads(resp.read(MAX_HTTP_BODY_BYTES).decode("utf-8"))
                peer_work = int(peer_status.get("total_work", 0))
                peer_height = int(peer_status.get("height", 0))
                local_backends = get_crypto_backend_info()
                peer_backends = peer_status.get("crypto_backends")
                if not isinstance(peer_backends, dict):
                    continue
                if (
                    peer_backends.get("pow_backend") != local_backends["pow_backend"]
                    or peer_backends.get("ml_dsa_65_backend") != local_backends["ml_dsa_65_backend"]
                ):
                    logger.warning(
                        "Skipping peer %s due to backend mismatch: peer=%s local=%s",
                        peer,
                        peer_backends,
                        local_backends,
                    )
                    continue
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError, TypeError) as exc:
                logger.warning("Sync status check failed for peer %s: %s", peer, exc)
                continue

            self._discover_peers_from(peer)

            with self.lock:
                if peer_work <= self.state.total_work:
                    continue

            candidate = ChainState()
            valid = True
            next_h = 1
            while next_h <= peer_height:
                try:
                    url = f"{peer}/chain?from_height={next_h}&limit={SYNC_PAGE_SIZE}"
                    chain_req = (
                        urllib.request.Request(url, headers=self._p2p_headers())
                        if self.p2p_token
                        else url
                    )
                    with self._urlopen(chain_req, timeout=5) as resp:
                        page = json.loads(resp.read(MAX_HTTP_BODY_BYTES).decode("utf-8"))
                except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError) as exc:
                    logger.warning("Sync page fetch failed from %s (from_height=%d): %s", peer, next_h, exc)
                    valid = False
                    break
                if not isinstance(page, list) or not page:
                    logger.warning("Sync received empty or invalid page from %s (from_height=%d)", peer, next_h)
                    valid = False
                    break
                for raw in page:
                    try:
                        blk = Block.from_dict(raw)
                        ok, reason = candidate.apply_block(blk)
                    except (KeyError, ValueError, TypeError, AttributeError) as exc:
                        ok = False
                        reason = f"malformed block: {exc}"
                    if not ok:
                        logger.warning(
                            "Sync rejected block from %s (height=%s): %s",
                            peer,
                            raw.get("height") if isinstance(raw, dict) else "?",
                            reason,
                        )
                        valid = False
                        break
                if not valid:
                    break
                next_h += len(page)

            with self.lock:
                if valid and candidate.total_work > self.state.total_work:
                    self.state = candidate
                    self._prune_mempool()
                    self._replace_chain_db(self.state.blocks)
                    updated = True
        return updated

    def _post_peer(self, peer: str, path: str, data: bytes, headers: Dict[str, str]) -> None:
        req = urllib.request.Request(
            f"{peer}{path}",
            data=data,
            headers=headers,
            method="POST",
        )
        try:
            self._urlopen(req, timeout=3).close()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            logger.warning("Broadcast %s -> %s failed: %s", path, peer, exc)

    def _broadcast(self, path: str, payload: Dict[str, Any]) -> None:
        data = json.dumps(payload).encode("utf-8")
        headers = self._p2p_headers({"Content-Type": "application/json"})
        for peer in self.get_peers():
            threading.Thread(
                target=self._post_peer,
                args=(peer, path, data, headers),
                daemon=True,
            ).start()


def _render_dashboard(engine: NodeEngine) -> str:
    with engine.lock:
        h = engine.state.height
        tip = html.escape(engine.state.tip.block_hash)
        work = engine.state.total_work
        issued_coins = engine.state.total_issued / COIN
        rules = html.escape(json.dumps(engine.state.active_rules))
        recent = list(reversed(engine.state.blocks[-10:]))

    rows = "".join(
        f"<tr><td><a href='/block/{b.height}'>{b.height}</a></td>"
        f"<td><code>{html.escape(b.block_hash[:16])}...</code></td>"
        f"<td>{len(b.transactions)}</td>"
        f"<td><code>{html.escape(b.target_hex[:12])}...</code></td>"
        f"<td><code>{html.escape(b.miner[:18])}...</code></td></tr>"
        for b in recent
    )
    return f"""<!doctype html>
<html>
<head><meta charset="utf-8"><title>ChronoCoin Explorer (:{engine.port})</title>
<style>body{{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#111}}
code{{background:#f3f4f6;padding:2px 5px;border-radius:4px}}
table{{width:100%;border-collapse:collapse;margin-top:1rem}}
th,td{{text-align:left;padding:8px;border-bottom:1px solid #e5e7eb;font-size:14px}}
.warn{{background:#fef3c7;padding:10px 14px;border-radius:6px;margin-bottom:1rem;font-size:14px}}</style>
</head>
<body>
<h1>ChronoCoin Testnet Explorer (Port {engine.port})</h1>
<div class="warn"><strong>Testnet Only:</strong> Chain <code>{CHAIN_ID}</code> uses test coins with no real-world value. Not production-ready.</div>
<p><strong>Height:</strong> {h} &nbsp;|&nbsp; <strong>Issued:</strong> {issued_coins:.8f} / 21,000,000 coins &nbsp;|&nbsp; <strong>Total Work:</strong> {work}</p>
<p><strong>Tip Hash:</strong> <code>{tip}</code></p>
<p><strong>Active Rules:</strong> <code>{rules}</code></p>
<p>JSON Endpoints: <a href="/status">/status</a> · <a href="/chain">/chain</a> · <a href="/supply">/supply</a> · <a href="/proposals">/proposals</a></p>
<h2>Recent Blocks</h2>
<table><thead><tr><th>Height</th><th>Block Hash</th><th>Txs</th><th>Target</th><th>Miner</th></tr></thead><tbody>{rows}</tbody></table>
</body></html>"""


def make_handler(engine: NodeEngine):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Any) -> None:
            body = json.dumps(obj, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, code: int, content: str) -> None:
            body = content.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_rate_limit(self) -> bool:
            client_ip = self.client_address[0] if self.client_address else "unknown"
            if not engine.check_rate_limit(client_ip):
                self._send_json(429, {"error": "Rate limit exceeded"})
                return False
            return True

        def _read_json(self) -> Tuple[Optional[Dict[str, Any]], int]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None, 400
            if length < 0 or length > MAX_HTTP_BODY_BYTES:
                return None, 413
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return (parsed if isinstance(parsed, dict) else None), 400
            except json.JSONDecodeError:
                return None, 400

        def do_GET(self) -> None:
            if not self._check_rate_limit():
                return
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/":
                self._send_html(200, _render_dashboard(engine))
            elif path == "/status":
                with engine.lock:
                    self._send_json(200, {
                        "chain_id": CHAIN_ID,
                        "port": engine.port,
                        "height": engine.state.height,
                        "total_work": engine.state.total_work,
                        "tip_hash": engine.state.tip.block_hash,
                        "total_issued_units": engine.state.total_issued,
                        "mempool_size": len(engine.mempool),
                        "active_rules": engine.state.active_rules,
                        "crypto_backends": get_crypto_backend_info(),
                        "peers": engine.get_peers(),
                    })
            elif path == "/peers":
                self._send_json(200, {"peers": engine.get_peers()})
            elif path == "/chain":
                try:
                    from_h = max(0, int(qs.get("from_height", ["0"])[0]))
                    limit = min(MAX_SYNC_PAGE_SIZE, max(1, int(qs.get("limit", [str(SYNC_PAGE_SIZE)])[0])))
                except ValueError:
                    self._send_json(400, {"error": "Invalid pagination parameters"})
                    return
                with engine.lock:
                    slice_blocks = engine.state.blocks[from_h : from_h + limit]
                    self._send_json(200, [b.to_dict() for b in slice_blocks])
            elif path.startswith("/block/"):
                try:
                    h = int(path.split("/block/")[1])
                except ValueError:
                    self._send_json(400, {"error": "Invalid height"})
                    return
                with engine.lock:
                    if h < 0 or h >= len(engine.state.blocks):
                        self._send_json(404, {"error": "Block not found"})
                        return
                    self._send_json(200, engine.state.blocks[h].to_dict())
            elif path.startswith("/balance/"):
                addr = path.split("/balance/")[1]
                with engine.lock:
                    self._send_json(200, {
                        "address": addr,
                        "balance_units": engine.state.balances.get(addr, 0),
                        "nonce": engine.state.nonces.get(addr, 0),
                    })
            elif path == "/proposals":
                with engine.lock:
                    self._send_json(200, engine.state.proposals)
            elif path == "/supply":
                with engine.lock:
                    inv = engine.state.verify_supply_invariant()
                    inv["theoretical_schedule"] = verify_theoretical_max_supply()
                    self._send_json(200, inv)
            elif path == "/sync":
                changed = engine.sync_from_peers()
                self._send_json(200, {"synced": changed, "height": engine.state.height, "total_work": engine.state.total_work})
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            if not self._check_rate_limit():
                return

            if self.path in ("/tx", "/tx/broadcast", "/blocks") and engine.p2p_token:
                provided = self.headers.get("X-LocalChain-Token", "")
                if not hmac.compare_digest(provided, engine.p2p_token):
                    self._send_json(401, {"error": "Unauthorized P2P request"})
                    return

            if self.path == "/mine":
                if engine.mine_token:
                    provided_mine = self.headers.get("X-LocalChain-Mine-Token", "")
                    if not hmac.compare_digest(provided_mine, engine.mine_token):
                        self._send_json(401, {"error": "Unauthorized mine request"})
                        return
                elif not engine.allow_unauthenticated_mine:
                    self._send_json(403, {"error": "Remote /mine disabled without --mine-token"})
                    return

            payload, err_code = self._read_json()
            if payload is None:
                msg = "Payload too large" if err_code == 413 else "Invalid JSON object"
                self._send_json(err_code, {"error": msg})
                return

            if self.path == "/tx":
                ok, info = engine.submit_tx(payload, broadcast=False)
                self._send_json(200 if ok else 400, {"ok": ok, "info": info})
            elif self.path == "/tx/broadcast":
                ok, info = engine.submit_tx(payload, broadcast=True)
                self._send_json(200 if ok else 400, {"ok": ok, "info": info})
            elif self.path == "/blocks":
                ok, info = engine.receive_block(payload)
                self._send_json(200 if ok else 400, {"ok": ok, "info": info})
            elif self.path == "/mine":
                miner = payload.get("miner")
                try:
                    count = int(payload.get("count", 1))
                except (ValueError, TypeError):
                    self._send_json(400, {"error": "Invalid count"})
                    return
                if not isinstance(miner, str) or not miner:
                    self._send_json(400, {"error": "Missing miner address"})
                    return
                if count < 1 or count > MAX_MINE_COUNT:
                    self._send_json(400, {"error": f"count must be between 1 and {MAX_MINE_COUNT}"})
                    return
                mined = engine.mine(miner, count=count)
                self._send_json(200, {"mined_count": len(mined), "blocks": mined})
            else:
                self._send_json(404, {"error": "Not found"})

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a ChronoCoin testnet node")
    parser.add_argument("--host", default="localhost", help="Bind host (e.g. localhost or 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--data-dir", default="./testnet_data")
    parser.add_argument("--peers", default="", help="Comma-separated peer URLs (http:// or https://)")
    parser.add_argument("--tls-cert", default="", help="Path to server TLS certificate PEM")
    parser.add_argument("--tls-key", default="", help="Path to server TLS private key PEM")
    parser.add_argument("--tls-ca", default="", help="Path to CA bundle PEM for verifying HTTPS peers")
    parser.add_argument("--p2p-token", default=os.environ.get("LOCALCHAIN_P2P_TOKEN", ""), help="Shared P2P auth token")
    parser.add_argument("--mine-token", default=os.environ.get("LOCALCHAIN_MINE_TOKEN", ""), help="Auth token required for POST /mine")
    parser.add_argument("--rate-limit", type=int, default=DEFAULT_RATE_LIMIT_PER_MIN, help="Max requests/min per IP (0=disabled)")
    parser.add_argument("--sync-interval", type=float, default=DEFAULT_SYNC_INTERVAL_SEC, help="Background auto-sync interval in seconds (0=disabled)")
    parser.add_argument("--self-url", default="", help="Own advertised URL excluded from peer exchange")
    args = parser.parse_args()

    is_loopback = args.host in ("localhost", "127.0.0.1", "::1")
    peers = [p.strip() for p in args.peers.split(",") if p.strip()]
    engine = NodeEngine(
        port=args.port,
        data_dir=args.data_dir,
        peers=peers,
        p2p_token=args.p2p_token,
        mine_token=args.mine_token,
        tls_ca=args.tls_ca,
        rate_limit_per_min=args.rate_limit,
        allow_unauthenticated_mine=is_loopback,
        self_url=args.self_url,
    )
    server = ThreadingHTTPServer((args.host, args.port), make_handler(engine))
    scheme = "http"
    if args.tls_cert and args.tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=args.tls_cert, keyfile=args.tls_key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    engine.start_background_sync(args.sync_interval)
    print(f"ChronoCoin node listening on {scheme}://{args.host}:{args.port} (peers={engine.get_peers()}, sync_interval={args.sync_interval}s)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        engine.stop_background_sync()
        server.shutdown()


if __name__ == "__main__":
    main()
