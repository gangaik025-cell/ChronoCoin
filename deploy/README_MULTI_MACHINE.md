# ChronoCoin Multi-Machine Private Testnet Guide (v0.3)

Run ChronoCoin across 2–5 machines on a private LAN, Tailscale, or WireGuard network using HTTPS, shared P2P/mine authentication tokens, and per-IP rate limiting.

## 0. Reproducible Setup on Each Machine

Do **not** copy `.venv` or compiled `.dylib`/`.so`/`.dll` binaries between machines. On every machine, clone the repository and build for that OS:

- **macOS / Linux:** `./scripts/build_native.sh`
- **Windows (PowerShell, with VS C++ Build Tools + Git for Windows):** `.\scripts\build_native.ps1`

## 1. Generate Private Testnet TLS Certificates (Once)

On your coordinator machine (replace `<NODE1_HOST>`..`<NODE3_HOST>` with your machines' actual LAN/VPN hostnames or IPs):

```bash
.venv/bin/python scripts/gen_testnet_certs.py \
  --out-dir ./certs \
  --nodes node1,node2,node3 \
  --san "DNS:localhost,DNS:<NODE1_HOST>,DNS:<NODE2_HOST>,DNS:<NODE3_HOST>"
```

Copy `certs/ca.crt` plus each machine's `nodeX.crt` and `nodeX.key` to the corresponding machine.

## 2. Set Shared Tokens on Each Machine

```bash
export LOCALCHAIN_P2P_TOKEN="$(openssl rand -hex 32)"
export LOCALCHAIN_MINE_TOKEN="$(openssl rand -hex 32)"
```

*(Generate once on your coordinator machine and reuse the exact same values on every machine.)*

## 3. Start the Nodes

**Machine 1 (`<NODE1_HOST>`):**
```bash
.venv/bin/python -m localchain.node \
  --host <NODE1_BIND_ADDR> --port 8001 --data-dir ./data_node1 \
  --tls-cert ./certs/node1.crt --tls-key ./certs/node1.key --tls-ca ./certs/ca.crt \
  --peers https://<NODE2_HOST>:8001,https://<NODE3_HOST>:8001
```

**Machine 2 (`<NODE2_HOST>`):**
```bash
.venv/bin/python -m localchain.node \
  --host <NODE2_BIND_ADDR> --port 8001 --data-dir ./data_node2 \
  --tls-cert ./certs/node2.crt --tls-key ./certs/node2.key --tls-ca ./certs/ca.crt \
  --peers https://<NODE1_HOST>:8001,https://<NODE3_HOST>:8001
```

**Machine 3 (`<NODE3_HOST>`):**
```bash
.venv/bin/python -m localchain.node \
  --host <NODE3_BIND_ADDR> --port 8001 --data-dir ./data_node3 \
  --tls-cert ./certs/node3.crt --tls-key ./certs/node3.key --tls-ca ./certs/ca.crt \
  --peers https://<NODE1_HOST>:8001,https://<NODE2_HOST>:8001
```

## 4. Verify Matching Backends Before Mining

Before mining on any node, confirm every machine reports the **exact same** `crypto_backends.pow_backend` (e.g., `randomx-native-light`) and `ml_dsa_65_backend`:

```bash
curl -s --cacert certs/ca.crt https://<NODE1_HOST>:8001/status | .venv/bin/python -m json.tool
```

If one machine falls back to `blake2b-1mib-fallback` or lacks `liboqs`, `sync_from_peers()` will reject it and blocks will not converge. Rebuild native libraries via `./scripts/build_native.sh` on any mismatched machine.

## 5. Security & Scope Notes
- Suitable only for a **controlled private-LAN trial after matching the setup on every machine**.
- Never expose a node to the public internet without a firewall or VPN allowlist.
- Non-loopback nodes automatically reject unauthenticated `POST /mine` requests unless `LOCALCHAIN_MINE_TOKEN` / `--mine-token` is provided.
- `randomx_pow_hash` uses deterministic epoch seed rotation (`20` blocks on testnet, `2,048` blocks on planned mainnet); verify `crypto_backends.randomx_seed_mode` is `"epoch-rotated"` on every machine.
- Use `--tls-ca`, `--p2p-token` (`LOCALCHAIN_P2P_TOKEN`), and `--mine-token` (`LOCALCHAIN_MINE_TOKEN`) when interacting with hardened HTTPS nodes via `localchain.cli`.
- **WSL2 Ubuntu LAN notes:** On Windows hosts running WSL2 NAT, forward TCP `8001` with `netsh interface portproxy` + a Windows Firewall inbound allow rule so LAN peers can reach the node. On Ubuntu 26.04 (Python 3.14), `coincurve` may fail to build from source; ECDSA falls back cleanly to system `openssl` CLI while `librandomx.so` and `liboqs.so` build natively.
- Test coins on `localchain-testnet-v1` have zero real-world value.
