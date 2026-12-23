"""Generate a private testnet CA and per-node TLS certificates for multi-machine HTTPS P2P."""

import argparse
import os
import subprocess
import tempfile


def _run(cmd: list) -> None:
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def generate_ca(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    ca_key = os.path.join(out_dir, "ca.key")
    ca_crt = os.path.join(out_dir, "ca.crt")
    _run(["openssl", "genrsa", "-out", ca_key, "2048"])
    os.chmod(ca_key, 0o600)
    _run([
        "openssl", "req", "-x509", "-new", "-nodes",
        "-key", ca_key, "-sha256", "-days", "365",
        "-subj", "/CN=LocalChain-Testnet-CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
        "-out", ca_crt,
    ])


def generate_node_cert(out_dir: str, name: str, san: str, ca_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    node_key = os.path.join(out_dir, f"{name}.key")
    node_csr = os.path.join(out_dir, f"{name}.csr")
    node_crt = os.path.join(out_dir, f"{name}.crt")
    ca_key = os.path.join(ca_dir, "ca.key")
    ca_crt = os.path.join(ca_dir, "ca.crt")

    _run(["openssl", "genrsa", "-out", node_key, "2048"])
    os.chmod(node_key, 0o600)
    _run(["openssl", "req", "-new", "-key", node_key, "-subj", f"/CN={name}", "-out", node_csr])

    with tempfile.NamedTemporaryFile("w", suffix=".ext", delete=False) as ext:
        ext.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid,issuer\n"
            f"subjectAltName={san}\n"
        )
        ext_path = ext.name
    try:
        _run([
            "openssl", "x509", "-req", "-in", node_csr,
            "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
            "-out", node_crt, "-days", "365", "-sha256",
            "-extfile", ext_path,
        ])
    finally:
        os.unlink(ext_path)
        if os.path.exists(node_csr):
            os.unlink(node_csr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate CA and TLS certs for LocalChain private testnet")
    parser.add_argument("--out-dir", default="./certs")
    parser.add_argument("--nodes", default="node1,node2,node3")
    parser.add_argument("--san", default="DNS:localhost,IP:127.0.0.1", help="Comma-separated OpenSSL SANs")
    args = parser.parse_args()

    generate_ca(args.out_dir)
    for name in [n.strip() for n in args.nodes.split(",") if n.strip()]:
        generate_node_cert(args.out_dir, name, args.san, args.out_dir)
    print(f"Generated CA and node certs in {args.out_dir}")


if __name__ == "__main__":
    main()
