"""Cryptographic primitives: native secp256k1, FIPS 204 ML-DSA-65, RandomX PoW, and EtM wallet encryption.

Backends:
- sig_version=1 (ECDSA secp256k1 + SHA-256): Uses `coincurve` (libsecp256k1) in-memory
  when available, falling back to system OpenSSL if `coincurve` is not installed.
- sig_version=2 (ML-DSA-65 / NIST FIPS 204): Uses `localchain/native/liboqs.dylib`
  via ctypes when available.
- PoW: Uses `localchain/native/librandomx.dylib` (RandomX light-mode JIT/HardAES)
  via ctypes when available, falling back to the 1 MiB BLAKE2b scratchpad stand-in.
- Wallet encryption: PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-CBC + HMAC-SHA256 (EtM).
"""

import atexit
import base64
import ctypes
import hashlib
import hmac
import os
import subprocess
import sys
import tempfile
import threading
from typing import Any, Dict, Iterable, Optional, Tuple

try:
    import coincurve  # type: ignore[import-not-found]
    HAS_COINCURVE = True
except ImportError:
    coincurve = None  # type: ignore[assignment]
    HAS_COINCURVE = False

# Signature version constants
SIG_VERSION_ECDSA_SECP256K1 = 1
SIG_VERSION_ML_DSA_65 = 2
SIG_VERSION_ML_DSA_65_STUB = SIG_VERSION_ML_DSA_65  # Backwards-compatible alias

# secp256k1 curve order N for BIP-62/146 low-S canonicalization
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N // 2

# ASN.1 DER constants for secp256k1
_SECP256K1_OID = bytes.fromhex("06052b8104000a")
_SECP256K1_SPKI_UNCOMPRESSED_PREFIX = bytes.fromhex(
    "3056301006072a8648ce3d020106052b8104000a034200"
)
_SECP256K1_SPKI_COMPRESSED_PREFIX = bytes.fromhex(
    "3036301006072a8648ce3d020106052b8104000a032200"
)

# NIST FIPS 204 ML-DSA-65 exact byte lengths
ML_DSA_65_PK_BYTES = 1952
ML_DSA_65_SK_BYTES = 4032
ML_DSA_65_MAX_SIG_BYTES = 3309
_ML_DSA_65_PEM_HEADER = "-----BEGIN ML-DSA-65 PRIVATE KEY-----"
_ML_DSA_65_PEM_FOOTER = "-----END ML-DSA-65 PRIVATE KEY-----"

# PBKDF2-HMAC-SHA256 parameters (OWASP 2023+ recommendation)
WALLET_KDF_ITERATIONS = 600_000

# Fallback 1 MiB scratchpad parameters (used only if librandomx.dylib is absent)
SCRATCHPAD_CHUNKS = 16384
SCRATCHPAD_STEPS = 64

_NATIVE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "native")


def _resolve_native_lib(
    stem: str, platform: str = sys.platform, native_dir: str = _NATIVE_DIR
) -> Optional[str]:
    ext = "dylib" if platform == "darwin" else ("dll" if platform == "win32" else "so")
    for name in (f"lib{stem}.{ext}", f"{stem}.{ext}"):
        candidate = os.path.join(native_dir, name)
        if os.path.exists(candidate):
            return candidate
    return None


if sys.platform == "win32" and hasattr(os, "add_dll_directory") and os.path.isdir(_NATIVE_DIR):
    os.add_dll_directory(_NATIVE_DIR)  # type: ignore[attr-defined]

# ---------------------------------------------------------------------------
# Native liboqs (ML-DSA-65 / FIPS 204) loader
# ---------------------------------------------------------------------------
_oqs_lib: Optional[ctypes.CDLL] = None
_oqs_sig_ptr: Optional[int] = None
_oqs_lock = threading.Lock()
HAS_LIBOQS = False


def _init_liboqs() -> None:
    global _oqs_lib, _oqs_sig_ptr, HAS_LIBOQS
    lib_path = _resolve_native_lib("oqs")
    if not lib_path:
        return
    try:
        lib = ctypes.CDLL(lib_path)
        lib.OQS_SIG_alg_is_enabled.argtypes = [ctypes.c_char_p]
        lib.OQS_SIG_alg_is_enabled.restype = ctypes.c_int
        if lib.OQS_SIG_alg_is_enabled(b"ML-DSA-65") != 1:
            return
        lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
        lib.OQS_SIG_new.restype = ctypes.c_void_p
        lib.OQS_SIG_keypair.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.OQS_SIG_keypair.restype = ctypes.c_int
        lib.OQS_SIG_sign.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        lib.OQS_SIG_sign.restype = ctypes.c_int
        lib.OQS_SIG_verify.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        lib.OQS_SIG_verify.restype = ctypes.c_int
        lib.OQS_SIG_free.argtypes = [ctypes.c_void_p]
        lib.OQS_SIG_free.restype = None

        sig_ptr = lib.OQS_SIG_new(b"ML-DSA-65")
        if not sig_ptr:
            return
        _oqs_lib = lib
        _oqs_sig_ptr = sig_ptr
        HAS_LIBOQS = True

        def _cleanup_oqs() -> None:
            if _oqs_lib is not None and _oqs_sig_ptr:
                _oqs_lib.OQS_SIG_free(ctypes.c_void_p(_oqs_sig_ptr))

        atexit.register(_cleanup_oqs)
    except OSError:
        _oqs_lib = None
        _oqs_sig_ptr = None
        HAS_LIBOQS = False


_init_liboqs()

if HAS_LIBOQS:
    ACTIVE_SPENDABLE_SIG_VERSIONS: Tuple[int, ...] = (
        SIG_VERSION_ECDSA_SECP256K1,
        SIG_VERSION_ML_DSA_65,
    )
else:
    ACTIVE_SPENDABLE_SIG_VERSIONS = (SIG_VERSION_ECDSA_SECP256K1,)

# ---------------------------------------------------------------------------
# Native RandomX loader (light-mode 256 MiB cache + JIT VM)
# ---------------------------------------------------------------------------
_rx_lib: Optional[ctypes.CDLL] = None
_rx_cache_ptr: Optional[int] = None
_rx_vm_ptr: Optional[int] = None
_rx_flags: int = 0
_rx_lock = threading.Lock()
DEFAULT_RANDOMX_SEED_KEY = b"localchain-randomx-v1"
_RANDOMX_SEED_KEY = DEFAULT_RANDOMX_SEED_KEY
_rx_active_seed: Optional[bytes] = None
HAS_RANDOMX = False


def _init_randomx() -> None:
    global _rx_lib, _rx_cache_ptr, _rx_vm_ptr, _rx_flags, _rx_active_seed, HAS_RANDOMX
    lib_path = _resolve_native_lib("randomx")
    if not lib_path:
        return
    try:
        lib = ctypes.CDLL(lib_path)
        lib.randomx_get_flags.argtypes = []
        lib.randomx_get_flags.restype = ctypes.c_int
        lib.randomx_alloc_cache.argtypes = [ctypes.c_int]
        lib.randomx_alloc_cache.restype = ctypes.c_void_p
        lib.randomx_init_cache.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.randomx_init_cache.restype = None
        lib.randomx_create_vm.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
        lib.randomx_create_vm.restype = ctypes.c_void_p
        lib.randomx_calculate_hash.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        lib.randomx_calculate_hash.restype = None
        lib.randomx_destroy_vm.argtypes = [ctypes.c_void_p]
        lib.randomx_destroy_vm.restype = None
        lib.randomx_release_cache.argtypes = [ctypes.c_void_p]
        lib.randomx_release_cache.restype = None

        flags = lib.randomx_get_flags()
        cache = lib.randomx_alloc_cache(flags)
        if not cache:
            return
        lib.randomx_init_cache(
            ctypes.c_void_p(cache), DEFAULT_RANDOMX_SEED_KEY, len(DEFAULT_RANDOMX_SEED_KEY)
        )
        vm = lib.randomx_create_vm(flags, ctypes.c_void_p(cache), None)
        if not vm:
            lib.randomx_release_cache(ctypes.c_void_p(cache))
            return

        _rx_lib = lib
        _rx_cache_ptr = cache
        _rx_vm_ptr = vm
        _rx_flags = flags
        _rx_active_seed = DEFAULT_RANDOMX_SEED_KEY
        HAS_RANDOMX = True

        def _cleanup_rx() -> None:
            if _rx_lib is not None:
                if _rx_vm_ptr:
                    _rx_lib.randomx_destroy_vm(ctypes.c_void_p(_rx_vm_ptr))
                if _rx_cache_ptr:
                    _rx_lib.randomx_release_cache(ctypes.c_void_p(_rx_cache_ptr))

        atexit.register(_cleanup_rx)
    except OSError:
        _rx_lib = None
        _rx_cache_ptr = None
        _rx_vm_ptr = None
        _rx_active_seed = None
        HAS_RANDOMX = False


_init_randomx()


def get_crypto_backend_info() -> Dict[str, Any]:
    """Return active cryptographic and PoW backend status."""
    return {
        "ecdsa_secp256k1_backend": "coincurve-libsecp256k1" if HAS_COINCURVE else "openssl-cli",
        "ml_dsa_65_backend": "liboqs-fips204" if HAS_LIBOQS else "uninstalled-stub",
        "pow_backend": "randomx-native-light" if HAS_RANDOMX else "blake2b-1mib-fallback",
        "randomx_seed_mode": "epoch-rotated",
        "active_spendable_sig_versions": list(ACTIVE_SPENDABLE_SIG_VERSIONS),
    }


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    """Double SHA-256 used for block/transaction IDs, Merkle trees, and checksums."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _ensure_randomx_seed_locked(seed_key: bytes) -> None:
    """Re-initialize the RandomX cache and VM when `seed_key` changes across epochs."""
    global _rx_vm_ptr, _rx_active_seed
    if _rx_active_seed == seed_key:
        return
    if _rx_lib is None or not _rx_cache_ptr:
        return
    if _rx_vm_ptr:
        _rx_lib.randomx_destroy_vm(ctypes.c_void_p(_rx_vm_ptr))
        _rx_vm_ptr = None
    _rx_lib.randomx_init_cache(ctypes.c_void_p(_rx_cache_ptr), seed_key, len(seed_key))
    new_vm = _rx_lib.randomx_create_vm(_rx_flags, ctypes.c_void_p(_rx_cache_ptr), None)
    if not new_vm:
        raise RuntimeError("Failed to re-create RandomX VM after seed rotation")
    _rx_vm_ptr = new_vm
    _rx_active_seed = seed_key


def randomx_pow_hash(header_bytes: bytes, seed_key: bytes = DEFAULT_RANDOMX_SEED_KEY) -> bytes:
    """Compute RandomX PoW hash using native librandomx (light-mode 256 MiB cache + JIT).

    Automatically rotates the RandomX cache whenever `seed_key` changes across epochs.
    Falls back to the 1 MiB BLAKE2b scratchpad stand-in only if native RandomX is unavailable.
    """
    if HAS_RANDOMX and _rx_lib is not None and _rx_cache_ptr:
        out = ctypes.create_string_buffer(32)
        with _rx_lock:
            _ensure_randomx_seed_locked(seed_key)
            _rx_lib.randomx_calculate_hash(
                ctypes.c_void_p(_rx_vm_ptr),
                header_bytes,
                len(header_bytes),
                out,
            )
        return out.raw

    seed = hashlib.blake2b(
        b"localchain-pow-v1:" + seed_key + b":" + header_bytes, digest_size=64
    ).digest()
    pad = bytearray(SCRATCHPAD_CHUNKS * 64)
    prev = seed
    for i in range(SCRATCHPAD_CHUNKS):
        prev = hashlib.blake2b(prev + i.to_bytes(4, "little"), digest_size=64).digest()
        pad[i * 64 : (i + 1) * 64] = prev

    acc = seed
    for step in range(SCRATCHPAD_STEPS):
        idx = int.from_bytes(acc[:4], "little") % SCRATCHPAD_CHUNKS
        chunk = bytes(pad[idx * 64 : (idx + 1) * 64])
        acc = hashlib.blake2b(acc + chunk + step.to_bytes(4, "little"), digest_size=64).digest()

    return hashlib.blake2b(acc, digest_size=32).digest()


# Backwards-compatible alias
scrypt_pow_hash = randomx_pow_hash


def derive_address(sig_version: int, pubkey_hex: str) -> str:
    """Derive a checksummed versioned address: lc1v<ver>_<20B_hash><4B_checksum>."""
    pub_bytes = bytes.fromhex(pubkey_hex)
    body = hashlib.sha256(bytes([sig_version]) + pub_bytes).digest()[:20]
    checksum = sha256d(bytes([sig_version]) + body)[:4]
    return f"lc1v{sig_version}_{body.hex()}{checksum.hex()}"


def is_valid_address(
    addr: Any,
    allowed_versions: Iterable[int] = ACTIVE_SPENDABLE_SIG_VERSIONS,
) -> bool:
    """Validate address format, spendable signature version, and 4-byte sha256d checksum."""
    if not isinstance(addr, str) or not addr.startswith("lc1v") or "_" not in addr:
        return False
    prefix, hex_part = addr.split("_", 1)
    if len(prefix) < 5 or not prefix[4:].isdigit() or len(hex_part) != 48:
        return False
    ver = int(prefix[4:])
    if ver not in allowed_versions:
        return False
    try:
        raw = bytes.fromhex(hex_part)
    except ValueError:
        return False
    body, checksum = raw[:20], raw[20:]
    return sha256d(bytes([ver]) + body)[:4] == checksum


def _parse_der_ecdsa(sig_bytes: bytes) -> Tuple[int, int]:
    """Strictly parse a DER-encoded ECDSA (r, s) signature."""
    if len(sig_bytes) < 8 or sig_bytes[0] != 0x30:
        raise ValueError("Invalid DER sequence tag")
    seq_len = sig_bytes[1]
    if seq_len + 2 != len(sig_bytes):
        raise ValueError("Invalid DER sequence length")
    idx = 2
    if sig_bytes[idx] != 0x02:
        raise ValueError("Missing DER integer tag for r")
    r_len = sig_bytes[idx + 1]
    idx += 2
    if r_len == 0 or idx + r_len >= len(sig_bytes):
        raise ValueError("Invalid DER r length")
    r = int.from_bytes(sig_bytes[idx : idx + r_len], "big")
    idx += r_len
    if sig_bytes[idx] != 0x02:
        raise ValueError("Missing DER integer tag for s")
    s_len = sig_bytes[idx + 1]
    idx += 2
    if s_len == 0 or idx + s_len != len(sig_bytes):
        raise ValueError("Invalid DER s length")
    s = int.from_bytes(sig_bytes[idx : idx + s_len], "big")
    return r, s


def _encode_der_int(val: int) -> bytes:
    raw = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return bytes([0x02, len(raw)]) + raw


def _encode_der_ecdsa(r: int, s: int) -> bytes:
    body = _encode_der_int(r) + _encode_der_int(s)
    return bytes([0x30, len(body)]) + body


def normalize_low_s(sig_bytes: bytes) -> bytes:
    """Normalize an ECDSA secp256k1 DER signature to canonical low-S."""
    r, s = _parse_der_ecdsa(sig_bytes)
    if s > SECP256K1_HALF_N:
        s = SECP256K1_N - s
    return _encode_der_ecdsa(r, s)


def _encode_secp256k1_sec1_pem(secret: bytes, pub_uncompressed: bytes) -> str:
    """Encode a 32-byte secp256k1 secret + 65-byte uncompressed pubkey as OpenSSL SEC1 PEM."""
    der = (
        bytes.fromhex("30740201010420")
        + secret
        + bytes.fromhex("a00706052b8104000aa144034200")
        + pub_uncompressed
    )
    b64 = base64.encodebytes(der).decode("ascii").replace("\n", "")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN EC PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END EC PRIVATE KEY-----\n"


def _decode_secp256k1_sec1_pem(pem_str: str) -> bytes:
    """Extract the 32-byte secp256k1 private scalar from a SEC1 EC PRIVATE KEY PEM."""
    lines = [
        line.strip()
        for line in pem_str.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    der = base64.b64decode("".join(lines))
    if _SECP256K1_OID not in der:
        raise ValueError("Private key is not secp256k1")
    marker = bytes.fromhex("0201010420")
    pos = der.find(marker)
    if pos == -1 or pos + len(marker) + 32 > len(der):
        raise ValueError("Invalid SEC1 EC private key DER")
    return der[pos + len(marker) : pos + len(marker) + 32]


def _extract_secp256k1_spki_point(pub_der: bytes) -> bytes:
    """Validate SPKI DER curve OID (secp256k1) and return raw EC point bytes."""
    if pub_der.startswith(_SECP256K1_SPKI_UNCOMPRESSED_PREFIX) and len(pub_der) == 88:
        return pub_der[len(_SECP256K1_SPKI_UNCOMPRESSED_PREFIX) :]
    if pub_der.startswith(_SECP256K1_SPKI_COMPRESSED_PREFIX) and len(pub_der) == 56:
        return pub_der[len(_SECP256K1_SPKI_COMPRESSED_PREFIX) :]
    raise ValueError("ERR_INVALID_CURVE: expected secp256k1 SPKI DER public key")


def _encode_pem_armor(header: str, footer: str, raw: bytes) -> str:
    b64 = base64.encodebytes(raw).decode("ascii").replace("\n", "")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"{header}\n" + "\n".join(lines) + f"\n{footer}\n"


def _decode_pem_armor(pem_str: str, expected_header: str) -> bytes:
    if expected_header not in pem_str:
        raise ValueError(f"Expected {expected_header}")
    lines = [
        line.strip()
        for line in pem_str.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    return base64.b64decode("".join(lines))


def _run_openssl(args: list, input_bytes: bytes = b"") -> Tuple[int, bytes, bytes]:
    proc = subprocess.run(
        ["openssl"] + args,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def generate_keypair(sig_version: int = SIG_VERSION_ECDSA_SECP256K1) -> Dict[str, Any]:
    """Generate a keypair for the requested signature version."""
    if sig_version == SIG_VERSION_ML_DSA_65:
        if not HAS_LIBOQS or _oqs_lib is None or not _oqs_sig_ptr:
            raise NotImplementedError(
                "sig_version=2 (ML-DSA-65 / FIPS 204) is unavailable: liboqs.dylib not loaded."
            )
        pk_buf = ctypes.create_string_buffer(ML_DSA_65_PK_BYTES)
        sk_buf = ctypes.create_string_buffer(ML_DSA_65_SK_BYTES)
        with _oqs_lock:
            rc = _oqs_lib.OQS_SIG_keypair(ctypes.c_void_p(_oqs_sig_ptr), pk_buf, sk_buf)
        if rc != 0:
            raise RuntimeError("liboqs ML-DSA-65 keypair generation failed")
        pub_hex = pk_buf.raw.hex()
        priv_pem = _encode_pem_armor(_ML_DSA_65_PEM_HEADER, _ML_DSA_65_PEM_FOOTER, sk_buf.raw)
        return {
            "sig_version": sig_version,
            "algorithm": "ml-dsa-65-fips204",
            "private_key_pem": priv_pem,
            "public_key_hex": pub_hex,
            "address": derive_address(sig_version, pub_hex),
        }

    if sig_version != SIG_VERSION_ECDSA_SECP256K1:
        raise ValueError(f"Unknown sig_version: {sig_version}")

    if HAS_COINCURVE and coincurve is not None:
        sk = coincurve.PrivateKey()
        pub_uncompressed = sk.public_key.format(compressed=False)
        priv_pem = _encode_secp256k1_sec1_pem(sk.secret, pub_uncompressed)
        pub_der_hex = (_SECP256K1_SPKI_UNCOMPRESSED_PREFIX + pub_uncompressed).hex()
        return {
            "sig_version": sig_version,
            "algorithm": "ecdsa-secp256k1-sha256",
            "private_key_pem": priv_pem,
            "public_key_hex": pub_der_hex,
            "address": derive_address(sig_version, pub_der_hex),
        }

    with tempfile.TemporaryDirectory() as tmpdir:
        priv_path = os.path.join(tmpdir, "priv.pem")
        pub_der_path = os.path.join(tmpdir, "pub.der")

        rc, _, err = _run_openssl(
            ["ecparam", "-name", "secp256k1", "-genkey", "-noout", "-out", priv_path]
        )
        if rc != 0:
            raise RuntimeError(f"OpenSSL keygen failed: {err.decode(errors='replace')}")

        rc, _, err = _run_openssl(
            ["ec", "-in", priv_path, "-pubout", "-outform", "DER", "-out", pub_der_path]
        )
        if rc != 0:
            raise RuntimeError(f"OpenSSL pubout failed: {err.decode(errors='replace')}")

        with open(priv_path, "rb") as f:
            priv_pem = f.read().decode("ascii")
        with open(pub_der_path, "rb") as f:
            pub_der_hex = f.read().hex()

    return {
        "sig_version": sig_version,
        "algorithm": "ecdsa-secp256k1-sha256",
        "private_key_pem": priv_pem,
        "public_key_hex": pub_der_hex,
        "address": derive_address(sig_version, pub_der_hex),
    }


def encrypt_private_key(private_key_pem: str, passphrase: str) -> Dict[str, Any]:
    """Encrypt a PEM private key using PBKDF2-HMAC-SHA256 + AES-256-CBC + HMAC-SHA256 (EtM)."""
    if not passphrase:
        raise ValueError("Passphrase cannot be empty")
    salt = os.urandom(16)
    iv = os.urandom(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, WALLET_KDF_ITERATIONS, dklen=64
    )
    enc_key, mac_key = dk[:32], dk[32:]

    rc, ciphertext, err = _run_openssl(
        ["enc", "-aes-256-cbc", "-K", enc_key.hex(), "-iv", iv.hex()],
        input_bytes=private_key_pem.encode("ascii"),
    )
    if rc != 0:
        raise RuntimeError(f"OpenSSL encrypt failed: {err.decode(errors='replace')}")

    tag = hmac.new(
        mac_key, b"lc-wallet-etm-v1:" + salt + iv + ciphertext, hashlib.sha256
    ).digest()
    return {
        "kdf": "pbkdf2-hmac-sha256",
        "iterations": WALLET_KDF_ITERATIONS,
        "cipher": "aes-256-cbc-hmac-sha256",
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "iv_b64": base64.b64encode(iv).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "mac_b64": base64.b64encode(tag).decode("ascii"),
    }


def decrypt_private_key(enc_payload: Dict[str, Any], passphrase: str) -> str:
    """Verify HMAC-SHA256 tag and decrypt an authenticated wallet payload."""
    if not isinstance(enc_payload, dict):
        raise ValueError("Invalid encrypted wallet format")
    iterations = int(enc_payload.get("iterations", WALLET_KDF_ITERATIONS))
    if iterations < 100_000:
        raise ValueError("Insecure KDF iteration count")
    salt = base64.b64decode(enc_payload["salt_b64"])
    iv = base64.b64decode(enc_payload["iv_b64"])
    ciphertext = base64.b64decode(enc_payload["ciphertext_b64"])
    expected_mac = base64.b64decode(enc_payload["mac_b64"])

    dk = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, iterations, dklen=64
    )
    enc_key, mac_key = dk[:32], dk[32:]
    actual_mac = hmac.new(
        mac_key, b"lc-wallet-etm-v1:" + salt + iv + ciphertext, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(actual_mac, expected_mac):
        raise ValueError("ERR_WALLET_TAMPERED_OR_WRONG_PASSPHRASE")

    rc, plaintext, err = _run_openssl(
        ["enc", "-d", "-aes-256-cbc", "-K", enc_key.hex(), "-iv", iv.hex()],
        input_bytes=ciphertext,
    )
    if rc != 0:
        raise ValueError(f"Wallet decryption failed: {err.decode(errors='replace').strip()}")
    return plaintext.decode("ascii")


def sign_message(sig_version: int, private_key_pem: str, message: bytes) -> str:
    """Sign a message using the specified signature version."""
    if sig_version == SIG_VERSION_ML_DSA_65:
        if not HAS_LIBOQS or _oqs_lib is None or not _oqs_sig_ptr:
            raise NotImplementedError(
                "sig_version=2 (ML-DSA-65 / FIPS 204) signing is unavailable: liboqs.dylib not loaded."
            )
        sk_bytes = _decode_pem_armor(private_key_pem, _ML_DSA_65_PEM_HEADER)
        if len(sk_bytes) != ML_DSA_65_SK_BYTES:
            raise ValueError(f"Invalid ML-DSA-65 secret key length: {len(sk_bytes)}")
        sig_buf = ctypes.create_string_buffer(ML_DSA_65_MAX_SIG_BYTES)
        sig_len = ctypes.c_size_t(0)
        with _oqs_lock:
            rc = _oqs_lib.OQS_SIG_sign(
                ctypes.c_void_p(_oqs_sig_ptr),
                sig_buf,
                ctypes.byref(sig_len),
                message,
                len(message),
                sk_bytes,
            )
        if rc != 0:
            raise RuntimeError("liboqs ML-DSA-65 signing failed")
        return sig_buf.raw[: sig_len.value].hex()

    if sig_version != SIG_VERSION_ECDSA_SECP256K1:
        raise ValueError(f"Unknown sig_version: {sig_version}")

    if HAS_COINCURVE and coincurve is not None:
        secret = _decode_secp256k1_sec1_pem(private_key_pem)
        sk = coincurve.PrivateKey(secret)
        return normalize_low_s(sk.sign(message, hasher=sha256)).hex()

    with tempfile.TemporaryDirectory() as tmpdir:
        priv_path = os.path.join(tmpdir, "priv.pem")
        msg_path = os.path.join(tmpdir, "msg.bin")
        sig_path = os.path.join(tmpdir, "sig.bin")

        with open(priv_path, "wb") as f:
            f.write(private_key_pem.encode("ascii"))
        with open(msg_path, "wb") as f:
            f.write(message)

        rc, _, err = _run_openssl(
            ["dgst", "-sha256", "-sign", priv_path, "-out", sig_path, msg_path]
        )
        if rc != 0:
            raise RuntimeError(f"OpenSSL sign failed: {err.decode(errors='replace')}")

        with open(sig_path, "rb") as f:
            return normalize_low_s(f.read()).hex()


def verify_signature(
    sig_version: int, public_key_hex: str, message: bytes, signature_hex: str
) -> Tuple[bool, str]:
    """Verify a signature for ECDSA secp256k1 (v1) or ML-DSA-65 FIPS 204 (v2)."""
    if sig_version == SIG_VERSION_ML_DSA_65:
        if not HAS_LIBOQS or _oqs_lib is None or not _oqs_sig_ptr:
            return (
                False,
                "ERR_PQC_BACKEND_NOT_INSTALLED: liboqs.dylib not loaded.",
            )
        try:
            pub_bytes = bytes.fromhex(public_key_hex)
            sig_bytes = bytes.fromhex(signature_hex)
        except ValueError as exc:
            return False, f"ERR_MALFORMED_SIGNATURE: {exc}"
        if len(pub_bytes) != ML_DSA_65_PK_BYTES:
            return False, f"ERR_MALFORMED_PUBLIC_KEY: expected {ML_DSA_65_PK_BYTES}B ML-DSA-65 key"
        if not (1 <= len(sig_bytes) <= ML_DSA_65_MAX_SIG_BYTES):
            return False, "ERR_MALFORMED_SIGNATURE: invalid ML-DSA-65 signature length"
        with _oqs_lock:
            rc = _oqs_lib.OQS_SIG_verify(
                ctypes.c_void_p(_oqs_sig_ptr),
                message,
                len(message),
                sig_bytes,
                len(sig_bytes),
                pub_bytes,
            )
        if rc == 0:
            return True, "OK"
        return False, "ERR_INVALID_SIGNATURE: ML-DSA-65 verification failed"

    if sig_version != SIG_VERSION_ECDSA_SECP256K1:
        return False, f"ERR_UNKNOWN_SIG_VERSION: {sig_version}"

    try:
        pub_der = bytes.fromhex(public_key_hex)
        sig_bytes = bytes.fromhex(signature_hex)
        r, s = _parse_der_ecdsa(sig_bytes)
    except ValueError as exc:
        return False, f"ERR_MALFORMED_SIGNATURE: {exc}"

    if HAS_COINCURVE and coincurve is not None:
        try:
            ec_point = _extract_secp256k1_spki_point(pub_der)
        except ValueError as exc:
            return False, str(exc)

        if not (1 <= r < SECP256K1_N and 1 <= s <= SECP256K1_HALF_N):
            return False, "ERR_NON_CANONICAL_LOW_S"

        try:
            pk = coincurve.PublicKey(ec_point)
            if pk.verify(sig_bytes, message, hasher=sha256):
                return True, "OK"
            return False, "ERR_INVALID_SIGNATURE: secp256k1 verification failed"
        except Exception as exc:
            return False, f"ERR_INVALID_SIGNATURE: {exc}"

    with tempfile.TemporaryDirectory() as tmpdir:
        pub_path = os.path.join(tmpdir, "pub.der")
        msg_path = os.path.join(tmpdir, "msg.bin")
        sig_path = os.path.join(tmpdir, "sig.bin")

        with open(pub_path, "wb") as f:
            f.write(pub_der)
        with open(msg_path, "wb") as f:
            f.write(message)
        with open(sig_path, "wb") as f:
            f.write(sig_bytes)

        rc_curve, out_curve, err_curve = _run_openssl(
            ["ec", "-pubin", "-inform", "DER", "-in", pub_path, "-noout", "-text"]
        )
        if rc_curve != 0 or b"ASN1 OID: secp256k1" not in out_curve:
            return False, f"ERR_INVALID_CURVE: expected secp256k1 ({err_curve.decode(errors='replace').strip()})"

        if not (1 <= r < SECP256K1_N and 1 <= s <= SECP256K1_HALF_N):
            return False, "ERR_NON_CANONICAL_LOW_S"

        rc, out, err = _run_openssl(
            [
                "dgst",
                "-sha256",
                "-verify",
                pub_path,
                "-keyform",
                "DER",
                "-signature",
                sig_path,
                msg_path,
            ]
        )
        if rc == 0 and b"Verified OK" in out:
            return True, "OK"
        return False, f"ERR_INVALID_SIGNATURE: {err.decode(errors='replace').strip()}"
