"""Quantum-safe signatures: hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204).

Why hybrid: ML-DSA protects against future quantum computers, which will break
Ed25519/RSA/ECDSA. Ed25519 is decades-proven against today's attackers. A
signature only verifies if BOTH halves verify, so an attacker has to break both.

Used for:
  * policy bundles the cloud sends to agents (so a stolen server or network
    attacker can't push a weakened policy), and
  * event batches agents send to the cloud (so a stolen device token alone
    can't forge a device's audit trail).

Needs the `cryptography` package (version 50 or newer): pip install "holdshort[cloud]".
"""
from __future__ import annotations

import base64
import hashlib
import json

ALG = "ed25519+ml-dsa-65"


def _lib():
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
        return ed25519, mldsa
    except ImportError as e:  # pragma: no cover - depends on environment
        raise RuntimeError("Holdshort Cloud features need the 'cryptography' package with ML-DSA support: "
                           "pip install 'holdshort[cloud]'") from e


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode(), validate=True)


def canonical(obj) -> bytes:
    """One exact byte form for signing: sorted keys, no spaces, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def generate() -> dict:
    """New hybrid private key as a JSON-safe dict (store it like a password: never share)."""
    ed25519, mldsa = _lib()
    import os
    return {"alg": ALG, "ed25519": _b64(ed25519.Ed25519PrivateKey.generate().private_bytes_raw()),
            "mldsa65_seed": _b64(os.urandom(32))}


def public_of(private: dict) -> dict:
    ed25519, mldsa = _lib()
    ed = ed25519.Ed25519PrivateKey.from_private_bytes(_unb64(private["ed25519"]))
    ml = mldsa.MLDSA65PrivateKey.from_seed_bytes(_unb64(private["mldsa65_seed"]))
    return {"alg": ALG, "ed25519": _b64(ed.public_key().public_bytes_raw()),
            "mldsa65": _b64(ml.public_key().public_bytes_raw())}


def fingerprint(public: dict) -> str:
    """Short, human-comparable ID for a public key."""
    h = hashlib.sha256(canonical({"alg": public["alg"], "ed25519": public["ed25519"],
                                  "mldsa65": public["mldsa65"]})).hexdigest()
    return ":".join(h[i:i + 4] for i in range(0, 32, 4))


def sign(private: dict, data: bytes) -> dict:
    ed25519, mldsa = _lib()
    if private.get("alg") != ALG:
        raise ValueError("unsupported key type")
    ed = ed25519.Ed25519PrivateKey.from_private_bytes(_unb64(private["ed25519"]))
    ml = mldsa.MLDSA65PrivateKey.from_seed_bytes(_unb64(private["mldsa65_seed"]))
    return {"alg": ALG, "ed25519": _b64(ed.sign(data)), "mldsa65": _b64(ml.sign(data))}


def verify(public: dict, data: bytes, signature: dict) -> bool:
    """True only if the algorithm matches and BOTH signatures are valid."""
    try:
        ed25519, mldsa = _lib()
        if public.get("alg") != ALG or signature.get("alg") != ALG:
            return False
        ed25519.Ed25519PublicKey.from_public_bytes(_unb64(public["ed25519"])).verify(
            _unb64(signature["ed25519"]), data)
        mldsa.MLDSA65PublicKey.from_public_bytes(_unb64(public["mldsa65"])).verify(
            _unb64(signature["mldsa65"]), data)
        return True
    except RuntimeError:
        raise
    except Exception:
        return False


def available() -> bool:
    try:
        _lib()
        return True
    except RuntimeError:
        return False


# ---- hybrid post-quantum encryption (X25519 + ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM) ----
# Devices encrypt what they send (activity, approval requests, inventory) to the server's
# key, so TLS-terminating middleboxes such as a CDN only ever see ciphertext.
KEM_ALG = "x25519+ml-kem-768"


def _kem_lib():
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.hashes import SHA256
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        return mlkem, x25519, AESGCM, SHA256, HKDF
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("Holdshort Cloud features need the 'cryptography' package with ML-KEM support") from e


def generate_kem() -> dict:
    mlkem, x25519, *_ = _kem_lib()
    return {"alg": KEM_ALG, "x25519": _b64(x25519.X25519PrivateKey.generate().private_bytes_raw()),
            "mlkem768_seed": _b64(mlkem.MLKEM768PrivateKey.generate().private_bytes_raw())}


def kem_public(private: dict) -> dict:
    mlkem, x25519, *_ = _kem_lib()
    x = x25519.X25519PrivateKey.from_private_bytes(_unb64(private["x25519"]))
    m = mlkem.MLKEM768PrivateKey.from_seed_bytes(_unb64(private["mlkem768_seed"]))
    return {"alg": KEM_ALG, "x25519": _b64(x.public_key().public_bytes_raw()),
            "mlkem768": _b64(m.public_key().public_bytes_raw())}


def _derive(x_ss: bytes, m_ss: bytes, epk: bytes, kem_ct: bytes) -> bytes:
    *_, SHA256, HKDF = _kem_lib()
    return HKDF(algorithm=SHA256(), length=32, salt=None, info=b"holdshort-seal-v1" + epk + kem_ct).derive(x_ss + m_ss)


def seal(public: dict, plaintext: bytes, aad: bytes = b"") -> dict:
    import os
    mlkem, x25519, AESGCM, *_ = _kem_lib()
    if public.get("alg") != KEM_ALG:
        raise ValueError("unsupported encryption key")
    eph = x25519.X25519PrivateKey.generate()
    epk = eph.public_key().public_bytes_raw()
    x_ss = eph.exchange(x25519.X25519PublicKey.from_public_bytes(_unb64(public["x25519"])))
    m_ss, kem_ct = mlkem.MLKEM768PublicKey.from_public_bytes(_unb64(public["mlkem768"])).encapsulate()
    nonce = os.urandom(12)
    ct = AESGCM(_derive(x_ss, m_ss, epk, kem_ct)).encrypt(nonce, plaintext, aad)
    return {"alg": KEM_ALG, "epk": _b64(epk), "kem_ct": _b64(kem_ct), "nonce": _b64(nonce), "ct": _b64(ct)}


def open_sealed(private: dict, sealed: dict, aad: bytes = b"") -> bytes:
    """Decrypt; raises ValueError if anything is wrong (wrong key, tampering, wrong context)."""
    mlkem, x25519, AESGCM, *_ = _kem_lib()
    try:
        if sealed.get("alg") != KEM_ALG:
            raise ValueError("unsupported")
        epk, kem_ct = _unb64(sealed["epk"]), _unb64(sealed["kem_ct"])
        x_ss = x25519.X25519PrivateKey.from_private_bytes(_unb64(private["x25519"])).exchange(
            x25519.X25519PublicKey.from_public_bytes(epk))
        m_ss = mlkem.MLKEM768PrivateKey.from_seed_bytes(_unb64(private["mlkem768_seed"])).decapsulate(kem_ct)
        return AESGCM(_derive(x_ss, m_ss, epk, kem_ct)).decrypt(_unb64(sealed["nonce"]), _unb64(sealed["ct"]), aad)
    except Exception as e:
        raise ValueError("could not decrypt") from e
