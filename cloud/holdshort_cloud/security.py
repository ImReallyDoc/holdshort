"""Passwords, tokens, two-factor codes, rate limits and webhook URL checks."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import secrets
import socket
import struct
import time
import urllib.parse


# ---- passwords (scrypt: memory-hard, in the standard library) ----------------
def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=2 ** 26, dklen=32)
    return f"scrypt$15$8$1${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def check_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, dk = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=2 ** int(n), r=int(r), p=int(p),
                             maxmem=2 ** 26, dklen=32)
        return hmac.compare_digest(got, base64.b64decode(dk))
    except Exception:
        return False


DUMMY_HASH = hash_password(secrets.token_urlsafe(12))  # equalizes timing for unknown emails


def password_problem(pw: str, email: str = "") -> str | None:
    if len(pw) < 10:
        return "Use at least 10 characters."
    if pw.lower() in {"password123", "1234567890", "qwertyuiop", "letmein123"} or (email and pw.lower() == email.lower()):
        return "That password is too easy to guess."
    return None


# ---- tokens --------------------------------------------------------------------
def new_token(n: int = 32) -> str:
    return secrets.token_urlsafe(n)


def token_hash(token: str) -> str:
    """Only hashes of session, device and enrollment tokens are stored: a database leak can't be replayed."""
    return hashlib.sha256(token.encode()).hexdigest()


def enroll_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no look-alike characters
    raw = "".join(secrets.choice(alphabet) for _ in range(16))
    return "-".join(raw[i:i + 4] for i in range(0, 16, 4))


# ---- two-factor (TOTP, RFC 6238) ------------------------------------------------
def totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _totp(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def totp_now(secret: str, at: float | None = None) -> str:
    return _totp(secret, int((at or time.time()) // 30))


def totp_ok(secret: str, code: str) -> bool:
    code = (code or "").strip().replace(" ", "")
    now = int(time.time() // 30)
    return any(hmac.compare_digest(_totp(secret, now + d), code) for d in (-1, 0, 1))


def totp_uri(secret: str, email: str) -> str:
    return f"otpauth://totp/Holdshort:{urllib.parse.quote(email)}?secret={secret}&issuer=Holdshort"


# ---- rate limiting ------------------------------------------------------------
def rate_limited(db, key: str, limit: int, window: float) -> bool:
    now = time.time()
    db.run("DELETE FROM rate WHERE ts < ?", now - 86400)
    n = db.one("SELECT COUNT(*) AS n FROM rate WHERE key=? AND ts > ?", key, now - window)["n"]
    if n >= limit:
        return True
    db.run("INSERT INTO rate (key, ts) VALUES (?,?)", key, now)
    return False


# ---- webhook URLs: block requests into private networks (SSRF) ----------------
def webhook_problem(url: str) -> str | None:
    if not url:
        return None
    p = urllib.parse.urlparse(url)
    if p.scheme != "https" or not p.hostname:
        return "Webhook must be an https:// URL."
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return "That webhook host can't be found."
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return "Webhooks can't point at private or internal addresses."
    return None


def post_webhook(url: str, body: bytes, timeout: float = 5) -> int | None:
    """POST to a customer's webhook. Returns the HTTP status, or None if it wasn't sent.

    The address is looked up once, checked, and then that exact address is used for the connection, so a
    DNS answer that changes between the check and the request can't steer us to an internal machine. TLS
    still verifies the certificate against the host name. Redirects are not followed: a public page that
    redirects to an internal address would otherwise get around the check."""
    import http.client
    import ssl
    p = urllib.parse.urlparse(url)
    if p.scheme != "https" or not p.hostname:
        return None
    port = p.port or 443
    try:
        infos = socket.getaddrinfo(p.hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return None
    addrs = [info[4][0] for info in infos]
    for a in addrs:
        ip = ipaddress.ip_address(a)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return None
    if not addrs:
        return None
    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(p.hostname, port, timeout=timeout, context=ctx)
    try:
        raw = socket.create_connection((addrs[0], port), timeout=timeout)
        conn.sock = ctx.wrap_socket(raw, server_hostname=p.hostname)
        conn.request("POST", (p.path or "/") + (f"?{p.query}" if p.query else ""), body,
                     {"Content-Type": "application/json", "User-Agent": "holdshort-cloud"})
        return conn.getresponse().status
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


# ---- encryption at rest ---------------------------------------------------------
class Vault:
    """AES-256-GCM for sensitive columns (request arguments, activity details).
    A stolen database file is useless without the data key, which lives outside it."""
    PREFIX = "enc:v1:"

    def __init__(self, key: bytes):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.aes = AESGCM(key)

    def enc(self, text: str) -> str:
        nonce = secrets.token_bytes(12)
        return self.PREFIX + base64.b64encode(nonce + self.aes.encrypt(nonce, text.encode(), b"holdshort")).decode()

    def dec(self, value) -> str:
        if not isinstance(value, str) or not value.startswith(self.PREFIX):
            return value or ""
        raw = base64.b64decode(value[len(self.PREFIX):])
        try:
            return self.aes.decrypt(raw[:12], raw[12:], b"holdshort").decode()
        except Exception:
            return "{}"
