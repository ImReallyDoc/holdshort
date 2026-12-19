"""Account protection: verification codes, email/SMS delivery, known locations, recovery codes,
and the rule that loosening a policy takes time and tells everyone.

Threat: someone steals an owner's password (phishing, reuse) and tries to switch Holdshort's
protections off. Defenses, in order:
  1. Two-factor sign-in is mandatory for everyone (authenticator app, email or text).
  2. A sign-in from a new network also needs a code sent to the account's email (or phone).
  3. Sensitive actions (loosening policy, removing devices, changing 2FA, adding owners,
     webhooks) require a fresh code, even inside a signed-in session.
  4. Loosening the policy is delayed (24 h by default) and every owner and admin is emailed,
     so a takeover can be spotted and cancelled before it takes effect. Tightening is instant.
  5. Devices keep any local organization policy as a floor the cloud can't loosen.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import smtplib
import ssl
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage

from . import security

CODE_TTL = 600          # verification codes live 10 minutes
CODE_ATTEMPTS = 5
RESET_TTL = 1800        # password-reset links live 30 minutes
SUDO_TTL = 600          # a fresh code unlocks sensitive actions for 10 minutes
TRUST_DAYS = 30


# ---- delivery ---------------------------------------------------------------------
class Messenger:
    """Email over SMTP (TLS, certificate verified) and SMS over Twilio. Without settings,
    messages go to an outbox table (development and tests), never silently dropped."""

    def __init__(self, settings, db):
        import os
        self.db = db
        self.smtp = {k: os.environ.get(f"SMTP_{k.upper()}", "") for k in ("host", "port", "user", "password", "from")}
        self.twilio = {k: os.environ.get(f"TWILIO_{k.upper()}", "") for k in ("sid", "token", "from")}
        self.public_url = settings.public_url

    @property
    def sms_available(self) -> bool:
        return bool(self.twilio["sid"] and self.twilio["token"] and self.twilio["from"])

    def _outbox(self, channel: str, to: str, subject: str, body: str) -> None:
        self.db.run("INSERT INTO outbox (ts, channel, recipient, subject, body) VALUES (?,?,?,?,?)",
                    time.time(), channel, to, subject, body)

    def email(self, to: str, subject: str, body: str) -> None:
        if not self.smtp["host"]:
            return self._outbox("email", to, subject, body)
        msg = EmailMessage()
        msg["From"] = self.smtp["from"] or f"Holdshort <no-reply@{urllib.parse.urlparse(self.public_url).hostname}>"
        msg["To"], msg["Subject"] = to, subject
        msg.set_content(body)
        ctx = ssl.create_default_context()
        port = int(self.smtp["port"] or 587)
        with (smtplib.SMTP_SSL(self.smtp["host"], port, context=ctx, timeout=10) if port == 465
              else smtplib.SMTP(self.smtp["host"], port, timeout=10)) as s:
            if port != 465:
                s.starttls(context=ctx)
            if self.smtp["user"]:
                s.login(self.smtp["user"], self.smtp["password"])
            s.send_message(msg)

    def sms(self, to: str, body: str) -> None:
        if not self.sms_available:
            return self._outbox("sms", to, "", body)
        sid, token = self.twilio["sid"], self.twilio["token"]
        data = urllib.parse.urlencode({"To": to, "From": self.twilio["from"], "Body": body}).encode()
        req = urllib.request.Request(f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json", data=data,
                                     method="POST")
        import base64
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{sid}:{token}".encode()).decode())
        urllib.request.urlopen(req, timeout=10).close()


# ---- one-time codes ----------------------------------------------------------------
def _code_hash(user_id: int, purpose: str, code: str) -> str:
    return hashlib.sha256(f"{user_id}|{purpose}|{code}".encode()).hexdigest()


def issue_code(db, user_id: int, purpose: str) -> str:
    code = f"{secrets.randbelow(1_000_000):06d}"
    db.run("DELETE FROM codes WHERE user_id=? AND purpose=?", user_id, purpose)
    db.run("INSERT INTO codes (user_id, purpose, code_hash, expires, attempts) VALUES (?,?,?,?,0)",
           user_id, purpose, _code_hash(user_id, purpose, code), time.time() + CODE_TTL)
    return code


def check_code(db, user_id: int, purpose: str, code: str) -> bool:
    row = db.one("SELECT * FROM codes WHERE user_id=? AND purpose=? AND expires>?", user_id, purpose, time.time())
    if not row or row["attempts"] >= CODE_ATTEMPTS:
        return False
    db.run("UPDATE codes SET attempts=attempts+1 WHERE id=?", row["id"])
    ok = hmac.compare_digest(row["code_hash"], _code_hash(user_id, purpose, (code or "").strip().replace(" ", "")))
    if ok:
        db.run("DELETE FROM codes WHERE id=?", row["id"])  # single use
    return ok


def send_code(db, messenger: Messenger, user: dict, purpose: str, channel: str | None = None) -> str:
    """Send a code by the user's chosen channel. Returns a human description of where it went."""
    code = issue_code(db, user["id"], purpose)
    what = {"login": "sign-in", "location": "new-location sign-in", "verify": "email verification",
            "sudo": "confirmation", "reset": "password reset"}.get(purpose, "verification")
    channel = channel or ("sms" if user.get("mfa_method") == "sms" and user.get("phone") else "email")
    if channel == "sms":
        messenger.sms(user["phone"], f"Holdshort {what} code: {code}. It expires in 10 minutes. Never share it.")
        return f"a text to {mask_phone(user['phone'])}"
    messenger.email(user["email"], f"Your Holdshort {what} code: {code}",
                    f"Your Holdshort {what} code is {code}\n\nIt expires in 10 minutes. If you didn't try to sign in, "
                    f"change your password now: {messenger.public_url}/forgot\n")
    return f"an email to {mask_email(user['email'])}"


def verify_mfa(db, user: dict, code: str, purpose: str = "login") -> bool:
    """Check a second factor: authenticator code, emailed/texted code, or a one-time recovery code."""
    if user.get("mfa_method") == "totp" and user.get("totp_secret") and security.totp_ok(user["totp_secret"], code):
        return True
    if check_code(db, user["id"], purpose, code):
        return True
    return use_recovery_code(db, user["id"], code)


def mask_email(e: str) -> str:
    name, _, dom = e.partition("@")
    return (name[:2] + "•••@" + dom) if dom else "your email"


def mask_phone(p: str) -> str:
    return "•••" + p[-4:] if p and len(p) >= 4 else "your phone"


# ---- recovery codes ------------------------------------------------------------
def new_recovery_codes(db, user_id: int) -> list[str]:
    codes = ["-".join(secrets.token_hex(3) for _ in range(2)) for _ in range(10)]
    db.run("DELETE FROM recovery_codes WHERE user_id=?", user_id)
    for c in codes:
        db.run("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?,?)", user_id, security.token_hash(c))
    return codes


def use_recovery_code(db, user_id: int, code: str) -> bool:
    code = (code or "").strip().lower()
    if len(code) != 13:
        return False
    return db.run("DELETE FROM recovery_codes WHERE user_id=? AND code_hash=?", user_id, security.token_hash(code)) == 1


# ---- known locations ---------------------------------------------------------
def network_of(ip: str) -> str:
    """Group addresses by network (IPv4 /24, IPv6 /64) so a changing home or office IP isn't 'new'."""
    try:
        a = ipaddress.ip_address(ip)
        return str(ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 64}", strict=False))
    except ValueError:
        return ip


def is_known(db, user_id: int, ip: str) -> bool:
    return bool(db.one("SELECT 1 FROM known_locations WHERE user_id=? AND network=?", user_id, network_of(ip)))


def remember_location(db, user_id: int, ip: str, agent: str) -> None:
    db.run("INSERT OR IGNORE INTO known_locations (user_id, network, first_ip, user_agent, first_seen) VALUES (?,?,?,?,?)",
           user_id, network_of(ip), ip, agent[:200], time.time())


# ---- trusted devices ("don't ask again on this browser for 30 days") ----------------
def trust_token(secret: str, user_id: int, pw_hash: str) -> str:
    exp = int(time.time() + TRUST_DAYS * 86400)
    # Tied to the password hash: changing or resetting the password revokes every trusted browser.
    mac = hmac.new(secret.encode(), f"trust|{user_id}|{exp}|{pw_hash}".encode(), hashlib.sha256).hexdigest()
    return f"{user_id}.{exp}.{mac}"


def trusted(secret: str, token: str | None, user_id: int, pw_hash: str) -> bool:
    try:
        uid, exp, mac = (token or "").split(".")
        if int(uid) != user_id or int(exp) < time.time():
            return False
        good = hmac.new(secret.encode(), f"trust|{user_id}|{exp}|{pw_hash}".encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(good, mac)
    except ValueError:
        return False


# ---- policy loosening detection ---------------------------------------------------
_STRICT = {"allow": 0, "ask": 1, "deny": 2}
_INJ = {"log": 0, "warn": 1, "block": 2}


def loosens(old: dict, new: dict) -> list[str]:
    """Plain-English list of the ways `new` is weaker than `old` (empty = same or stricter)."""
    why = []
    for k, label in (("high", "deleting/sending/paying actions"), ("medium", "file-changing actions")):
        if _STRICT[new[k]] < _STRICT[old[k]]:
            why.append(f"{label}: {old[k]} → {new[k]}")
    if _INJ[new["injection"]] < _INJ[old["injection"]]:
        why.append(f"hidden-instruction handling: {old['injection']} → {new['injection']}")
    if _STRICT.get(new.get("outside_email", "ask"), 1) < _STRICT.get(old.get("outside_email", "ask"), 1):
        why.append(f"outside email: {old.get('outside_email')} → {new.get('outside_email')}")
    if int(new["timeout"]) > int(old["timeout"]):
        why.append(f"approval wait: {old['timeout']}s → {new['timeout']}s")
    old_rules = {(r["tool"], r.get("server", "*")): r["action"] for r in old.get("rules", [])}
    new_rules = {(r["tool"], r.get("server", "*")): r["action"] for r in new.get("rules", [])}
    for key, act in old_rules.items():
        if key not in new_rules and act != "allow":
            why.append(f"rule removed: {key[0]} ({act})")
        elif key in new_rules and _STRICT[new_rules[key]] < _STRICT[act]:
            why.append(f"rule {key[0]}: {act} → {new_rules[key]}")
    for key, act in new_rules.items():
        if key not in old_rules and act == "allow":
            why.append(f"new allow rule: {key[0]}")
    return why


def notify_admins(db, messenger: Messenger, org_id: int, subject: str, body: str) -> None:
    for m in db.all("SELECT u.email FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? "
                    "AND m.role IN ('owner','admin')", org_id):
        messenger.email(m["email"], subject, body)
