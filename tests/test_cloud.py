"""Holdshort Cloud: web app security, enrollment, signed policy, events, approvals, billing, and the full agent loop."""
import hashlib
import hmac
import http.cookiejar
import json
import os
import re
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

pytest.importorskip("starlette")
uvicorn = pytest.importorskip("uvicorn")
from holdshort import pqsig  # noqa: E402

if not pqsig.available():
    pytest.skip("cryptography with ML-DSA not installed", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cloud"))
from holdshort_cloud import security  # noqa: E402
from holdshort_cloud.app import create_app  # noqa: E402
from holdshort_cloud.config import Settings  # noqa: E402


CURRENT = {}


def outbox_code(email, kind):
    """Read the newest code sent to `email` (development outbox; real deployments send email/SMS)."""
    db = CURRENT["app"].state.db
    row = db.one("SELECT subject, body FROM outbox WHERE recipient=? AND subject LIKE ? ORDER BY id DESC LIMIT 1",
                 email, f"%{kind} code%")
    return re.search(r"(\d{6})", row["subject"]).group(1) if row else None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def cloud(tmp_path, monkeypatch):
    def start(**env):
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        port = free_port()
        st = Settings(data_dir=tmp_path / f"cloud-{port}", public_url=f"http://127.0.0.1:{port}")
        st.dist_dir = tmp_path / "dist"
        st.dist_dir.mkdir(exist_ok=True)
        app = create_app(st)
        CURRENT["app"] = app
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        threading.Thread(target=server.run, daemon=True).start()
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.02)
        servers.append(server)
        return st.public_url, app, st
    servers = []
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "device"))
    monkeypatch.setenv("HOLDSHORT_MANAGED_POLICY", str(tmp_path / "none.toml"))
    yield start
    for s in servers:
        s.should_exit = True


class Browser:
    def __init__(self, base, email="owner@acme.com"):
        self.base = base
        self.email = email
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""

    def req(self, method, path, data=None, json_body=None, headers=None):
        h = dict(headers or {})
        body = None
        if json_body is not None:
            body, h["Content-Type"] = json.dumps(json_body).encode(), "application/json"
        elif data is not None:
            body = urllib.parse.urlencode(data, doseq=True).encode()
            h["Content-Type"] = "application/x-www-form-urlencoded"
        r = urllib.request.Request(self.base + path, data=body, method=method, headers=h)
        try:
            with self.op.open(r) as resp:
                text, status, hdrs = resp.read().decode(), resp.status, resp.headers
        except urllib.error.HTTPError as e:
            text, status, hdrs = e.read().decode(), e.code, e.headers
        m = re.search(r'name="csrf" content="([^"]+)"', text) or re.search(r'name="csrf" value="([^"]+)"', text)
        if m:
            self.csrf = m.group(1)
        return status, text, hdrs

    def get(self, path):
        return self.req("GET", path)

    def post(self, path, **data):
        data.setdefault("csrf", self.csrf)
        return self.req("POST", path, data=data)

    def signup(self, email="owner@acme.com", company="Acme Dental", pw="correct horse battery", verify=True):
        r = self.req("POST", "/signup", data={"email": email, "company": company, "password": pw})
        if not verify or "Check your email" not in r[1]:
            return r
        return self.req("POST", "/verify", data={"code": outbox_code(email, "email verification")})

    def login(self, email="owner@acme.com", pw="correct horse battery", headers=None, trust=False):
        r = self.req("POST", "/login", data={"email": email, "password": pw}, headers=headers)
        if "Confirm it" not in r[1]:
            return r
        data = {"code": outbox_code(email, "sign-in") or ""}
        if 'name="location_code"' in r[1]:
            data["location_code"] = outbox_code(email, "new-location sign-in")
        if trust:
            data["trust"] = "1"
        return self.req("POST", "/login/2fa", data=data, headers=headers)

    def sudo(self, next_path="/app"):
        """Pass the 'confirm it's you' step (code emailed for email-2FA accounts)."""
        self.req("GET", f"/app/confirm?next={next_path}")
        return self.req("POST", f"/app/confirm?next={next_path}", data={"csrf": self.csrf,
                        "code": outbox_code(self.email, "confirmation")})

    def new_code(self):
        self.get("/app/devices")
        st, text, _ = self.post("/app/devices")
        m = re.search(r"--connect ([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})", text)
        return m.group(1) if m else None


def test_signup_login_headers_and_rate_limit(cloud):
    url, app, st = cloud()
    b = Browser(url)
    status, text, h = b.signup()
    assert status == 200 and "Acme Dental" in text and "Welcome" in text
    assert "default-src 'self'" in h["content-security-policy"] and h["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    anon = Browser(url)
    assert anon.req("POST", "/login", data={"email": "owner@acme.com", "password": "nope"})[0] == 401
    codes = [anon.req("POST", "/login", data={"email": "owner@acme.com", "password": "nope"})[0] for _ in range(9)]
    assert 429 in codes
    assert Browser(url).get("/app")[1].count("Log in") >= 1  # redirected to login when signed out


def test_csrf_required(cloud):
    url, *_ = cloud()
    b = Browser(url)
    b.signup()
    assert b.req("POST", "/app/devices", data={"csrf": "wrong"})[0] == 400
    assert b.req("POST", "/app/approvals/1/decide", json_body={"decision": "approve"})[0] == 403


def test_enroll_policy_events_and_tamper_detection(cloud):
    from holdshort.cloud import Client, CloudError, enroll, policy_cache_path, verified_policy_toml
    from holdshort.policy import Policy
    from holdshort.store import Store
    url, app, st = cloud()
    b = Browser(url)
    b.signup()
    code = b.new_code()
    assert code
    cfg = enroll(url, code)
    assert cfg["fingerprint"] in b.get("/security")[1]
    with pytest.raises(CloudError):
        enroll(url, code)  # single use

    c = Client(cfg)
    assert c.sync_policy() == 1
    toml, problem = verified_policy_toml()
    assert toml and not problem
    assert Policy.load(None).managed_source == "Holdshort Cloud policy"

    # Owner switches to the finance template; device picks up v2 with "delete" denied.
    b.get("/app/policy")
    assert b.post("/app/policy", template="finance", apply_template="1")[0] == 200
    assert c.sync_policy() == 2
    assert Policy.load(None).decide("x", "delete_invoice", {}).action == "deny"

    # Rollback protection: pretend we've seen v9 already.
    c.cfg["policy_version"] = 9
    with pytest.raises(CloudError, match="older policy"):
        c.sync_policy()
    c.cfg["policy_version"] = 2

    # Tampering with the cached policy file is caught at load time -> strict safe mode.
    cached = json.loads(policy_cache_path().read_text())
    cached["bundle"]["toml"] = cached["bundle"]["toml"].replace('high = "ask"', 'high = "allow"')
    policy_cache_path().write_text(json.dumps(cached))
    p = Policy.load(None)
    assert p.problems and "signature" in p.problems[0] and p.defaults["medium"] == "ask"
    c.sync_policy()

    # Events: signed batches, chain verified server-side, deduplicated.
    store = Store()
    for i in range(3):
        store.log("files", "call", f"t{i}", "allowed", "low", {"i": i})
    assert c.push_events(store) == 3
    db = app.state.db
    assert db.one("SELECT COUNT(*) n FROM events")["n"] == 3
    assert db.one("SELECT chain_ok FROM devices WHERE id=?", cfg["device_id"])["chain_ok"] == 1
    c.cfg["event_cursor"] = 0
    c.push_events(store)
    assert db.one("SELECT COUNT(*) n FROM events")["n"] == 3  # no duplicates

    # Edit an event on the device and resend: the cloud flags the audit trail.
    con = sqlite3.connect(store.path)
    con.execute("UPDATE events SET decision='denied' WHERE id=2")
    con.commit()
    c.cfg["event_cursor"] = 0
    c.push_events(store)
    assert db.one("SELECT chain_ok FROM devices WHERE id=?", cfg["device_id"])["chain_ok"] == 0

    # A stolen token without the device key can't post events.
    forged = {"events": [], "sig": pqsig.sign(pqsig.generate(), pqsig.canonical({"device": cfg["device_id"], "events": []}))}
    with pytest.raises(CloudError, match="signature"):
        c.call_sealed("/api/v1/events", forged)
    # Plain (unencrypted) reports are refused outright.
    with pytest.raises(CloudError, match="encrypted"):
        c.call("/api/v1/events", "POST", {"events": []})
    # Activity details are encrypted at rest in the cloud database.
    raw = sqlite3.connect(str(st.data_dir / "cloud.db")).execute("SELECT detail FROM events LIMIT 1").fetchone()[0]
    assert raw.startswith("enc:v1:") and "allowed" not in raw


def test_approvals_roles_and_isolation(cloud):
    from holdshort.cloud import Client, enroll
    url, app, st = cloud()
    owner = Browser(url)
    owner.signup()
    c = Client(enroll(url, owner.new_code()))
    aid = c.create_approval("files", "delete_file", {"path": "q3.xlsx"}, "can delete things", 60)
    owner.get("/app/approvals")
    pend = json.loads(owner.get("/app/api/pending")[1])["pending"]
    assert pend[0]["tool"] == "delete_file" and pend[0]["args"] == {"path": "q3.xlsx"}

    # Another company can't see or decide it.
    other = Browser(url, "boss@globex.com")
    other.signup("boss@globex.com", "Globex")
    other.get("/app/approvals")
    assert json.loads(other.get("/app/api/pending")[1])["pending"] == []
    st_, body, _ = other.req("POST", f"/app/approvals/{aid}/decide", json_body={"decision": "approve"},
                             headers={"X-CSRF": other.csrf})
    assert json.loads(body)["ok"] is False
    dev_id = c.cfg["device_id"]
    assert other.get(f"/app/devices/{dev_id}")[0] == 404

    # A viewer on the same team can look but not decide.
    owner.sudo("/app/team")
    owner.get("/app/team")
    _, text, _ = owner.post("/app/team", email="viewer@acme.com", role="viewer")
    link = re.search(r"(http://[^<\s]+/invite/[A-Za-z0-9_\-]+)", text).group(1)
    viewer = Browser(url, "viewer@acme.com")
    viewer.req("POST", link.replace(url, ""), data={"password": "another long password"})
    viewer.req("POST", "/verify", data={"code": outbox_code("viewer@acme.com", "email verification")})
    viewer.get("/app/approvals")
    assert viewer.req("POST", f"/app/approvals/{aid}/decide", json_body={"decision": "approve"},
                      headers={"X-CSRF": viewer.csrf})[0] == 403

    assert c.approval_status(aid) == "pending"
    st_, body, _ = owner.req("POST", f"/app/approvals/{aid}/decide", json_body={"decision": "approve"},
                             headers={"X-CSRF": owner.csrf})
    assert json.loads(body)["ok"] is True
    assert c.approval_status(aid) == "approved"   # signed by the server, verified by the device


def test_mandatory_2fa_and_authenticator_upgrade(cloud):
    url, app, st = cloud()
    b = Browser(url)
    status, text, _ = b.req("POST", "/signup", data={"email": "owner@acme.com", "company": "Acme", "password": "correct horse battery"})
    assert "Check your email" in text
    assert "Overview" not in b.get("/app")[1]                       # can't use the app before verifying
    assert b.req("POST", "/verify", data={"code": "000000"})[0] == 401
    _, text, _ = b.req("POST", "/verify", data={"code": outbox_code("owner@acme.com", "email verification")})
    assert "Overview" in text

    # Every login needs a second factor, even from the original network.
    fresh = Browser(url)
    _, text, _ = fresh.req("POST", "/login", data={"email": "owner@acme.com", "password": "correct horse battery"})
    assert "Confirm it" in text and "Overview" not in fresh.get("/app")[1]
    assert fresh.req("POST", "/login/2fa", data={"code": "123456"})[0] == 401
    _, text, _ = fresh.req("POST", "/login/2fa", data={"code": outbox_code("owner@acme.com", "sign-in")})
    assert "Overview" in text

    # Switching to an authenticator app requires re-confirmation, then gives recovery codes.
    b.get("/app/settings")
    status, text, _ = b.post("/app/settings", action="totp_start")
    assert "Confirm it" in text                                       # sudo required
    b.sudo("/app/settings")
    b.get("/app/settings")
    _, text, _ = b.post("/app/settings", action="totp_start")
    secret = re.search(r'name="secret" value="([A-Z2-7]+)"', text).group(1)
    _, text, _ = b.post("/app/settings", action="totp_confirm", secret=secret, code=security.totp_now(secret))
    rc = re.search(r'id="rc">([^<]+)<', text).group(1).split()
    assert len(rc) == 10
    t2 = Browser(url)
    t2.req("POST", "/login", data={"email": "owner@acme.com", "password": "correct horse battery"})
    _, text, _ = t2.req("POST", "/login/2fa", data={"code": rc[0]})   # recovery code works once
    assert "Overview" in text
    t3 = Browser(url)
    t3.req("POST", "/login", data={"email": "owner@acme.com", "password": "correct horse battery"})
    assert t3.req("POST", "/login/2fa", data={"code": rc[0]})[0] == 401


def test_new_location_needs_an_email_code(cloud):
    url, app, st = cloud(HOLDSHORT_BEHIND_CLOUDFLARE="1")
    home = {"CF-Connecting-IP": "203.0.113.7"}
    b = Browser(url)
    b.req("POST", "/signup", data={"email": "owner@acme.com", "company": "Acme", "password": "correct horse battery"},
          headers=home)
    b.req("POST", "/verify", data={"code": outbox_code("owner@acme.com", "email verification")}, headers=home)
    # Switch to an authenticator so the email code below is purely the new-location check.
    app.state.db.run("UPDATE users SET mfa_method='totp', totp_secret=? WHERE email=?", "JBSWY3DPEHPK3PXP", "owner@acme.com")
    away = {"CF-Connecting-IP": "198.51.100.23"}
    x = Browser(url)
    _, text, _ = x.req("POST", "/login", data={"email": "owner@acme.com", "password": "correct horse battery"}, headers=away)
    assert 'name="location_code"' in text and "hasn't used before" in text
    code = security.totp_now("JBSWY3DPEHPK3PXP")
    assert x.req("POST", "/login/2fa", data={"code": code, "location_code": "000000"}, headers=away)[0] == 401
    _, text, _ = x.req("POST", "/login/2fa", data={"code": security.totp_now("JBSWY3DPEHPK3PXP"),
                       "location_code": outbox_code("owner@acme.com", "new-location sign-in")}, headers=away)
    assert "Overview" in text
    assert app.state.db.one("SELECT COUNT(*) n FROM outbox WHERE subject LIKE 'New sign-in%'")["n"] == 1
    # Home network only needs the normal second factor.
    h = Browser(url)
    _, text, _ = h.req("POST", "/login", data={"email": "owner@acme.com", "password": "correct horse battery"}, headers=home)
    assert 'name="location_code"' not in text


def test_password_reset_is_easy_but_secure(cloud):
    url, app, st = cloud()
    b = Browser(url)
    b.signup()
    db = app.state.db
    anon = Browser(url)
    r1 = anon.req("POST", "/forgot", data={"email": "owner@acme.com"})[1]
    r2 = anon.req("POST", "/forgot", data={"email": "nobody@nowhere.com"})[1]
    assert "reset link is on its way" in r1 and "reset link is on its way" in r2   # no account enumeration
    body = db.one("SELECT body FROM outbox WHERE subject='Reset your Holdshort password' ORDER BY id DESC")["body"]
    link = re.search(r"(/reset/[A-Za-z0-9_\-]+)", body).group(1)
    assert db.one("SELECT COUNT(*) n FROM resets")["n"] == 1 and link.split("/")[-1] not in json.dumps(db.all("SELECT * FROM resets"))
    assert anon.req("POST", link, data={"password": "short"})[0] == 400
    _, text, _ = anon.req("POST", link, data={"password": "brand new long passphrase"})
    assert "Password changed" in text
    assert anon.req("GET", link)[0] == 404                                         # single use
    assert "Overview" not in b.get("/app")[1]                                      # old sessions signed out
    assert "Overview" in Browser(url).login(pw="brand new long passphrase")[1]

    # With an authenticator app, the email link alone is not enough.
    db.run("UPDATE users SET mfa_method='totp', totp_secret=? WHERE email=?", "JBSWY3DPEHPK3PXP", "owner@acme.com")
    anon.req("POST", "/forgot", data={"email": "owner@acme.com"})
    time.sleep(0.01)
    body = db.one("SELECT body FROM outbox WHERE subject='Reset your Holdshort password' ORDER BY id DESC")["body"]
    link = re.search(r"(/reset/[A-Za-z0-9_\-]+)", body).group(1)
    assert anon.req("POST", link, data={"password": "another long passphrase", "code": "000000"})[0] == 401
    _, text, _ = anon.req("POST", link, data={"password": "another long passphrase",
                                              "code": security.totp_now("JBSWY3DPEHPK3PXP")})
    assert "Password changed" in text
    # Expired links are dead.
    anon.req("POST", "/forgot", data={"email": "owner@acme.com"})
    db.run("UPDATE resets SET expires=?", time.time() - 1)
    body = db.one("SELECT body FROM outbox WHERE subject='Reset your Holdshort password' ORDER BY id DESC")["body"]
    assert anon.req("GET", re.search(r"(/reset/[A-Za-z0-9_\-]+)", body).group(1))[0] == 404


def test_stolen_login_cannot_silently_loosen_policy(cloud):
    from holdshort.cloud import Client, enroll
    url, app, st = cloud()
    b = Browser(url)
    b.signup()
    c = Client(enroll(url, b.new_code()))
    assert c.sync_policy() == 1
    b.get("/app/policy")
    form = dict(medium="allow", high="allow", injection="log", timeout="120", retention="90", email_domain="",
                outside_email="ask", template="general")
    _, text, _ = b.post("/app/policy", **form)
    assert "Confirm it" in text                                           # loosening needs a fresh code
    b.sudo("/app/policy")
    b.get("/app/policy")
    _, text, _ = b.post("/app/policy", **form)
    assert "Scheduled, not applied yet" in text
    assert c.sync_policy() == 1                                            # devices still on the strict policy
    alert = app.state.db.one("SELECT subject, body FROM outbox WHERE subject LIKE '%LOOSENED%'")
    assert alert and "allow" in alert["body"]
    # Any admin can cancel it.
    pid = app.state.db.one("SELECT id FROM pending_policies")["id"]
    b.get("/app/policy")
    b.post("/app/policy", cancel_pending=str(pid))
    assert app.state.db.one("SELECT status FROM pending_policies")["status"] == "cancelled"
    # If nobody cancels, it applies after the delay.
    b.get("/app/policy")
    b.post("/app/policy", **form)
    app.state.db.run("UPDATE pending_policies SET effective=? WHERE status='waiting'", time.time() - 1)
    assert c.sync_policy() == 2
    # Tightening is immediate, no delay and no confirmation.
    b.get("/app/policy")
    b.post("/app/policy", **dict(form, high="deny", medium="ask", injection="block"))
    assert c.sync_policy() == 3


def test_device_removal_requires_confirmation(cloud):
    from holdshort.cloud import enroll
    url, app, st = cloud()
    b = Browser(url)
    b.signup()
    cfg = enroll(url, b.new_code())
    b.get(f"/app/devices/{cfg['device_id']}")
    _, text, _ = b.post(f"/app/devices/{cfg['device_id']}")
    assert "Confirm it" in text and app.state.db.one("SELECT revoked FROM devices")["revoked"] == 0
    b.sudo(f"/app/devices/{cfg['device_id']}")
    b.get(f"/app/devices/{cfg['device_id']}")
    b.post(f"/app/devices/{cfg['device_id']}")
    assert app.state.db.one("SELECT revoked FROM devices")["revoked"] == 1


def test_free_plan_device_limit(cloud):
    from holdshort.cloud import enroll
    url, *_ = cloud()
    b = Browser(url)
    b.signup()
    for _ in range(2):
        enroll(url, b.new_code())
    b.get("/app/devices")
    _, text, _ = b.post("/app/devices")
    assert "device limit" in text


def test_stripe_webhook_signature(cloud):
    url, app, st = cloud(STRIPE_SECRET_KEY="sk_test_x", STRIPE_WEBHOOK_SECRET="whsec_test")
    b = Browser(url)
    b.signup()
    org_id = app.state.db.one("SELECT id FROM orgs")["id"]
    payload = json.dumps({"type": "checkout.session.completed", "data": {"object": {
        "metadata": {"org_id": str(org_id), "plan": "business"}, "customer": "cus_1", "subscription": "sub_1"}}}).encode()
    t = str(int(time.time()))
    good = hmac.new(b"whsec_test", f"{t}.".encode() + payload, hashlib.sha256).hexdigest()

    def post(sig):
        r = urllib.request.Request(url + "/stripe/webhook", data=payload, method="POST",
                                   headers={"Stripe-Signature": sig, "Content-Type": "application/json"})
        try:
            return urllib.request.urlopen(r).status
        except urllib.error.HTTPError as e:
            return e.code
    assert post(f"t={t},v1={'0' * 64}") == 400
    assert app.state.db.one("SELECT plan FROM orgs")["plan"] == "free"
    assert post(f"t={t},v1={good}") == 200
    assert app.state.db.one("SELECT plan FROM orgs")["plan"] == "business"
    assert "Compliance report" in b.get("/app/report")[1] or "AI agent controls" in b.get("/app/report")[1]


def test_outbox_command_shows_codes_until_email_is_set_up(cloud, monkeypatch, capsys):
    """On a new server with no email provider yet, whoever runs it can still read sign-in codes."""
    from holdshort_cloud.__main__ import outbox
    url, app, st = cloud()
    monkeypatch.setenv("HOLDSHORT_CLOUD_DATA", str(st.data_dir))
    assert outbox(5) == 0 and "Nothing waiting" in capsys.readouterr().out
    Browser(url).signup(verify=False)
    assert outbox(5) == 0
    out = capsys.readouterr().out
    assert "owner@acme.com" in out and re.search(r"\b\d{6}\b", out)


def test_installers_are_safe_to_rerun_and_leave_path_alone_when_asked(cloud):
    url, app, st = cloud()
    b = Browser(url)
    sh, ps = b.get("/install.sh")[1], b.get("/install.ps1")[1]
    for text in (sh, ps):
        assert "HOLDSHORT_SKIP_PATH" in text and "HOLDSHORT_PYTHON" in text and "-m pip install" in text
    assert "sha256" in sh.lower() and "SHA256" in ps and "Get-FileHash" not in ps


def test_terms_and_privacy_pages_exist_and_say_when_they_are_drafts(cloud, monkeypatch):
    url, app, st = cloud()
    b = Browser(url)
    for path, title in (("/terms", "Terms of Service"), ("/privacy", "Privacy Policy")):
        code, text, _ = b.get(path)
        assert code == 200 and title in text and "Draft." in text          # nobody has reviewed them yet
    home = b.get("/")[1]
    assert 'href="/terms"' in home and 'href="/privacy"' in home
    assert 'href="/terms"' in b.get("/signup")[1]
    assert "cannot guarantee that every harmful action will be caught" in b.get("/terms")[1]
    url2, app2, st2 = cloud(HOLDSHORT_LEGAL_NAME="Acme Security LLC", HOLDSHORT_CONTACT_EMAIL="help@acme.example",
                            HOLDSHORT_GOVERNING_LAW="the State of Arkansas, USA", HOLDSHORT_LEGAL_REVIEWED="1")
    t = Browser(url2).get("/terms")[1]
    assert "Acme Security LLC" in t and "help@acme.example" in t and "State of Arkansas" in t and "Draft." not in t


def test_owner_can_delete_the_company_and_everything_in_it(cloud):
    from holdshort.cloud import Client, CloudError, enroll
    from holdshort.store import Store
    from holdshort_cloud.db import DB
    url, app, st = cloud()
    owner = Browser(url)
    owner.signup()
    c = Client(enroll(url, owner.new_code()))
    db = DB(st.data_dir / "cloud.db")
    oid = db.one("SELECT id FROM orgs")["id"]
    assert db.one("SELECT COUNT(*) n FROM devices WHERE org_id=?", oid)["n"] == 1

    owner.sudo("/app/settings")
    code, text, _ = owner.post("/app/settings", action="delete_org", confirm_name="wrong name")
    assert "type its name exactly" in text and db.one("SELECT COUNT(*) n FROM orgs")["n"] == 1

    db.run("UPDATE orgs SET stripe_sub='sub_1', sub_status='active' WHERE id=?", oid)   # a paid plan blocks deletion
    code, text, _ = owner.post("/app/settings", action="delete_org", confirm_name="Acme Dental")
    assert "Cancel it on the Billing page first" in text and db.one("SELECT COUNT(*) n FROM orgs")["n"] == 1
    db.run("UPDATE orgs SET sub_status='canceled' WHERE id=?", oid)

    owner.post("/app/settings", action="delete_org", confirm_name="Acme Dental")
    for table in ("orgs", "members", "devices", "policies", "events", "approvals", "sessions", "users", "admin_log"):
        assert db.one(f"SELECT COUNT(*) n FROM {table}")["n"] == 0, table
    assert owner.get("/app")[0] in (302, 303) or "Log in" in owner.get("/app")[1]      # signed out
    with pytest.raises(CloudError):
        c.heartbeat(Store())                                                           # the device's token is gone
    again = Browser(url)
    again.signup()                                                                     # the email address is free again
    assert db.one("SELECT COUNT(*) n FROM orgs")["n"] == 1


def test_deleting_a_company_needs_an_owner_and_a_fresh_confirmation(cloud):
    from holdshort_cloud.db import DB
    url, app, st = cloud()
    owner = Browser(url)
    owner.signup()
    db = DB(st.data_dir / "cloud.db")
    # signed in, but without the "confirm it's you" step: nothing is deleted
    owner.post("/app/settings", action="delete_org", confirm_name="Acme Dental")
    assert db.one("SELECT COUNT(*) n FROM orgs")["n"] == 1
    # an admin is not an owner
    db.run("UPDATE members SET role='admin'")
    owner.sudo("/app/settings")
    code, text, _ = owner.post("/app/settings", action="delete_org", confirm_name="Acme Dental")
    assert db.one("SELECT COUNT(*) n FROM orgs")["n"] == 1 and (code == 403 or "can't do that" in text)


def test_installer_and_agent_download(cloud):
    url, app, st = cloud()
    wheel = st.dist_dir / "holdshort-0.3.0-py3-none-any.whl"
    wheel.write_bytes(b"fake wheel bytes")
    b = Browser(url)
    assert url in b.get("/install.sh")[1] and url in b.get("/install.ps1")[1]
    meta = json.loads(b.get("/api/v1/agent")[1])
    assert meta["sha256"] == hashlib.sha256(b"fake wheel bytes").hexdigest()
    assert b.get(f"/download/{meta['wheel']}")[0] == 200
    assert b.get("/download/..%2Fcloud.db")[0] == 404


def test_webhook_ssrf_guard():
    assert security.webhook_problem("http://example.com/x")
    assert security.webhook_problem("https://127.0.0.1/hook")
    assert security.webhook_problem("https://localhost/hook")


def test_webhooks_go_only_to_the_address_that_was_checked(monkeypatch):
    """A public-looking host must not be able to steer the server to an internal machine, by a second
    DNS answer or by a redirect."""
    import inspect
    import socket as sk
    tried = []

    def lookup(answers):
        monkeypatch.setattr(sk, "getaddrinfo", lambda *a, **k: [(sk.AF_INET, sk.SOCK_STREAM, 6, "", (ip, 443)) for ip in answers])

    def connect(addr, timeout=None):
        tried.append(addr)
        raise OSError("no network in tests")
    monkeypatch.setattr(sk, "create_connection", connect)

    for internal in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.10", "0.0.0.0"):
        lookup([internal])
        assert security.post_webhook("https://hooks.example.com/x", b"{}") is None
    lookup(["93.184.216.34", "10.0.0.5"])            # one good answer does not excuse a bad one
    assert security.post_webhook("https://hooks.example.com/x", b"{}") is None
    assert tried == []                                # none of those were ever connected to
    assert security.post_webhook("http://hooks.example.com/x", b"{}") is None

    lookup(["93.184.216.34"])
    assert security.post_webhook("https://hooks.example.com/x", b"{}") is None    # connect fails in tests...
    assert tried == [("93.184.216.34", 443)]          # ...but it went to exactly the address that was checked
    src = inspect.getsource(security.post_webhook)
    assert "urlopen" not in src                       # plain http.client: redirects are never followed


def test_full_agent_loop_with_phone_approval(cloud, tmp_path):
    """Real proxy + demo MCP server; the agent's delete is approved from the web app."""
    from holdshort.cloud import enroll
    from holdshort.demo import Client as Agent
    url, app, st = cloud()
    owner = Browser(url)
    owner.signup()
    enroll(url, owner.new_code())
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    (Path(os.environ["HOLDSHORT_HOME"]) / "policy.toml").write_text("[notify]\ndesktop = false\n")
    agent = Agent(env)
    try:
        agent.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
        agent.notify("notifications/initialized")
        agent.request("tools/list")
        result = {}
        th = threading.Thread(target=lambda: result.setdefault("r", agent.call("delete_file", {"path": "notes.txt"})))
        th.start()
        owner.get("/app/approvals")
        aid = None
        for _ in range(100):
            pend = json.loads(owner.get("/app/api/pending")[1])["pending"]
            if pend:
                aid = pend[0]["id"]
                break
            time.sleep(0.1)
        assert aid, "approval never reached the web app"
        owner.req("POST", f"/app/approvals/{aid}/decide", json_body={"decision": "approve"}, headers={"X-CSRF": owner.csrf})
        th.join(30)
        assert "deleted notes.txt" in result["r"]
    finally:
        agent.close()
    db = app.state.db
    for _ in range(50):  # events are shipped on exit
        if db.one("SELECT COUNT(*) n FROM events WHERE decision='approved'")["n"]:
            break
        time.sleep(0.1)
    assert db.one("SELECT COUNT(*) n FROM events WHERE decision='approved'")["n"] >= 1


def test_website_attack_payloads(cloud):
    """XSS, SQL injection, cross-site posts, oversized bodies and spoofed client IPs."""
    from holdshort.cloud import enroll
    url, app, st = cloud()
    xss = '<script>alert(1)</script><img src=x onerror=alert(2)>'
    b = Browser(url)
    status, text, h = b.signup(company=xss)
    assert status == 200 and "<script>alert(1)</script>" not in text and "&lt;script&gt;" in text
    assert "script-src 'self'" in h["content-security-policy"] and "unsafe-inline" not in h["content-security-policy"].split("script-src")[1].split(";")[0]
    assert h["cache-control"] == "private, no-store"
    # A malicious device name can't inject markup either.
    enroll(url, b.new_code(), name='"><svg onload=alert(3)>')
    page = b.get("/app/devices")[1]
    assert "<svg onload" not in page and "&lt;svg onload" in page

    # SQL injection in login and signup fields is just text.
    for payload in ["' OR '1'='1' --", "owner@acme.com'; DROP TABLE users; --"]:
        assert Browser(url).req("POST", "/login", data={"email": payload, "password": payload})[0] in (401, 429)
    assert app.state.db.one("SELECT COUNT(*) n FROM users")["n"] == 1

    # Cross-site POST (even with a valid token) is refused by the Origin check.
    assert b.req("POST", "/app/devices", data={"csrf": b.csrf}, headers={"Origin": "https://evil.example"})[0] == 403
    assert Browser(url).req("POST", "/login", data={"email": "a@b.c", "password": "x"},
                            headers={"Origin": "https://evil.example"})[0] == 403   # login CSRF

    # Oversized bodies are rejected before parsing.
    try:
        assert b.req("POST", "/login", data={"email": "x" * 3_000_000, "password": "y"})[0] == 413
    except (urllib.error.URLError, ConnectionError):   # Windows reports the dropped connection directly
        pass  # the server refused and closed the connection before reading the body: also a rejection

    # security.txt is published.
    assert "Contact:" in b.get("/.well-known/security.txt")[1]


def test_cloudflare_client_ip_is_only_trusted_when_configured(cloud):
    url, app, st = cloud()
    # Not behind Cloudflare: a spoofed CF-Connecting-IP must not let an attacker dodge the login rate limit.
    codes = [Browser(url).req("POST", "/login", data={"email": "v@x.com", "password": "wrong"},
                              headers={"CF-Connecting-IP": f"10.0.0.{i}"})[0] for i in range(10)]
    assert 429 in codes


def test_password_change_signs_out_other_sessions(cloud):
    url, *_ = cloud()
    a = Browser(url)
    a.signup()
    other = Browser(url)
    other.login()
    assert "Overview" in other.get("/app")[1]
    a.get("/app/settings")
    _, text, _ = a.post("/app/settings", action="password", current_password="correct horse battery",
                        new_password="an even longer passphrase")
    assert "Password changed" in text
    assert "Overview" not in other.get("/app")[1]


def test_phone_approval_can_grant_an_hour(cloud):
    from holdshort.cloud import Client, enroll
    url, *_ = cloud()
    owner = Browser(url)
    owner.signup()
    c = Client(enroll(url, owner.new_code()))
    aid = c.create_approval("files", "delete_file", {"path": "a"}, "can delete things", 60)
    owner.get("/app/approvals")
    owner.req("POST", f"/app/approvals/{aid}/decide", json_body={"decision": "approve", "minutes": 60},
              headers={"X-CSRF": owner.csrf})
    assert c.approval_answer(aid) == ("approved", 60)   # signed by the server; the device then skips questions for an hour


def test_kill_switch_from_the_web(cloud):
    """Freeze is instant (no re-login); unfreeze needs 'confirm it's you'; old answers can't be replayed."""
    from holdshort.cloud import Client, CloudError, enroll
    from holdshort.store import Store
    url, app, st = cloud()
    owner = Browser(url)
    owner.signup()
    c = Client(enroll(url, owner.new_code()))
    store = Store()
    c.sync_control(store)
    assert not store.frozen()
    stale = c.call("/api/v1/control")  # an old "not frozen" answer an attacker might replay later

    owner.get("/app")
    status, _, _ = owner.post("/app/freeze", scope="all", reason="weird emails going out")
    assert status in (200, 303)
    c.sync_control(store)
    assert store.frozen()["source"] == "cloud" and "weird emails" in store.frozen()["reason"]

    # Replaying the stale answer can't lift it.
    c.call = lambda *a, **k: stale
    with pytest.raises(CloudError):
        c.sync_control(store)
    assert store.frozen()
    del c.call

    # Unfreeze without confirming identity is bounced to the confirm page.
    _, text, _ = owner.post("/app/unfreeze", scope="all")
    assert "Confirm it" in text
    c.sync_control(store)
    assert store.frozen()
    owner.sudo("/app")
    owner.get("/app")
    owner.post("/app/unfreeze", scope="all")
    c.sync_control(store)
    assert not store.frozen()
    assert any("agents_frozen" == r["action"] for r in app.state.db.all("SELECT action FROM admin_log"))


def test_canary_freeze_is_only_lifted_on_purpose(cloud):
    from holdshort.cloud import Client, enroll
    from holdshort.store import Store
    url, app, st = cloud()
    owner = Browser(url)
    owner.signup()
    c = Client(enroll(url, owner.new_code()))
    store = Store()
    store.freeze("used a canary secret", "canary in files/http")
    dev = c.cfg["device_id"]
    owner.sudo(f"/app/devices/{dev}")
    owner.get(f"/app/devices/{dev}")
    owner.post("/app/freeze", scope=str(dev))
    owner.post("/app/unfreeze", scope=str(dev))          # unfreezing the cloud freeze alone...
    c.sync_control(store)
    assert store.frozen()                                  # ...doesn't lift the canary freeze
    owner.post("/app/unfreeze", scope=str(dev), clear_local="1")
    c.sync_control(store)
    assert not store.frozen()


def test_policy_page_shows_its_version(cloud):
    """Regression: a layout variable shadowed the policy, so the page said 'Version , saved never'."""
    url, app, st = cloud()
    b = Browser(url)
    b.signup()
    _, text, _ = b.get("/app/policy")
    assert "Version 1, saved" in text and "[defaults]" in text
    assert 'class="item on" href="/app/policy"' in text or "on" in re.search(r'<a class="item ([^"]*)" href="/app/policy"', text).group(1)


def test_a_posted_body_is_read_before_an_early_answer_is_sent():
    """A handler that answers before reading what was posted (a redirect to "confirm it's you") must not leave the body
    unread: on Windows the connection is reset and the answer lost. Seen once in the Windows test run of 0.13.0."""
    import asyncio
    from holdshort_cloud.app import SecurityHeaders
    order = []
    chunks = [{"type": "http.request", "body": b"csrf=abc&", "more_body": True}, {"type": "http.request", "body": b"x=1", "more_body": False}]

    async def receive():
        order.append("read")
        return chunks.pop(0)

    async def send(message):
        order.append(message["type"])

    async def answers_early(scope, receive, send):          # never touches the body
        await send({"type": "http.response.start", "status": 303, "headers": [(b"location", b"/app/confirm")]})
        await send({"type": "http.response.body", "body": b""})

    async def reads_first(scope, receive, send):
        while (await receive()).get("more_body"):
            pass
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    scope = {"type": "http", "method": "POST", "path": "/app/devices/1", "headers": [(b"content-length", b"12")]}
    asyncio.run(SecurityHeaders(answers_early, https=False, origin="http://x")(scope, receive, send))
    assert order == ["read", "read", "http.response.start", "http.response.body"]
    order.clear()
    chunks[:] = [{"type": "http.request", "body": b"csrf=abc&x=1", "more_body": False}]
    asyncio.run(SecurityHeaders(reads_first, https=False, origin="http://x")(scope, receive, send))
    assert order == ["read", "http.response.start", "http.response.body"]          # read once, by the handler; not again
    order.clear()
    asyncio.run(SecurityHeaders(answers_early, https=False, origin="http://x")(
        {"type": "http", "method": "GET", "path": "/", "headers": []}, receive, send))
    assert order == ["http.response.start", "http.response.body"]                  # nothing was posted: nothing to wait for


def test_addresses_and_answers_that_make_no_sense_are_refused_not_crashed_on(cloud):
    url, app, st = cloud()
    b = Browser(url)
    b.signup()
    # a twenty-digit id is a valid address; asking the database about it used to be a server error
    assert b.get("/app/devices/99999999999999999999")[0] == 404
    b.get("/app/approvals")
    for body in (b"{", b"[]", b'{"decision": "approve", "minutes": "soon"}', b'"x"'):
        r = urllib.request.Request(url + "/app/approvals/99999999999999999999/decide", data=body, method="POST",
                                   headers={"Content-Type": "application/json", "X-CSRF": b.csrf})
        try:
            status = b.op.open(r).status
        except urllib.error.HTTPError as e:
            status = e.code
        assert status == 400, (body, status)
    r = urllib.request.Request(url + "/app/approvals/99999999999999999999/decide", data=b'{"decision": "approve"}', method="POST",
                               headers={"Content-Type": "application/json", "X-CSRF": b.csrf})
    assert json.loads(b.op.open(r).read()) == {"ok": False}


def test_early_access_gives_the_team_plan_free_and_charges_nothing(cloud):
    url, app, st = cloud()
    b = Browser(url)
    status, text, _ = b.get("/pricing")
    assert "free and open source" in text and "Join early access" in text and "/signup?plan=team" in text
    status, text, _ = b.get("/signup?plan=team")
    assert 'name="plan" value="team"' in text and "Early access to Team" in text
    b.req("POST", "/signup", data={"email": "owner@acme.com", "company": "Acme", "password": "correct horse battery", "plan": "team"})
    b.req("POST", "/verify", data={"code": outbox_code("owner@acme.com", "email verification")})
    org = app.state.db.one("SELECT * FROM orgs WHERE name='Acme'")
    assert org["plan"] == "team" and org["sub_status"] == "early_access" and not org["stripe_customer"]
    from holdshort_cloud import billing
    assert billing.plan(dict(org))["devices"] == 100
    status, text, _ = b.get("/app/billing")
    assert "free during early access" in text
    c = Browser(url, "other@beta.com")
    c.req("POST", "/signup", data={"email": "other@beta.com", "company": "Beta", "password": "correct horse battery", "plan": "nonsense"})
    assert app.state.db.one("SELECT plan, sub_status FROM orgs WHERE name='Beta'")["plan"] == "free"
