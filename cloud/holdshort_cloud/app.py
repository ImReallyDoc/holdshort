"""Holdshort Cloud web app: website, customer dashboard, and the API agents talk to."""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import os
import re
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from holdshort import pqsig
from holdshort.store import _event_hash

from . import __version__, accounts, billing, policies, security
from .config import Settings
from .db import DB

HERE = Path(__file__).parent
ROLES = {"viewer": 0, "admin": 1, "owner": 2}
SESSION_DAYS = 14
MAX_BODY = 1_000_000


def row_id(request) -> int:
    """The number in the address, or -1 (which matches no row) when it is bigger than the database can hold: a number
    of twenty digits is a valid address, and asking the database about it was a server error instead of "not found"."""
    n = int(request.path_params["id"])
    return n if 0 <= n < 2 ** 63 else -1


def create_app(settings: Settings | None = None) -> Starlette:
    S = settings or Settings()
    db = DB(S.data_dir / "cloud.db")
    server_key = S.server_key()
    server_pub = pqsig.public_of(server_key)
    server_fp = pqsig.fingerprint(server_pub)
    server_kem = S.server_kem()
    kem_pub = pqsig.kem_public(server_kem)
    kem_sig = pqsig.sign(server_key, pqsig.canonical(kem_pub))  # binds the encryption key to the signing key
    vault = security.Vault(S.data_key())
    COOKIE = "__Host-holdshort" if S.https else "holdshort_session"
    messenger = accounts.Messenger(S, db)
    loosen_delay = float(os.environ.get("HOLDSHORT_LOOSEN_DELAY_HOURS", "24"))

    def accounts_breached(pw: str) -> str | None:
        """Optional: refuse passwords seen in public breaches (HIBP k-anonymity: only 5 hash chars leave)."""
        if os.environ.get("HOLDSHORT_HIBP") != "1":
            return None
        h = hashlib.sha1(pw.encode(), usedforsecurity=False).hexdigest().upper()   # the format the breach list uses
        try:
            with urllib.request.urlopen(f"https://api.pwnedpasswords.com/range/{h[:5]}", timeout=4) as r:
                if any(line.split(":")[0] == h[5:] for line in r.read().decode().splitlines()):
                    return "That password has appeared in a data breach. Choose a different one."
        except Exception:
            pass
        return None
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.globals.update(plans=billing.PLANS, version=__version__, fingerprint=server_fp,
                                 public_url=S.public_url, templates_list=policies.TEMPLATES, early_access=S.early_access)
    templates.env.filters["ago"] = _ago
    templates.env.filters["when"] = lambda ts: time.strftime("%b %d, %H:%M UTC", time.gmtime(ts or 0))
    templates.env.filters["fromjson"] = lambda s: json.loads(vault.dec(s) or "{}") if s else {}

    # ---- helpers ------------------------------------------------------------
    def render(request: Request, name: str, ctx: dict | None = None, status: int = 200):
        return templates.TemplateResponse(request, name, ctx or {}, status_code=status)

    def admin_log(org_id, user_id, action: str, detail: dict | None = None) -> None:
        last = db.one("SELECT hash FROM admin_log ORDER BY id DESC LIMIT 1")
        prev = last["hash"] if last else "genesis"
        ts = time.time()
        d = json.dumps(detail or {}, sort_keys=True)
        h = hashlib.sha256(json.dumps([prev, ts, org_id, user_id, action, d]).encode()).hexdigest()
        db.run("INSERT INTO admin_log (org_id, user_id, ts, action, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
               org_id, user_id, ts, action, d, prev, h)

    def set_session(resp: Response, user_id: int, org_id: int | None, stage: str | None = None,
                    request: Request | None = None) -> None:
        """stage: None = fully signed in; 'verify_email' / 'mfa' / 'mfa+location' = halfway through sign-in."""
        token = security.new_token()
        db.run("INSERT INTO sessions (token_hash, user_id, org_id, csrf, created, expires, mfa_pending, stage, ip, user_agent) "
               "VALUES (?,?,?,?,?,?,?,?,?,?)", security.token_hash(token), user_id, org_id, security.new_token(16),
               time.time(), time.time() + (SESSION_DAYS * 86400 if stage is None else 900), int(stage is not None),
               stage, client_ip(request) if request else None,
               (request.headers.get("user-agent", "")[:200] if request else None))
        resp.set_cookie(COOKIE, token, max_age=SESSION_DAYS * 86400, httponly=True, secure=S.https,
                        samesite="lax", path="/")

    def session(request: Request, stages: tuple = (None,)) -> dict | None:
        token = request.cookies.get(COOKIE)
        if not token:
            return None
        s = db.one("SELECT * FROM sessions WHERE token_hash=? AND expires > ?", security.token_hash(token), time.time())
        if not s or s["stage"] not in stages:
            return None
        user = db.one("SELECT id, email, name, totp_secret, pw_hash, email_verified, mfa_method, phone FROM users WHERE id=?",
                      s["user_id"])
        if not user:
            return None
        user["mfa_method"] = user["mfa_method"] or "email"
        orgs = db.all("SELECT o.*, m.role FROM orgs o JOIN members m ON m.org_id=o.id WHERE m.user_id=? ORDER BY o.name",
                      user["id"])
        org = next((o for o in orgs if o["id"] == s["org_id"]), orgs[0] if orgs else None)
        return {"s": s, "user": user, "org": org, "orgs": orgs, "role": org["role"] if org else None,
                "csrf": s["csrf"], "plan": billing.plan(org) if org else None,
                "sudo": bool(s["sudo_until"] and s["sudo_until"] > time.time())}

    def need(request: Request, role: str = "viewer", sudo: bool = False):
        ctx = session(request)
        if not ctx or not ctx["org"]:
            pending = session(request, stages=("verify_email", "mfa", "mfa+location"))
            if pending:
                return None, RedirectResponse("/verify" if pending["s"]["stage"] == "verify_email" else "/login/2fa", 303)
            return None, RedirectResponse("/login", 303)
        if ROLES[ctx["role"]] < ROLES[role]:
            return None, render(request, "app/message.html", ctx | {"title": "Not allowed",
                                "message": "Your role on this team can't do that. Ask an owner or admin."}, 403)
        if sudo and not ctx["sudo"]:
            # Sensitive action: prove it's really you again, even though you're signed in.
            return None, RedirectResponse(f"/app/confirm?next={urllib.parse.quote(request.url.path)}", 303)
        ctx["pending_count"] = db.one("SELECT COUNT(*) n FROM approvals WHERE org_id=? AND status='pending' AND expires>?",
                                      ctx["org"]["id"], time.time())["n"]
        return ctx, None

    async def form_with_csrf(request: Request, ctx: dict):
        form = await request.form()
        if not hmac.compare_digest(str(form.get("csrf", "")), ctx["csrf"]):
            return None
        return form

    def csrf_header_ok(request: Request, ctx: dict) -> bool:
        return hmac.compare_digest(request.headers.get("x-csrf", ""), ctx["csrf"])

    def current_policy(org_id: int) -> dict:
        due = db.one("SELECT * FROM pending_policies WHERE org_id=? AND status='waiting' AND effective<=? ORDER BY id LIMIT 1",
                     org_id, time.time())
        if due:
            last = db.one("SELECT version FROM policies WHERE org_id=? ORDER BY version DESC LIMIT 1", org_id)
            st_ = json.loads(due["settings"])
            db.run("INSERT INTO policies (org_id, version, toml, settings, created_by, created) VALUES (?,?,?,?,?,?)",
                   org_id, (last["version"] if last else 0) + 1, policies.to_toml(st_), due["settings"],
                   due["created_by"], time.time())
            db.run("UPDATE pending_policies SET status='applied' WHERE id=?", due["id"])
            admin_log(org_id, due["created_by"], "policy_loosening_applied", {"pending": due["id"]})
        p = db.one("SELECT * FROM policies WHERE org_id=? ORDER BY version DESC LIMIT 1", org_id)
        if p is None:
            st = policies.from_template("general")
            db.run("INSERT INTO policies (org_id, version, toml, settings, created) VALUES (?,?,?,?,?)",
                   org_id, 1, policies.to_toml(st), json.dumps(st), time.time())
            p = db.one("SELECT * FROM policies WHERE org_id=? ORDER BY version DESC LIMIT 1", org_id)
        return p

    def notify_org(org: dict, text: str) -> None:
        if not org.get("webhook_url") or not billing.plan(org)["webhooks"]:
            return

        def send():
            # checks the address again, connects to exactly that address, never follows redirects
            try:
                security.post_webhook(org["webhook_url"], json.dumps({"text": text}).encode())
            except Exception:
                pass
        threading.Thread(target=send, daemon=True).start()

    def client_ip(request: Request) -> str:
        # Behind Cloudflare (origin reachable only through Cloudflare / its Tunnel), the visitor's
        # address arrives in CF-Connecting-IP. Never trust it otherwise: anyone could set it.
        if S.behind_cloudflare and request.headers.get("cf-connecting-ip"):
            return request.headers["cf-connecting-ip"]
        return request.client.host if request.client else "?"

    # ---- public website -------------------------------------------------------
    async def home(request: Request):
        return render(request, "site/home.html", {"ctx": session(request)})

    async def pricing(request: Request):
        return render(request, "site/pricing.html", {"ctx": session(request)})

    def legal():
        host = urllib.parse.urlparse(S.public_url).hostname or "this server"
        return {"legal_name": S.legal_name or "the operator of this Holdshort Cloud server", "legal_named": bool(S.legal_name),
                "contact_email": S.contact_email or f"support@{host}", "governing_law": S.governing_law,
                "legal_reviewed": S.legal_reviewed, "site_host": host,
                "email_sender": bool(os.environ.get("SMTP_HOST")), "sms_sender": messenger.sms_available,
                "billing_on": bool(S.stripe_secret)}

    async def terms_page(request: Request):
        return render(request, "site/terms.html", {"ctx": session(request)} | legal())

    async def privacy_page(request: Request):
        return render(request, "site/privacy.html", {"ctx": session(request)} | legal())

    def delete_org(oid: int) -> None:
        """Erase a company: its devices, policy, activity, approvals and team. People who belong to no
        other company are erased too. One transaction's worth of deletes; nothing is kept."""
        people = [r["user_id"] for r in db.all("SELECT user_id FROM members WHERE org_id=?", oid)]
        for table in ("invites", "enroll_codes", "devices", "policies", "approvals", "events", "admin_log",
                      "pending_policies", "members"):
            db.run(f"DELETE FROM {table} WHERE org_id=?", oid)   # table names are the fixed list above
        db.run("DELETE FROM sessions WHERE org_id=?", oid)
        db.run("DELETE FROM orgs WHERE id=?", oid)
        for uid in people:
            if not db.one("SELECT 1 x FROM members WHERE user_id=?", uid):
                for table in ("sessions", "codes", "recovery_codes", "known_locations", "resets"):
                    db.run(f"DELETE FROM {table} WHERE user_id=?", uid)
                db.run("DELETE FROM users WHERE id=?", uid)

    async def security_page(request: Request):
        return render(request, "site/security.html", {"ctx": session(request), "server_pub": server_pub})

    async def service_worker(request: Request):
        return Response((HERE / "static" / "sw.js").read_text().replace("__VERSION__", __version__),
                        media_type="application/javascript",
                        headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"})

    async def install_script(request: Request):
        name = "install.ps1" if request.url.path.endswith(".ps1") else "install.sh"
        text = (HERE / "installers" / name).read_text().replace("__HOLDSHORT_CLOUD_URL__", S.public_url)
        return PlainTextResponse(text, media_type="text/plain; charset=utf-8")

    def latest_wheel() -> Path | None:
        wheels = sorted(S.dist_dir.glob("holdshort-*-py3-none-any.whl"), key=lambda p: p.stat().st_mtime)
        return wheels[-1] if wheels else None

    async def api_agent(request: Request):
        w = latest_wheel()
        if not w:
            return JSONResponse({"error": "no agent build on this server"}, 404)
        return JSONResponse({"wheel": w.name, "sha256": hashlib.sha256(w.read_bytes()).hexdigest(),
                             "version": w.name.split("-")[1]})

    async def download(request: Request):
        w = latest_wheel()
        if not w or request.path_params["name"] != w.name:  # only the published build, never arbitrary paths
            return PlainTextResponse("not found", 404)
        return Response(w.read_bytes(), media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{w.name}"'})

    async def security_txt(request: Request):
        return PlainTextResponse(f"Contact: mailto:security@{S.public_url.split('//')[1].split('/')[0]}\n"
                                 f"Policy: {S.public_url}/security\nPreferred-Languages: en\n"
                                 f"Expires: {time.strftime('%Y-%m-%dT00:00:00Z', time.gmtime(time.time() + 300 * 86400))}\n")

    # ---- accounts ---------------------------------------------------------------
    def auth_page(request: Request, mode: str, status: int = 200, **kw):
        return render(request, "site/auth.html", {"mode": mode, **kw}, status)

    def finish_sign_in(request: Request, ctx: dict, trust: bool, new_location: bool) -> Response:
        ip = client_ip(request)
        db.run("UPDATE sessions SET stage=NULL, mfa_pending=0, expires=? WHERE token_hash=?",
               time.time() + SESSION_DAYS * 86400, ctx["s"]["token_hash"])
        accounts.remember_location(db, ctx["user"]["id"], ip, request.headers.get("user-agent", ""))
        if new_location:
            messenger.email(ctx["user"]["email"], "New sign-in to your Holdshort account",
                            f"Your Holdshort account was just signed in to from a new network ({ip}).\n\n"
                            f"If this wasn't you, reset your password now: {S.public_url}/forgot\n"
                            f"and review active sessions: {S.public_url}/app/settings\n")
            admin_log(ctx["org"]["id"] if ctx["org"] else None, ctx["user"]["id"], "new_location_sign_in", {"ip": ip})
        resp = RedirectResponse("/app", 303)
        if trust:
            resp.set_cookie("holdshort_trust", accounts.trust_token(S.secret, ctx["user"]["id"], ctx["user"]["pw_hash"]),
                            max_age=accounts.TRUST_DAYS * 86400, httponly=True, secure=S.https, samesite="lax", path="/")
        return resp

    async def signup(request: Request):
        if not S.allow_signup:
            return auth_page(request, "closed")
        if request.method == "GET":
            want = request.query_params.get("plan", "")
            return auth_page(request, "signup", want=want if want in billing.PLANS and want != "free" else "")
        form = await request.form()
        want = str(form.get("plan", ""))
        want = want if S.early_access and want in billing.PLANS and want != "free" else ""
        email = str(form.get("email", "")).strip().lower()
        pw, company = str(form.get("password", "")), str(form.get("company", "")).strip()[:80]
        err = None
        if security.rate_limited(db, f"signup:{client_ip(request)}", 10, 3600):
            err = "Too many sign-ups from here. Try again later."
        elif "@" not in email or len(email) > 200 or not company:
            err = "Enter your work email and company name."
        else:
            err = security.password_problem(pw, email) or await run_in_threadpool(accounts_breached, pw)
        if not err and db.one("SELECT id FROM users WHERE email=?", email):
            err = "That email already has an account. Log in, or reset your password."
        if err:
            return auth_page(request, "signup", 400, error=err, email=email, company=company, want=want)
        pw_hash = await run_in_threadpool(security.hash_password, pw)
        uid = db.insert("INSERT INTO users (email, pw_hash, name, created, mfa_method) VALUES (?,?,?,?,?)",
                        email, pw_hash, "", time.time(), "email")
        domain = email.split("@", 1)[1]
        # Early access: the plan asked for, free, marked so it is never mistaken for a paying subscription
        oid = db.insert("INSERT INTO orgs (name, plan, email_domain, sub_status, created) VALUES (?,?,?,?,?)", company,
                        want or "free", domain, "early_access" if want else None, time.time())
        db.run("INSERT INTO members (org_id, user_id, role) VALUES (?,?,?)", oid, uid, "owner")
        current_policy(oid)
        # The network you sign up from is your first known location.
        accounts.remember_location(db, uid, client_ip(request), request.headers.get("user-agent", ""))
        admin_log(oid, uid, "signup", {"email": email} | ({"early_access": want} if want else {}))
        user = db.one("SELECT * FROM users WHERE id=?", uid)
        accounts.send_code(db, messenger, user, "verify", "email")
        resp = RedirectResponse("/verify", 303)
        set_session(resp, uid, oid, stage="verify_email", request=request)
        return resp

    async def verify_email(request: Request):
        ctx = session(request, stages=("verify_email",))
        if not ctx:
            return RedirectResponse("/login", 303)
        hint = accounts.mask_email(ctx["user"]["email"])
        if request.method == "GET":
            return auth_page(request, "verify", hint=hint)
        form = await request.form()
        if form.get("resend"):
            if not security.rate_limited(db, f"resend:{ctx['user']['id']}", 5, 900):
                accounts.send_code(db, messenger, ctx["user"], "verify", "email")
            return auth_page(request, "verify", hint=hint, info="We sent a new code.")
        if not accounts.check_code(db, ctx["user"]["id"], "verify", str(form.get("code", ""))):
            return auth_page(request, "verify", 401, hint=hint, error="That code didn't work. Check the newest email.")
        db.run("UPDATE users SET email_verified=1, mfa_method=COALESCE(mfa_method,'email') WHERE id=?", ctx["user"]["id"])
        db.run("UPDATE sessions SET stage=NULL, mfa_pending=0, expires=? WHERE token_hash=?",
               time.time() + SESSION_DAYS * 86400, ctx["s"]["token_hash"])
        return RedirectResponse("/app?welcome=1", 303)

    async def login(request: Request):
        if request.method == "GET":
            return auth_page(request, "login")
        form = await request.form()
        email = str(form.get("email", "")).strip().lower()
        pw = str(form.get("password", ""))
        ip = client_ip(request)
        if security.rate_limited(db, f"login:{ip}:{email}", 8, 900) or security.rate_limited(db, f"login-ip:{ip}", 40, 900):
            return auth_page(request, "login", 429, error="Too many attempts. Wait 15 minutes.", email=email)
        user = db.one("SELECT * FROM users WHERE email=?", email)
        ok = await run_in_threadpool(security.check_password, pw, user["pw_hash"] if user else security.DUMMY_HASH)
        if not user or not ok:
            return auth_page(request, "login", 401, error="Wrong email or password.", email=email)
        user["mfa_method"] = user["mfa_method"] or "email"
        org = db.one("SELECT org_id FROM members WHERE user_id=? LIMIT 1", user["id"])
        oid = org["org_id"] if org else None
        if not user["email_verified"]:
            accounts.send_code(db, messenger, user, "verify", "email")
            resp = RedirectResponse("/verify", 303)
            set_session(resp, user["id"], oid, stage="verify_email", request=request)
            return resp
        known = accounts.is_known(db, user["id"], ip)
        if known and accounts.trusted(S.secret, request.cookies.get("holdshort_trust"), user["id"], user["pw_hash"]):
            resp = RedirectResponse("/app", 303)          # trusted browser on a known network
            set_session(resp, user["id"], oid, request=request)
            return resp
        stage = "mfa" if known or user["mfa_method"] in ("email", "sms") else "mfa+location"
        if user["mfa_method"] in ("email", "sms"):
            accounts.send_code(db, messenger, user, "login")
        if stage == "mfa+location":
            accounts.send_code(db, messenger, user, "location", "email")
        resp = RedirectResponse("/login/2fa", 303)
        set_session(resp, user["id"], oid, stage=stage, request=request)
        return resp

    async def login_2fa(request: Request):
        ctx = session(request, stages=("mfa", "mfa+location"))
        if not ctx:
            return RedirectResponse("/login", 303)
        u = ctx["user"]
        stage = ctx["s"]["stage"]
        new_location = not accounts.is_known(db, u["id"], client_ip(request))
        view = {"method": u["mfa_method"], "location": stage == "mfa+location", "new_location": new_location,
                "hint": accounts.mask_phone(u["phone"]) if u["mfa_method"] == "sms" else accounts.mask_email(u["email"])}
        if request.method == "GET":
            return auth_page(request, "2fa", **view)
        form = await request.form()
        if form.get("resend"):
            if not security.rate_limited(db, f"resend:{u['id']}", 5, 900):
                if u["mfa_method"] in ("email", "sms"):
                    accounts.send_code(db, messenger, u, "login")
                if stage == "mfa+location":
                    accounts.send_code(db, messenger, u, "location", "email")
            return auth_page(request, "2fa", info="We sent new codes.", **view)
        if security.rate_limited(db, f"2fa:{u['id']}", 10, 900):
            return auth_page(request, "2fa", 429, error="Too many attempts. Wait 15 minutes.", **view)
        if not accounts.verify_mfa(db, u, str(form.get("code", ""))):
            return auth_page(request, "2fa", 401, error="That code didn't work.", **view)
        if stage == "mfa+location" and not accounts.check_code(db, u["id"], "location", str(form.get("location_code", ""))):
            return auth_page(request, "2fa", 401, error="The code from your email didn't work.", **view)
        return finish_sign_in(request, ctx, bool(form.get("trust")), new_location)

    async def logout(request: Request):
        ctx = session(request, stages=(None, "verify_email", "mfa", "mfa+location"))
        if ctx:
            form = await request.form()
            if hmac.compare_digest(str(form.get("csrf", "")), ctx["csrf"]):
                db.run("DELETE FROM sessions WHERE token_hash=?", ctx["s"]["token_hash"])
        resp = RedirectResponse("/", 303)
        resp.delete_cookie(COOKIE, path="/", secure=S.https)
        return resp

    async def confirm(request: Request):
        """Re-prove identity before sensitive actions ("sudo mode", 10 minutes)."""
        ctx = session(request)
        if not ctx:
            return RedirectResponse("/login", 303)
        nxt = request.query_params.get("next", "/app")
        if not nxt.startswith("/app"):
            nxt = "/app"  # never redirect off-site
        u = ctx["user"]
        view = {"method": u["mfa_method"], "next": nxt, "csrf": ctx["csrf"],
                "hint": accounts.mask_phone(u["phone"]) if u["mfa_method"] == "sms" else accounts.mask_email(u["email"])}
        if request.method == "GET":
            if u["mfa_method"] in ("email", "sms") and not security.rate_limited(db, f"sudo-send:{u['id']}", 5, 900):
                accounts.send_code(db, messenger, u, "sudo")
            return auth_page(request, "confirm", **view)
        form = await form_with_csrf(request, ctx)
        if form is None:
            return PlainTextResponse("Bad form token.", 400)
        if security.rate_limited(db, f"sudo:{u['id']}", 10, 900) or not accounts.verify_mfa(db, u, str(form.get("code", "")), "sudo"):
            return auth_page(request, "confirm", 401, error="That code didn't work.", **view)
        db.run("UPDATE sessions SET sudo_until=? WHERE token_hash=?", time.time() + accounts.SUDO_TTL, ctx["s"]["token_hash"])
        return RedirectResponse(nxt, 303)

    async def forgot(request: Request):
        if request.method == "GET":
            return auth_page(request, "forgot")
        form = await request.form()
        email = str(form.get("email", "")).strip().lower()
        ip = client_ip(request)
        # Same answer whether or not the account exists, so this can't be used to find accounts.
        done = auth_page(request, "message", message="If that email has a Holdshort account, a reset link is on its way. "
                                                      "It works once, for 30 minutes.")
        if security.rate_limited(db, f"forgot-ip:{ip}", 10, 3600) or security.rate_limited(db, f"forgot:{email}", 3, 3600):
            return done
        user = db.one("SELECT * FROM users WHERE email=?", email)
        if user:
            token = security.new_token(32)
            db.run("DELETE FROM resets WHERE user_id=?", user["id"])
            db.run("INSERT INTO resets (token_hash, user_id, expires, ip) VALUES (?,?,?,?)",
                   security.token_hash(token), user["id"], time.time() + accounts.RESET_TTL, ip)
            messenger.email(email, "Reset your Holdshort password",
                            f"Someone (hopefully you) asked to reset your Holdshort password from {ip}.\n\n"
                            f"Reset it here (works once, for 30 minutes):\n{S.public_url}/reset/{token}\n\n"
                            f"You'll also need your second sign-in factor. If you didn't ask for this, ignore this email; "
                            f"your password stays the same.\n")
        return done

    async def reset(request: Request):
        token = request.path_params["token"]
        row = db.one("SELECT * FROM resets WHERE token_hash=? AND expires>?", security.token_hash(token), time.time())
        if not row:
            return auth_page(request, "message", 404, message="This reset link has expired or was already used. "
                                                               "Ask for a new one from the login page.")
        user = db.one("SELECT * FROM users WHERE id=?", row["user_id"])
        user["mfa_method"] = user["mfa_method"] or "email"
        # The link proves you control the email. If you have a stronger second factor, it's required too,
        # so a stolen inbox alone can't take over the account.
        needs_factor = user["mfa_method"] in ("totp", "sms")
        view = {"needs_factor": needs_factor, "method": user["mfa_method"], "hint": accounts.mask_phone(user["phone"] or "")}
        if request.method == "GET":
            if user["mfa_method"] == "sms" and not security.rate_limited(db, f"reset-sms:{user['id']}", 3, 900):
                accounts.send_code(db, messenger, user, "reset", "sms")
            return auth_page(request, "reset", **view)
        form = await request.form()
        if security.rate_limited(db, f"reset:{user['id']}", 8, 900):
            return auth_page(request, "reset", 429, error="Too many attempts. Wait 15 minutes.", **view)
        if needs_factor and not accounts.verify_mfa(db, user, str(form.get("code", "")), "reset"):
            return auth_page(request, "reset", 401, error="That code didn't work. You can also use a recovery code.", **view)
        pw = str(form.get("password", ""))
        err = security.password_problem(pw, user["email"]) or await run_in_threadpool(accounts_breached, pw)
        if err:
            return auth_page(request, "reset", 400, error=err, **view)
        if not db.run("DELETE FROM resets WHERE token_hash=?", row["token_hash"]):  # single use, race-safe
            return auth_page(request, "message", 404, message="This reset link was already used.")
        db.run("UPDATE users SET pw_hash=?, email_verified=1 WHERE id=?", await run_in_threadpool(security.hash_password, pw), user["id"])
        db.run("DELETE FROM sessions WHERE user_id=?", user["id"])      # sign out everywhere
        db.run("DELETE FROM resets WHERE user_id=?", user["id"])
        messenger.email(user["email"], "Your Holdshort password was changed",
                        f"Your Holdshort password was just reset from {client_ip(request)}. You've been signed out everywhere.\n"
                        f"If this wasn't you, contact your Holdshort administrator immediately.\n")
        admin_log(None, user["id"], "password_reset", {"ip": client_ip(request)})
        resp = auth_page(request, "message", message="Password changed. Sign in with your new password.")
        resp.delete_cookie("holdshort_trust", path="/")
        return resp

    async def accept_invite(request: Request):
        token = request.path_params["token"]
        inv = db.one("SELECT * FROM invites WHERE token_hash=? AND expires>?", security.token_hash(token), time.time())
        if not inv:
            return auth_page(request, "message", 404, message="This invite has expired or was already used.")
        org = db.one("SELECT name FROM orgs WHERE id=?", inv["org_id"])
        if request.method == "GET":
            return auth_page(request, "invite", email=inv["email"], company=org["name"])
        form = await request.form()
        pw = str(form.get("password", ""))
        user = db.one("SELECT * FROM users WHERE email=?", inv["email"])
        if user:
            if not await run_in_threadpool(security.check_password, pw, user["pw_hash"]):
                return auth_page(request, "invite", 401, email=inv["email"], company=org["name"],
                                 error="Wrong password for this account.")
            uid = user["id"]
        else:
            err = security.password_problem(pw, inv["email"])
            if err:
                return auth_page(request, "invite", 400, email=inv["email"], company=org["name"], error=err)
            uid = db.insert("INSERT INTO users (email, pw_hash, name, created, mfa_method) VALUES (?,?,?,?,?)", inv["email"],
                            await run_in_threadpool(security.hash_password, pw), "", time.time(), "email")
        if not db.run("DELETE FROM invites WHERE token_hash=?", inv["token_hash"]):
            return auth_page(request, "message", 404, message="This invite was already used.")
        db.run("INSERT OR IGNORE INTO members (org_id, user_id, role) VALUES (?,?,?)", inv["org_id"], uid, inv["role"])
        admin_log(inv["org_id"], uid, "joined", {"role": inv["role"]})
        accounts.notify_admins(db, messenger, inv["org_id"], f"{inv['email']} joined your Holdshort team",
                               f"{inv['email']} accepted an invite and joined {org['name']} as {inv['role']}.\n")
        if user:  # existing account: sign in normally (with its own second factor)
            return auth_page(request, "message", message="You've joined the team. Log in to continue.")
        accounts.remember_location(db, uid, client_ip(request), request.headers.get("user-agent", ""))
        accounts.send_code(db, messenger, db.one("SELECT * FROM users WHERE id=?", uid), "verify", "email")
        resp = RedirectResponse("/verify", 303)
        set_session(resp, uid, inv["org_id"], stage="verify_email", request=request)
        return resp

    # ---- customer app -------------------------------------------------------------
    async def overview(request: Request):
        ctx, bad = need(request)
        if bad:
            return bad
        oid = ctx["org"]["id"]
        since = time.time() - 7 * 86400
        stats = {
            "devices": db.one("SELECT COUNT(*) n FROM devices WHERE org_id=? AND revoked=0", oid)["n"],
            "online": db.one("SELECT COUNT(*) n FROM devices WHERE org_id=? AND revoked=0 AND last_seen>?", oid, time.time() - 600)["n"],
            "blocked": db.one("SELECT COUNT(*) n FROM events WHERE org_id=? AND ts>? AND kind='call' AND decision='denied'", oid, since)["n"],
            "flags": db.one("SELECT COUNT(*) n FROM events WHERE org_id=? AND ts>? AND kind='flag'", oid, since)["n"],
            "approved": db.one("SELECT COUNT(*) n FROM events WHERE org_id=? AND ts>? AND kind='call' AND decision='approved'", oid, since)["n"],
            "tamper": db.one("SELECT COUNT(*) n FROM events WHERE org_id=? AND ts>? AND kind='tamper'", oid, since)["n"],
            "guard": db.one("SELECT COUNT(*) n FROM events WHERE org_id=? AND ts>? AND kind='guard' AND risk='high'", oid, since)["n"],
            "frozen_devices": db.one("SELECT COUNT(*) n FROM devices WHERE org_id=? AND revoked=0 AND (frozen=1 OR "
                                     "json_extract(inventory, '$.frozen') IS NOT NULL)", oid)["n"],
            "actions": db.one("SELECT COUNT(*) n FROM events WHERE org_id=? AND ts>? AND kind='call'", oid, since)["n"],
        }
        recent = db.all("SELECT e.*, d.name AS device FROM events e JOIN devices d ON d.id=e.device_id WHERE e.org_id=? "
                        "AND (e.kind IN ('flag','tamper') OR (e.kind='guard' AND e.risk='high') OR e.decision IN ('denied','approved','asked')) "
                        "ORDER BY e.ts DESC LIMIT 8", oid)
        return render(request, "app/overview.html", ctx | {"stats": stats, "recent": recent,
                                                           "welcome": request.query_params.get("welcome")})

    async def devices(request: Request):
        ctx, bad = need(request)
        if bad:
            return bad
        rows = db.all("SELECT d.*, (SELECT COUNT(*) FROM events e WHERE e.device_id=d.id AND e.kind='tamper' "
                      "AND e.ts > ?) AS tamper FROM devices d WHERE d.org_id=? AND d.revoked=0 ORDER BY d.name",
                      time.time() - 7 * 86400, ctx["org"]["id"])
        for r in rows:
            r["integrity"] = (json.loads(r["inventory"] or "{}").get("integrity") or {}).get("status")
        code = None
        if request.method == "POST":
            ctx, bad = need(request, "admin")
            if bad:
                return bad
            if not await form_with_csrf(request, ctx):
                return PlainTextResponse("Bad form token. Reload the page and try again.", 400)
            if len(rows) >= ctx["plan"]["devices"]:
                return render(request, "app/devices.html", ctx | {"devices": rows, "limit_hit": True})
            code = security.enroll_code()
            db.run("INSERT INTO enroll_codes (code_hash, org_id, created_by, expires) VALUES (?,?,?,?)",
                   security.token_hash(code), ctx["org"]["id"], ctx["user"]["id"], time.time() + 86400)
            admin_log(ctx["org"]["id"], ctx["user"]["id"], "enroll_code_created")
        return render(request, "app/devices.html", ctx | {"devices": rows, "code": code})

    async def device_detail(request: Request):
        ctx, bad = need(request)
        if bad:
            return bad
        d = db.one("SELECT * FROM devices WHERE id=? AND org_id=?", row_id(request), ctx["org"]["id"])
        if not d:
            return render(request, "app/message.html", ctx | {"title": "Not found", "message": "No such device."}, 404)
        if request.method == "POST":
            ctx, bad = need(request, "admin", sudo=True)
            if bad:
                return bad
            if not await form_with_csrf(request, ctx):
                return PlainTextResponse("Bad form token.", 400)
            db.run("UPDATE devices SET revoked=1 WHERE id=? AND org_id=?", d["id"], ctx["org"]["id"])
            admin_log(ctx["org"]["id"], ctx["user"]["id"], "device_removed", {"device": d["name"]})
            accounts.notify_admins(db, messenger, ctx["org"]["id"], f"Holdshort: device {d['name']} was removed",
                                   f"{ctx['user']['email']} removed {d['name']} from {ctx['org']['name']}.\n"
                                   f"If that's unexpected, review your account: {S.public_url}/app/settings\n")
            return RedirectResponse("/app/devices", 303)
        events = db.all("SELECT * FROM events WHERE device_id=? AND org_id=? ORDER BY ts DESC LIMIT 50", d["id"], ctx["org"]["id"])
        return render(request, "app/device.html", ctx | {"d": d, "inv": json.loads(d["inventory"] or "{}"), "events": events})

    async def freeze(request: Request):
        """Kill switch. Fast on purpose: an admin can stop every agent without re-confirming identity,
        because stopping is always safe. Unfreezing needs confirmation."""
        ctx, bad = need(request, "admin")
        if bad:
            return bad
        form = await form_with_csrf(request, ctx)
        if not form:
            return PlainTextResponse("Bad form token. Reload the page and try again.", 400)
        oid, reason = ctx["org"]["id"], (str(form.get("reason") or "").strip()[:200] or f"frozen by {ctx['user']['email']}")
        scope = str(form.get("scope", "all"))
        if scope == "all":
            db.run("UPDATE orgs SET frozen=1, frozen_reason=?, control_version=control_version+1 WHERE id=?", reason, oid)
            what = "every device"
        else:
            dev = db.one("SELECT id, name FROM devices WHERE id=? AND org_id=?", int(scope) if scope.isdigit() else -1, oid)
            if not dev:
                return PlainTextResponse("No such device.", 404)
            db.run("UPDATE devices SET frozen=1, frozen_reason=? WHERE id=?", reason, dev["id"])
            db.run("UPDATE orgs SET control_version=control_version+1 WHERE id=?", oid)
            what = dev["name"]
        admin_log(oid, ctx["user"]["id"], "agents_frozen", {"scope": what, "reason": reason})
        accounts.notify_admins(db, messenger, oid, f"Holdshort: AI agents frozen on {what}",
                               f"{ctx['user']['email']} froze AI agents on {what} ({reason}). "
                               f"Devices pick this up within about 15 seconds.\n{S.public_url}/app\n")
        notify_org(ctx["org"], f"Holdshort: {ctx['user']['email']} froze AI agents on {what}.")
        back = "/app" if scope == "all" else f"/app/devices/{scope}"
        return RedirectResponse(back, 303)

    async def unfreeze(request: Request):
        ctx, bad = need(request, "admin", sudo=True)
        if bad:
            return bad
        form = await form_with_csrf(request, ctx)
        if not form:
            return PlainTextResponse("Bad form token. Reload the page and try again.", 400)
        oid, scope = ctx["org"]["id"], str(form.get("scope", "all"))
        clear = form.get("clear_local") == "1"   # also lift freezes the device raised itself (canary, breaker)
        db.run("UPDATE orgs SET control_version=control_version+1 WHERE id=?", oid)
        v = db.one("SELECT control_version FROM orgs WHERE id=?", oid)["control_version"]
        if scope == "all":
            db.run("UPDATE orgs SET frozen=0, frozen_reason=NULL WHERE id=?", oid)
            if clear:
                db.run("UPDATE devices SET frozen=0, frozen_reason=NULL, clear_local_version=? WHERE org_id=?", v, oid)
            what = "every device"
        else:
            dev = db.one("SELECT id, name FROM devices WHERE id=? AND org_id=?", int(scope) if scope.isdigit() else -1, oid)
            if not dev:
                return PlainTextResponse("No such device.", 404)
            db.run("UPDATE devices SET frozen=0, frozen_reason=NULL" + (", clear_local_version=?" if clear else "") +
                   " WHERE id=?", *((v, dev["id"]) if clear else (dev["id"],)))
            what = dev["name"]
        admin_log(oid, ctx["user"]["id"], "agents_unfrozen", {"scope": what, "clear_local": clear})
        accounts.notify_admins(db, messenger, oid, f"Holdshort: AI agents unfrozen on {what}",
                               f"{ctx['user']['email']} let AI agents act again on {what}. If that wasn't you, "
                               f"freeze them again and secure your account: {S.public_url}/app/settings\n")
        return RedirectResponse("/app" if scope == "all" else f"/app/devices/{scope}", 303)

    async def approvals_page(request: Request):
        ctx, bad = need(request)
        if bad:
            return bad
        decided = db.all("SELECT a.*, d.name AS device, u.email AS who FROM approvals a JOIN devices d ON d.id=a.device_id "
                         "LEFT JOIN users u ON u.id=a.decided_by WHERE a.org_id=? AND a.status!='pending' "
                         "ORDER BY a.created DESC LIMIT 30", ctx["org"]["id"])
        return render(request, "app/approvals.html", ctx | {"decided": decided})

    async def pending_json(request: Request):
        ctx, bad = need(request)
        if bad:
            return JSONResponse({"error": "login"}, 401)
        rows = db.all("SELECT a.id, a.server, a.tool, a.args, a.reason, a.created, a.expires, d.name AS device "
                      "FROM approvals a JOIN devices d ON d.id=a.device_id WHERE a.org_id=? AND a.status='pending' "
                      "AND a.expires>? ORDER BY a.created", ctx["org"]["id"], time.time())
        for r in rows:
            r["args"] = json.loads(vault.dec(r["args"]) or "{}")
        return JSONResponse({"pending": rows, "can_decide": ROLES[ctx["role"]] >= ROLES["admin"]})

    async def decide(request: Request):
        ctx, bad = need(request, "admin")
        if bad:
            return JSONResponse({"error": "not allowed"}, 403)
        if not csrf_header_ok(request, ctx):
            return JSONResponse({"error": "bad token"}, 403)
        try:
            body = await request.json()
            decision = {"approve": "approved", "deny": "denied"}.get(body.get("decision"))
            minutes = body.get("minutes")
            minutes = max(1, min(int(minutes), 1440)) if minutes and decision == "approved" else None
        except (ValueError, TypeError, AttributeError, OverflowError):      # not JSON, not an object, or minutes that is not a number
            return JSONResponse({"error": "bad request"}, 400)
        if not decision:
            return JSONResponse({"error": "bad decision"}, 400)
        aid = row_id(request)
        n = db.run("UPDATE approvals SET status=?, decided_by=?, decided_at=?, grant_minutes=? WHERE id=? AND org_id=? "
                   "AND status='pending' AND expires>?", decision, ctx["user"]["id"], time.time(), minutes, aid,
                   ctx["org"]["id"], time.time())
        if n:
            admin_log(ctx["org"]["id"], ctx["user"]["id"], f"approval_{decision}", {"approval": aid})
        return JSONResponse({"ok": bool(n)})

    async def policy_page(request: Request):
        ctx, bad = need(request)
        if bad:
            return bad
        oid = ctx["org"]["id"]
        cur = current_policy(oid)
        settings_ = json.loads(cur["settings"])
        error = saved = scheduled = None
        if request.method == "POST":
            ctx, bad = need(request, "admin")
            if bad:
                return bad
            form = await form_with_csrf(request, ctx)
            if form is None:
                return PlainTextResponse("Bad form token.", 400)
            if form.get("cancel_pending"):
                n = db.run("UPDATE pending_policies SET status='cancelled' WHERE id=? AND org_id=? AND status='waiting'",
                           int(form["cancel_pending"]), oid)
                if n:
                    admin_log(oid, ctx["user"]["id"], "policy_loosening_cancelled", {"pending": int(form["cancel_pending"])})
                    accounts.notify_admins(db, messenger, oid, "Holdshort: a scheduled policy change was cancelled",
                                           f"{ctx['user']['email']} cancelled a scheduled loosening of the policy.\n")
                return RedirectResponse("/app/policy", 303)
            if form.get("apply_template"):
                new, error = policies.from_template(str(form.get("template")), ctx["org"].get("email_domain") or ""), None
            else:
                data = {k: form.get(k) for k in ("medium", "high", "injection", "timeout", "retention", "email_domain",
                                                  "outside_email", "template")}
                data |= {k: form.getlist(k) for k in ("rule_tool", "rule_server", "rule_action")}
                new, error = policies.clean(data)
            if new and not error:
                weaker = accounts.loosens(settings_, new)
                if weaker and not ctx["sudo"]:
                    return RedirectResponse("/app/confirm?next=/app/policy", 303)
                if weaker and loosen_delay > 0:
                    # Loosening waits, and every owner and admin hears about it, so a stolen login
                    # can't silently switch protection off.
                    eff = time.time() + loosen_delay * 3600
                    pid = db.insert("INSERT INTO pending_policies (org_id, settings, created_by, created, effective, reasons) "
                                    "VALUES (?,?,?,?,?,?)", oid, json.dumps(new), ctx["user"]["id"], time.time(), eff,
                                    json.dumps(weaker))
                    admin_log(oid, ctx["user"]["id"], "policy_loosening_scheduled", {"pending": pid, "changes": weaker})
                    accounts.notify_admins(db, messenger, oid, "Holdshort: protection will be LOOSENED unless you cancel",
                                           f"{ctx['user']['email']} scheduled these changes to {ctx['org']['name']}'s policy:\n- "
                                           + "\n- ".join(weaker) + f"\n\nThey take effect {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(eff))}."
                                           f"\nIf this wasn't expected, cancel it: {S.public_url}/app/policy\n")
                    scheduled = weaker
                else:
                    v = cur["version"] + 1
                    db.run("INSERT INTO policies (org_id, version, toml, settings, created_by, created) VALUES (?,?,?,?,?,?)",
                           oid, v, policies.to_toml(new), json.dumps(new), ctx["user"]["id"], time.time())
                    admin_log(oid, ctx["user"]["id"], "policy_saved", {"version": v})
                    cur, settings_, saved = current_policy(oid), new, True
        pending = db.all("SELECT p.*, u.email AS who FROM pending_policies p LEFT JOIN users u ON u.id=p.created_by "
                         "WHERE p.org_id=? AND p.status='waiting' ORDER BY p.id", oid)
        for p_ in pending:
            p_["reasons"] = json.loads(p_["reasons"] or "[]")
        return render(request, "app/policy.html", ctx | {"p": cur, "st": settings_, "error": error, "saved": saved,
                                                         "scheduled": scheduled, "pending": pending,
                                                         "delay": loosen_delay})

    async def activity(request: Request):
        ctx, bad = need(request)
        if bad:
            return bad
        oid = ctx["org"]["id"]
        kind = request.query_params.get("show", "important")
        where = "e.org_id=?"
        if kind == "important":
            where += " AND (e.kind IN ('flag','warn','tamper','guard') OR e.decision IN ('denied','approved','asked','cancelled'))"
        rows = db.all(f"SELECT e.*, d.name AS device FROM events e JOIN devices d ON d.id=e.device_id WHERE {where} "
                      f"ORDER BY e.ts DESC LIMIT 300", oid)
        if request.url.path.endswith(".csv"):
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["time_utc", "device", "connection", "kind", "tool", "decision", "risk", "detail"])
            for r in rows:
                w.writerow([time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["ts"] or 0)), r["device"], r["server"],
                            r["kind"], r["tool"] or "", r["decision"] or "", r["risk"] or "", vault.dec(r["detail"])])
            return Response(buf.getvalue(), media_type="text/csv",
                            headers={"Content-Disposition": 'attachment; filename="holdshort-activity.csv"'})
        return render(request, "app/activity.html", ctx | {"rows": rows, "show": kind})

    async def report(request: Request):
        ctx, bad = need(request)
        if bad:
            return bad
        if not ctx["plan"]["reports"]:
            return render(request, "app/message.html", ctx | {"title": "Compliance reports are on the Business plan",
                          "message": "Upgrade to generate audit-ready reports for auditors and cyber-insurance questionnaires.",
                          "link": "/app/billing"})
        oid = ctx["org"]["id"]
        days = 30
        since = time.time() - days * 86400
        q = lambda sql, *a: db.one(sql, oid, since, *a)["n"]
        r = {
            "devices": db.all("SELECT name, os, last_seen, chain_ok, version FROM devices WHERE org_id=? AND revoked=0", oid),
            "actions": q("SELECT COUNT(*) n FROM events WHERE org_id=? AND ts>? AND kind='call'"),
            "asked": q("SELECT COUNT(*) n FROM events WHERE org_id=? AND ts>? AND decision='asked'"),
            "approved": q("SELECT COUNT(*) n FROM events WHERE org_id=? AND ts>? AND decision='approved'"),
            "denied": q("SELECT COUNT(*) n FROM events WHERE org_id=? AND ts>? AND kind='call' AND decision='denied'"),
            "flags": q("SELECT COUNT(*) n FROM events WHERE org_id=? AND ts>? AND kind='flag'"),
            "policy": current_policy(oid),
            "approvers": db.all("SELECT u.email, COUNT(*) n FROM approvals a JOIN users u ON u.id=a.decided_by "
                                "WHERE a.org_id=? AND a.created>? GROUP BY u.email", oid, since),
            "generated": time.time(), "days": days,
        }
        return render(request, "app/report.html", ctx | {"r": r})

    async def team(request: Request):
        ctx, bad = need(request)
        if bad:
            return bad
        oid = ctx["org"]["id"]
        link = error = None
        if request.method == "POST":
            ctx, bad = need(request, "owner", sudo=True)
            if bad:
                return bad
            form = await form_with_csrf(request, ctx)
            if form is None:
                return PlainTextResponse("Bad form token.", 400)
            if form.get("remove"):
                uid = int(form["remove"])
                owners = db.one("SELECT COUNT(*) n FROM members WHERE org_id=? AND role='owner'", oid)["n"]
                target = db.one("SELECT role FROM members WHERE org_id=? AND user_id=?", oid, uid)
                if target and not (target["role"] == "owner" and owners <= 1):
                    db.run("DELETE FROM members WHERE org_id=? AND user_id=?", oid, uid)
                    db.run("DELETE FROM sessions WHERE user_id=? AND org_id=?", uid, oid)
                    admin_log(oid, ctx["user"]["id"], "member_removed", {"user": uid})
                else:
                    error = "A team needs at least one owner."
            else:
                email = str(form.get("email", "")).strip().lower()
                role = form.get("role") if form.get("role") in ROLES else "viewer"
                if "@" not in email:
                    error = "Enter an email address."
                else:
                    token = security.new_token()
                    db.run("INSERT INTO invites (token_hash, org_id, email, role, expires, created_by) VALUES (?,?,?,?,?,?)",
                           security.token_hash(token), oid, email, role, time.time() + 7 * 86400, ctx["user"]["id"])
                    admin_log(oid, ctx["user"]["id"], "invite_created", {"email": email, "role": role})
                    accounts.notify_admins(db, messenger, oid, f"Holdshort: {email} was invited as {role}",
                                           f"{ctx['user']['email']} invited {email} to {ctx['org']['name']} as {role}.\n")
                    link = f"{S.public_url}/invite/{token}"
        members = db.all("SELECT u.id, u.email, m.role, u.totp_secret IS NOT NULL AS mfa, u.mfa_method AS method FROM members m "
                         "JOIN users u ON u.id=m.user_id WHERE m.org_id=? ORDER BY u.email", oid)
        return render(request, "app/team.html", ctx | {"members": members, "link": link, "error": error})

    async def billing_page(request: Request):
        ctx, bad = need(request)
        if bad:
            return bad
        error = None
        if request.method == "POST":
            ctx, bad = need(request, "owner")
            if bad:
                return bad
            form = await form_with_csrf(request, ctx)
            if form is None:
                return PlainTextResponse("Bad form token.", 400)
            if not S.billing_enabled:
                error = "Billing isn't set up on this server yet."
            else:
                try:
                    if form.get("portal") and ctx["org"].get("stripe_customer"):
                        return RedirectResponse(await run_in_threadpool(billing.portal_url, S, ctx["org"]), 303)
                    plan_key = str(form.get("plan"))
                    if plan_key not in ("team", "business"):
                        raise ValueError("unknown plan")
                    n = db.one("SELECT COUNT(*) n FROM devices WHERE org_id=? AND revoked=0", ctx["org"]["id"])["n"]
                    url = await run_in_threadpool(billing.checkout_url, S, ctx["org"], plan_key, n, ctx["user"]["email"])
                    return RedirectResponse(url, 303)
                except Exception as e:
                    error = f"Couldn't start checkout ({type(e).__name__}). Try again in a minute."
        used = db.one("SELECT COUNT(*) n FROM devices WHERE org_id=? AND revoked=0", ctx["org"]["id"])["n"]
        return render(request, "app/billing.html", ctx | {"used": used, "error": error, "billing_on": S.billing_enabled,
                                                          "done": request.query_params.get("done")})

    async def settings_page(request: Request):
        ctx, bad = need(request)
        if bad:
            return bad
        msg = error = None
        new_secret = codes = None
        sms_pending = False
        uid = ctx["user"]["id"]
        if request.method == "POST":
            form = await form_with_csrf(request, ctx)
            if form is None:
                return PlainTextResponse("Bad form token.", 400)
            action = str(form.get("action", ""))
            sensitive = {"org", "delete_org", "totp_start", "totp_confirm", "sms_start", "sms_confirm", "use_email", "recovery"}
            if action in sensitive:
                c2, bad = need(request, "owner" if action in ("org", "delete_org") else "viewer", sudo=True)
                if bad:
                    return bad
            if action == "delete_org":
                org = ctx["org"]
                if str(form.get("confirm_name", "")).strip() != org["name"]:
                    error = "To delete the company, type its name exactly as shown."
                elif org.get("stripe_sub") and (org.get("sub_status") or "") in ("active", "trialing", "past_due", "unpaid"):
                    error = "This company has a paid plan. Cancel it on the Billing page first, so you aren't charged again."
                else:
                    accounts.notify_admins(db, messenger, org["id"], f"Holdshort: {org['name']} was deleted",
                                           f"{ctx['user']['email']} deleted the company {org['name']} and everything in it: "
                                           "devices, policy, activity and team. This can't be undone. Devices keep their last "
                                           "policy and stop reporting.\n")
                    delete_org(org["id"])
                    resp = RedirectResponse("/?deleted=1", 303)
                    resp.delete_cookie(COOKIE, path="/", secure=S.https)
                    return resp
            if action == "org":
                url = str(form.get("webhook_url", "")).strip()
                error = security.webhook_problem(url)
                if not error:
                    db.run("UPDATE orgs SET name=?, webhook_url=? WHERE id=?", str(form.get("name", ""))[:80] or ctx["org"]["name"],
                           url or None, ctx["org"]["id"])
                    admin_log(ctx["org"]["id"], uid, "settings_saved")
                    if url != (ctx["org"].get("webhook_url") or ""):
                        accounts.notify_admins(db, messenger, ctx["org"]["id"], "Holdshort: alerts webhook changed",
                                               f"{ctx['user']['email']} changed where Holdshort sends alerts.\n")
                    msg = "Saved."
            elif action == "totp_start":
                new_secret = security.totp_secret()
            elif action == "totp_confirm":
                secret = str(form.get("secret", ""))
                if security.totp_ok(secret, str(form.get("code", ""))):
                    db.run("UPDATE users SET totp_secret=?, mfa_method='totp' WHERE id=?", secret, uid)
                    codes = accounts.new_recovery_codes(db, uid)
                    admin_log(ctx["org"]["id"], uid, "2fa_changed", {"method": "totp"})
                    messenger.email(ctx["user"]["email"], "Holdshort: two-factor method changed",
                                    "Your Holdshort account now uses an authenticator app for sign-in codes.\n")
                    msg = "Authenticator app is on. Save your recovery codes now; they're shown once."
                else:
                    error, new_secret = "That code didn't match. Try the newest code from your app.", secret
            elif action == "sms_start":
                phone = re.sub(r"[^0-9+]", "", str(form.get("phone", "")))
                if not re.fullmatch(r"\+[1-9][0-9]{7,14}", phone):
                    error = "Enter your mobile number with country code, like +14155550123."
                else:
                    db.run("UPDATE users SET phone=? WHERE id=?", phone, uid)
                    accounts.send_code(db, messenger, dict(ctx["user"], phone=phone), "phone", "sms")
                    sms_pending, msg = True, f"We texted a code to {accounts.mask_phone(phone)}."
            elif action == "sms_confirm":
                if accounts.check_code(db, uid, "phone", str(form.get("code", ""))):
                    db.run("UPDATE users SET mfa_method='sms' WHERE id=?", uid)
                    codes = accounts.new_recovery_codes(db, uid)
                    admin_log(ctx["org"]["id"], uid, "2fa_changed", {"method": "sms"})
                    messenger.email(ctx["user"]["email"], "Holdshort: two-factor method changed",
                                    "Your Holdshort account now uses text-message codes for sign-in.\n")
                    msg = "Text-message codes are on. Save your recovery codes now; they're shown once."
                else:
                    error, sms_pending = "That code didn't work.", True
            elif action == "use_email":
                db.run("UPDATE users SET mfa_method='email', totp_secret=NULL WHERE id=?", uid)
                admin_log(ctx["org"]["id"], uid, "2fa_changed", {"method": "email"})
                messenger.email(ctx["user"]["email"], "Holdshort: two-factor method changed",
                                "Your Holdshort account now uses emailed codes for sign-in.\n")
                msg = "Sign-in codes will be emailed to you."
            elif action == "recovery":
                codes = accounts.new_recovery_codes(db, uid)
                admin_log(ctx["org"]["id"], uid, "recovery_codes_regenerated")
                msg = "New recovery codes. The old ones no longer work."
            elif action == "password":
                user = db.one("SELECT pw_hash FROM users WHERE id=?", uid)
                new = str(form.get("new_password", ""))
                if not await run_in_threadpool(security.check_password, str(form.get("current_password", "")), user["pw_hash"]):
                    error = "Your current password is wrong."
                elif (problem := security.password_problem(new, ctx["user"]["email"]) or await run_in_threadpool(accounts_breached, new)):
                    error = problem
                else:
                    db.run("UPDATE users SET pw_hash=? WHERE id=?", await run_in_threadpool(security.hash_password, new), uid)
                    db.run("DELETE FROM sessions WHERE user_id=? AND token_hash!=?", uid, ctx["s"]["token_hash"])
                    db.run("DELETE FROM resets WHERE user_id=?", uid)
                    admin_log(ctx["org"]["id"], uid, "password_changed")
                    messenger.email(ctx["user"]["email"], "Your Holdshort password was changed",
                                    "Your password was changed and other sessions were signed out. "
                                    f"If this wasn't you: {S.public_url}/forgot\n")
                    msg = "Password changed. You've been signed out everywhere else."
            elif action == "revoke_session":
                db.run("DELETE FROM sessions WHERE user_id=? AND token_hash=?", uid, str(form.get("session", "")))
                msg = "Session signed out."
            elif action == "revoke_all":
                db.run("DELETE FROM sessions WHERE user_id=? AND token_hash!=?", uid, ctx["s"]["token_hash"])
                msg = "Signed out of every other session."
            elif action == "forget_location":
                db.run("DELETE FROM known_locations WHERE user_id=? AND network=?", uid, str(form.get("network", "")))
                msg = "Removed. Signing in from there will need an email code again."
            elif action == "switch":
                oid = int(form.get("org", 0))
                if any(o["id"] == oid for o in ctx["orgs"]):
                    db.run("UPDATE sessions SET org_id=? WHERE token_hash=?", oid, ctx["s"]["token_hash"])
                    return RedirectResponse("/app", 303)
            elif action == "new_org":
                name = str(form.get("name", "")).strip()[:80]
                if name:
                    oid = db.insert("INSERT INTO orgs (name, plan, created) VALUES (?,?,?)", name, "free", time.time())
                    db.run("INSERT INTO members (org_id, user_id, role) VALUES (?,?,?)", oid, uid, "owner")
                    current_policy(oid)
                    db.run("UPDATE sessions SET org_id=? WHERE token_hash=?", oid, ctx["s"]["token_hash"])
                    admin_log(oid, uid, "org_created")
                    return RedirectResponse("/app?welcome=1", 303)
            ctx, _ = need(request)
        uri = security.totp_uri(new_secret, ctx["user"]["email"]) if new_secret else None
        sessions_ = db.all("SELECT token_hash, created, ip, user_agent FROM sessions WHERE user_id=? AND stage IS NULL "
                           "AND expires>? ORDER BY created DESC", uid, time.time())
        locations = db.all("SELECT * FROM known_locations WHERE user_id=? ORDER BY first_seen", uid)
        n_codes = db.one("SELECT COUNT(*) n FROM recovery_codes WHERE user_id=?", uid)["n"]
        return render(request, "app/settings.html", ctx | {"msg": msg, "error": error, "new_secret": new_secret, "uri": uri,
                                                           "codes": codes, "sms_pending": sms_pending, "sessions": sessions_,
                                                           "locations": locations, "n_codes": n_codes,
                                                           "sms_available": messenger.sms_available})

    # ---- Stripe ---------------------------------------------------------------------
    async def stripe_webhook(request: Request):
        if not S.billing_enabled:
            return JSONResponse({"error": "billing off"}, 404)
        payload = await request.body()
        try:
            event = billing.verify_webhook(S.stripe_webhook_secret, payload, request.headers.get("stripe-signature", ""))
        except ValueError:
            return JSONResponse({"error": "bad signature"}, 400)
        billing.apply_event(db, event)
        return JSONResponse({"ok": True})

    # ---- agent API ---------------------------------------------------------------------
    def device_from(request: Request) -> dict | None:
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            return None
        d = db.one("SELECT * FROM devices WHERE token_hash=? AND revoked=0", security.token_hash(auth[7:].strip()))
        if d:
            db.run("UPDATE devices SET last_seen=? WHERE id=?", time.time(), d["id"])
        return d

    async def read_json(request: Request) -> dict | None:
        body = await request.body()
        if len(body) > MAX_BODY:
            return None
        try:
            data = json.loads(body or b"{}")
            return data if isinstance(data, dict) else None
        except ValueError:
            return None

    async def read_sealed(request: Request, d: dict) -> dict | None:
        """Device reports are encrypted to this server's X25519 + ML-KEM-768 key, bound to the endpoint
        and device, so a CDN or proxy in the middle can neither read nor replay them elsewhere."""
        data = await read_json(request)
        if not data or not isinstance(data.get("sealed"), dict):
            return None
        try:
            plain = pqsig.open_sealed(server_kem, data["sealed"], f"{request.url.path}|{d['id']}".encode())
            out = json.loads(plain)
            return out if isinstance(out, dict) else None
        except (ValueError, UnicodeDecodeError):
            return None

    def signed(obj: dict) -> dict:
        return {"bundle": obj, "sig": pqsig.sign(server_key, pqsig.canonical(obj))}

    async def api_server_key(request: Request):
        return JSONResponse({"public": server_pub, "fingerprint": server_fp, "alg": pqsig.ALG,
                             "kem": kem_pub, "kem_sig": kem_sig})

    async def api_enroll(request: Request):
        if security.rate_limited(db, f"enroll:{client_ip(request)}", 20, 3600):
            return JSONResponse({"error": "too many attempts"}, 429)
        data = await read_json(request)
        if not data:
            return JSONResponse({"error": "bad request"}, 400)
        code = str(data.get("code", "")).strip().upper()
        row = db.one("SELECT * FROM enroll_codes WHERE code_hash=? AND used=0 AND expires>?", security.token_hash(code), time.time())
        if not row:
            return JSONResponse({"error": "That code is wrong, expired or already used. Make a new one in the web app."}, 403)
        pub = data.get("pubkey") or {}
        if pub.get("alg") != pqsig.ALG or not pub.get("ed25519") or not pub.get("mldsa65"):
            return JSONResponse({"error": "device key missing"}, 400)
        org = db.one("SELECT * FROM orgs WHERE id=?", row["org_id"])
        n = db.one("SELECT COUNT(*) n FROM devices WHERE org_id=? AND revoked=0", org["id"])["n"]
        if n >= billing.plan(org)["devices"]:
            return JSONResponse({"error": "Your plan's device limit is reached. Upgrade in the web app."}, 402)
        claimed = db.run("UPDATE enroll_codes SET used=1 WHERE code_hash=? AND used=0", row["code_hash"])
        if not claimed:
            return JSONResponse({"error": "code already used"}, 403)
        token = security.new_token()
        name = str(data.get("name") or data.get("hostname") or "device")[:80]
        did = db.insert("INSERT INTO devices (org_id, name, hostname, os, token_hash, pubkey, enrolled, last_seen, version) "
                     "VALUES (?,?,?,?,?,?,?,?,?)", org["id"], name, str(data.get("hostname", ""))[:120],
                     str(data.get("os", ""))[:60], security.token_hash(token), json.dumps(pub), time.time(), time.time(),
                     str(data.get("version", ""))[:20])
        admin_log(org["id"], row["created_by"], "device_enrolled", {"device": name})
        return JSONResponse({"device_id": did, "token": token, "org": org["name"], "org_id": org["id"],
                             "server_key": server_pub, "fingerprint": server_fp,
                             "server_kem": kem_pub, "server_kem_sig": kem_sig})

    async def api_policy(request: Request):
        d = device_from(request)
        if not d:
            return JSONResponse({"error": "unauthorized"}, 401)
        p = current_policy(d["org_id"])
        return JSONResponse(signed({"type": "policy", "org": d["org_id"], "device": d["id"], "version": p["version"],
                                    "issued": time.time(), "toml": p["toml"]}))

    def control_bundle(d: dict) -> dict:
        org = db.one("SELECT frozen, frozen_reason, control_version FROM orgs WHERE id=?", d["org_id"])
        dev = db.one("SELECT frozen, frozen_reason, clear_local_version FROM devices WHERE id=?", d["id"])
        frozen = bool(org["frozen"] or dev["frozen"])
        return signed({"type": "control", "org": d["org_id"], "device": d["id"], "version": org["control_version"],
                       "issued": time.time(), "frozen": frozen,
                       "reason": (org["frozen_reason"] if org["frozen"] else dev["frozen_reason"]) if frozen else None,
                       "clear_local": (not frozen) and dev["clear_local_version"] == org["control_version"]})

    async def api_control(request: Request):
        d = device_from(request)
        if not d:
            return JSONResponse({"error": "unauthorized"}, 401)
        return JSONResponse(control_bundle(d))

    async def api_heartbeat(request: Request):
        d = device_from(request)
        if not d:
            return JSONResponse({"error": "unauthorized"}, 401)
        data = await read_sealed(request, d)
        if data is None:
            return JSONResponse({"error": "bad request (reports must be encrypted)"}, 400)
        inv = json.dumps({k: data.get(k) for k in ("apps", "tools", "os", "hostname", "integrity", "frozen", "guard")})[:200_000]
        db.run("UPDATE devices SET inventory=?, version=?, os=COALESCE(?, os) WHERE id=?", inv,
               str(data.get("version", ""))[:20], (str(data["os"])[:60] if data.get("os") else None), d["id"])
        ctl = db.one("SELECT control_version FROM orgs WHERE id=?", d["org_id"])["control_version"]
        return JSONResponse({"policy_version": current_policy(d["org_id"])["version"], "control_version": ctl, "poll": 30})

    async def api_events(request: Request):
        d = device_from(request)
        if not d:
            return JSONResponse({"error": "unauthorized"}, 401)
        data = await read_sealed(request, d)
        if data is None:
            return JSONResponse({"error": "bad request (reports must be encrypted)"}, 400)
        if not isinstance(data.get("events"), list) or len(data["events"]) > 1000:
            return JSONResponse({"error": "bad request"}, 400)
        # The batch must be signed by this device's own key (a stolen token alone can't forge history).
        if not pqsig.verify(json.loads(d["pubkey"]), pqsig.canonical({"device": d["id"], "events": data["events"]}),
                            data.get("sig") or {}):
            return JSONResponse({"error": "bad signature"}, 403)
        org = db.one("SELECT * FROM orgs WHERE id=?", d["org_id"])
        head, ok, stored = d["chain_head"], d["chain_ok"], 0
        for e in data["events"]:
            try:
                h = _event_hash(e["prev_hash"], e["ts"], e["server"], e["kind"], e.get("tool"), e.get("decision"),
                                e.get("risk"), e["detail"])
            except (KeyError, TypeError):
                continue
            if h != e.get("hash"):
                ok = 0  # doesn't match its own contents: edited
                continue
            if head and e["prev_hash"] != head and not db.one("SELECT 1 FROM events WHERE device_id=? AND hash=?", d["id"], h):
                ok = 0  # a gap: events missing between the last one we saw and this one
            elif ok is None:
                ok = 1
            n = db.run("INSERT OR IGNORE INTO events (org_id, device_id, ts, server, kind, tool, decision, risk, detail, "
                       "prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)", d["org_id"], d["id"], e["ts"], str(e["server"])[:100],
                       e["kind"], e.get("tool"), e.get("decision"), e.get("risk"), vault.enc(e["detail"][:20000]), e["prev_hash"], h)
            stored += 1 if n else 0
            head = h
            if e["kind"] == "tamper" and n:
                notify_org(org, f"Holdshort ANCHOR ALERT on {d['name']}: someone tried to remove or modify Holdshort. "
                                f"{S.public_url}/app/devices/{d['id']}")
            if e["kind"] == "guard" and n:
                try:
                    det = json.loads(e["detail"]) if isinstance(e["detail"], str) else (e["detail"] or {})
                except ValueError:
                    det = {}
                link = f"{S.public_url}/app/devices/{d['id']}"
                if det.get("event") == "canary":
                    text = (f"Holdshort TRIPWIRE on {d['name']}: an AI agent tried to use a decoy secret, which means it was "
                            f"hijacked or is misbehaving. Holdshort froze every agent on that device. Investigate before "
                            f"unfreezing: {link}")
                    accounts.notify_admins(db, messenger, d["org_id"], f"Holdshort: tripwire triggered on {d['name']}", text + "\n")
                    notify_org(org, text)
                elif det.get("event") == "breaker":
                    notify_org(org, f"Holdshort: circuit breaker stopped an agent on {d['name']} (too many blocked or "
                                    f"suspicious actions). {link}")
                elif det.get("event") == "freeze" and det.get("source") == "local":
                    notify_org(org, f"Holdshort: AI agents were frozen on {d['name']} from that computer. {link}")
            if e["kind"] == "flag" and n:
                notify_org(org, f"Holdshort: possible hidden instructions on {d['name']} ({e.get('tool') or e['server']}).")
        db.run("UPDATE devices SET chain_head=?, chain_ok=? WHERE id=?", head, ok, d["id"])
        keep = billing.plan(org)["history_days"]
        db.run("DELETE FROM events WHERE org_id=? AND ts < ?", d["org_id"], time.time() - keep * 86400)
        return JSONResponse({"stored": stored})

    async def api_create_approval(request: Request):
        d = device_from(request)
        if not d:
            return JSONResponse({"error": "unauthorized"}, 401)
        data = await read_sealed(request, d)
        if not data:
            return JSONResponse({"error": "bad request (requests must be encrypted)"}, 400)
        # A hijacked agent mustn't be able to flood the owner's phone and hide the request that matters.
        waiting = db.one("SELECT COUNT(*) n FROM approvals WHERE device_id=? AND status='pending' AND expires>?",
                         d["id"], time.time())["n"]
        if waiting >= 20:
            return JSONResponse({"error": "too many requests are already waiting for approval on this device"}, 429)
        timeout = max(10, min(3600, float(data.get("timeout") or 120)))
        args_json = json.dumps(data.get("args") or {}, ensure_ascii=False)
        if len(args_json) > 400_000:
            return JSONResponse({"error": "request too large to review"}, 413)
        args = vault.enc(args_json)
        aid = db.insert("INSERT INTO approvals (org_id, device_id, server, tool, args, reason, created, expires) "
                     "VALUES (?,?,?,?,?,?,?,?)", d["org_id"], d["id"], str(data.get("server", ""))[:100],
                     str(data.get("tool", ""))[:200], args, str(data.get("reason", ""))[:500], time.time(), time.time() + timeout)
        org = db.one("SELECT * FROM orgs WHERE id=?", d["org_id"])
        notify_org(org, f"Holdshort: {d['name']} wants to use {str(data.get('tool'))[:80]}. Approve or deny: {S.public_url}/app/approvals")
        return JSONResponse({"id": aid})

    async def api_get_approval(request: Request):
        d = device_from(request)
        if not d:
            return JSONResponse({"error": "unauthorized"}, 401)
        a = db.one("SELECT id, status, expires, grant_minutes FROM approvals WHERE id=? AND device_id=?",
                   row_id(request), d["id"])
        if not a:
            return JSONResponse({"error": "not found"}, 404)
        status = a["status"] if not (a["status"] == "pending" and a["expires"] <= time.time()) else "expired"
        # Signed, so a man-in-the-middle can't turn a "denied" into "approved".
        return JSONResponse(signed({"type": "approval", "approval": a["id"], "device": d["id"], "status": status,
                                    "grant_minutes": a["grant_minutes"] if status == "approved" else None}))

    # ---- assembly --------------------------------------------------------------------------
    routes = [
        Route("/", home), Route("/pricing", pricing), Route("/security", security_page), Route("/terms", terms_page), Route("/privacy", privacy_page),
        Route("/.well-known/security.txt", security_txt), Route("/sw.js", service_worker), Route("/install.sh", install_script), Route("/install.ps1", install_script),
        Route("/signup", signup, methods=["GET", "POST"]), Route("/login", login, methods=["GET", "POST"]),
        Route("/login/2fa", login_2fa, methods=["GET", "POST"]), Route("/logout", logout, methods=["POST"]),
        Route("/verify", verify_email, methods=["GET", "POST"]), Route("/forgot", forgot, methods=["GET", "POST"]),
        Route("/reset/{token}", reset, methods=["GET", "POST"]), Route("/app/confirm", confirm, methods=["GET", "POST"]),
        Route("/invite/{token}", accept_invite, methods=["GET", "POST"]),
        Route("/app", overview), Route("/app/devices", devices, methods=["GET", "POST"]),
        Route("/app/devices/{id:int}", device_detail, methods=["GET", "POST"]),
        Route("/app/freeze", freeze, methods=["POST"]), Route("/app/unfreeze", unfreeze, methods=["POST"]),
        Route("/app/approvals", approvals_page), Route("/app/api/pending", pending_json),
        Route("/app/approvals/{id:int}/decide", decide, methods=["POST"]),
        Route("/app/policy", policy_page, methods=["GET", "POST"]),
        Route("/app/activity", activity), Route("/app/activity.csv", activity), Route("/app/report", report),
        Route("/app/team", team, methods=["GET", "POST"]), Route("/app/billing", billing_page, methods=["GET", "POST"]),
        Route("/app/settings", settings_page, methods=["GET", "POST"]),
        Route("/stripe/webhook", stripe_webhook, methods=["POST"]),
        Route("/api/v1/server-key", api_server_key), Route("/api/v1/agent", api_agent),
        Route("/download/{name}", download), Route("/api/v1/enroll", api_enroll, methods=["POST"]),
        Route("/api/v1/policy", api_policy), Route("/api/v1/control", api_control), Route("/api/v1/heartbeat", api_heartbeat, methods=["POST"]),
        Route("/api/v1/events", api_events, methods=["POST"]),
        Route("/api/v1/approvals", api_create_approval, methods=["POST"]),
        Route("/api/v1/approvals/{id:int}", api_get_approval),
        Mount("/static", StaticFiles(directory=str(HERE / "static")), name="static"),
    ]
    origin = S.public_url.split("/", 3)
    origin = f"{origin[0]}//{origin[2]}"
    app = Starlette(routes=routes, middleware=[Middleware(SecurityHeaders, https=S.https, origin=origin)])
    app.state.db, app.state.settings = db, S
    return app


class SecurityHeaders:
    """Strict browser security headers on every response."""

    MAX_BODY = 2_000_000

    def __init__(self, app, https: bool, origin: str):
        self.app, self.https, self.origin = app, https, origin

    async def _drain(self, receive) -> None:
        seen = 0
        while seen <= self.MAX_BODY:
            msg = await receive()
            if msg["type"] != "http.request":
                return
            seen += len(msg.get("body", b""))
            if not msg.get("more_body"):
                return

    async def _reject(self, send, code: int, text: bytes):
        await send({"type": "http.response.start", "status": code, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": text})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        try:
            if int(headers.get(b"content-length", b"0")) > self.MAX_BODY:
                return await self._reject(send, 413, b"request too large")
        except ValueError:
            return await self._reject(send, 400, b"bad content-length")
        # Browser form/API posts must come from our own site (defense in depth on top of CSRF tokens,
        # and it also stops login CSRF). Device API and Stripe don't send browser Origins.
        if scope["method"] not in ("GET", "HEAD", "OPTIONS") and not scope["path"].startswith(("/api/v1/", "/stripe/")):
            o = headers.get(b"origin")
            if o is not None and o.decode("latin-1") != self.origin:
                # Read the (size-capped) body before answering. Replying while the client is still
                # sending makes some systems, Windows especially, reset the connection and lose the 403.
                await self._drain(receive)
                return await self._reject(send, 403, b"cross-site request refused")

        # A handler may answer before it has read what was posted (a redirect to "confirm it's you", a "not allowed").
        # Answering while the body is still unread makes some systems, Windows especially, reset the connection, and
        # the answer is lost. So the rest of the body is read first. It is size-capped above.
        has_body = scope["method"] not in ("GET", "HEAD", "OPTIONS") and headers.get(b"content-length", b"0") != b"0"
        done = {"read": not has_body}

        async def receiving():
            msg = await receive()
            if msg["type"] != "http.request" or not msg.get("more_body"):
                done["read"] = True
            return msg

        async def wrapped(message):
            if message["type"] == "http.response.start" and not done["read"]:
                done["read"] = True
                await self._drain(receive)
            if message["type"] == "http.response.start":
                h = message.setdefault("headers", [])
                extra = {
                    b"content-security-policy": b"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                                b"connect-src 'self'; frame-ancestors 'none'; form-action 'self' https://checkout.stripe.com "
                                                b"https://billing.stripe.com; base-uri 'none'; object-src 'none'",
                    b"x-frame-options": b"DENY", b"x-content-type-options": b"nosniff",
                    b"referrer-policy": b"strict-origin-when-cross-origin",
                    b"permissions-policy": b"camera=(), microphone=(), geolocation=()",
                    b"cross-origin-opener-policy": b"same-origin",
                }
                if self.https:
                    extra[b"strict-transport-security"] = b"max-age=63072000; includeSubDomains"
                # Never let a CDN cache personal pages; static files are safe to cache.
                extra[b"cache-control"] = (b"public, max-age=3600" if scope["path"].startswith("/static/")
                                           else b"private, no-store")
                have = {k.lower() for k, _ in h}
                h.extend((k, v) for k, v in extra.items() if k not in have)
            await send(message)

        return await self.app(scope, receiving, wrapped)


def _ago(ts) -> str:
    if not ts:
        return "never"
    d = time.time() - ts
    for n, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if d >= n:
            k = int(d // n)
            return f"{k} {unit}{'s' if k != 1 else ''} ago"
    return "just now"
