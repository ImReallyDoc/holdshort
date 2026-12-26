"""Local dashboard: approve or deny held actions, see what your agents can do and did.

This page can approve actions, so it is locked down:
  * listens on 127.0.0.1 only
  * every API call needs a random per-run token embedded in the page; other
    websites can't read the page, so they can't get the token (blocks CSRF)
  * the Host header must be localhost/127.0.0.1 (blocks DNS rebinding)
  * a browser Origin, when sent, must be this dashboard
  * POSTs must be JSON, which plain HTML forms on other sites can't send
"""
from __future__ import annotations

import csv
import io
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources

from .store import Store, stamp


def export_rows(store: Store, fmt: str, since_ts: float = 0) -> tuple[bytes, str]:
    events = list(reversed(store.events(limit=1_000_000, since_ts=since_ts)))
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "time_utc", "time_local", "server", "kind", "tool", "decision", "risk", "detail", "hash"])
        for e in events:
            w.writerow([e["id"], stamp(e["ts"], utc=True), stamp(e["ts"]), e["server"], e["kind"],
                        e["tool"] or "", e["decision"] or "", e["risk"] or "",
                        json.dumps(e["detail"], ensure_ascii=False), e["hash"] or ""])
        return buf.getvalue().encode(), "text/csv"
    lines = [json.dumps({"id": e["id"], "time_utc": stamp(e["ts"], utc=True), "time_local": stamp(e["ts"]),
                         "ts": e["ts"], "server": e["server"], "kind": e["kind"], "tool": e["tool"],
                         "decision": e["decision"], "risk": e["risk"], "detail": e["detail"], "hash": e["hash"]},
                        ensure_ascii=False) for e in events]
    return ("\n".join(lines) + "\n").encode(), "application/x-ndjson"


LOCKED_PAGE = (b"<!doctype html><meta charset=utf-8><title>Holdshort</title><body style='font:16px system-ui;margin:15vh auto;"
               b"max-width:32rem;padding:0 1rem'><h2>Open the dashboard from your terminal</h2><p>For your safety this page "
               b"only opens through the private link Holdshort prints when you run <code>holdshort dashboard</code>. That way "
               b"nothing else on this computer, including an AI agent, can open it and approve its own requests.</p>")


def make_handler(store: Store, token: str, port: int, key: str | None = None):
    """key: a secret only the person who started the dashboard gets (it's in the link that opens their
    browser). Without it, another local program, such as an AI agent with a web tool, could load the
    page, read the API token inside it, and approve its own requests."""
    cookie_name, cookie_value = f"holdshort_dash_{port}", secrets.token_urlsafe(24)
    from . import __version__, hooks
    from .guard import list_snapshots, restore, restore_session, session_plan, sessions
    from .policy import Policy, PolicyError
    snap_root = Path(store.path).parent / "snapshots"
    policy_file = Path(store.path).parent / "policy.toml"
    cached: dict = {"at": 0.0, "policy": None}

    def policy() -> Policy:
        if cached["policy"] is None or time.monotonic() - cached["at"] > 10:
            try:
                cached["policy"] = Policy.load(policy_file)
            except PolicyError:
                cached["policy"] = cached["policy"] or Policy.load(None)
            cached["at"] = time.monotonic()
        return cached["policy"]

    def autopilot() -> dict:
        forced = policy().guard.get("autopilot", "owner")
        return {"on": forced if isinstance(forced, bool) else store.autopilot(), "forced": isinstance(forced, bool)}

    def undo_sessions() -> list[dict]:
        out = []
        for g in sessions(snap_root, 12):
            plan = session_plan(g)
            out.append({"session": g["session"], "first": g["first"], "last": g["last"], "changed": len(g["files"]),
                        "restore": [m["path"] for m in plan["restore"]], "new": plan["new"]})
        return out

    off_cache: dict = {"at": 0.0, "found": {}}

    def switched_off() -> dict:
        """{app id: why its checks are off}. Looked up every few seconds, not on every refresh of the page."""
        if time.time() - off_cache["at"] > 5:
            from .anchors import switched_off as find
            found: dict = {}
            try:
                for a, path, setting in find(store):
                    found.setdefault(a, hooks.off_words(a, Path(path), setting))
            except Exception:
                pass
            off_cache.update(at=time.time(), found=found)
        return off_cache["found"]

    def agents() -> list[dict]:
        off = switched_off()
        return [{"id": a, "name": hooks.AGENTS[a], "present": hooks.app_dir(a, p).is_dir(), "watched": hooks.installed(p)}
                | ({"off": off[a]} if a in off else {}) for a, p in hooks.hook_files()]
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}
    page = resources.files("holdshort").joinpath("dashboard.html").read_text(encoding="utf-8").replace("__TOKEN__", token)

    class Handler(BaseHTTPRequestHandler):
        server_version = "Holdshort"
        sys_version = ""

        timeout = 20        # seconds a connection may sit silent; without it, one that never finishes its request holds a thread for good

        def log_message(self, *a):
            pass

        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'none'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj) -> None:
            self._send(code, json.dumps(obj, default=str).encode(), "application/json")

        def _has_cookie(self) -> bool:
            for part in self.headers.get("Cookie", "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == cookie_name and secrets.compare_digest(value, cookie_value):
                    return True
            return False

        def _guard(self, need_token: bool) -> bool:
            if self.headers.get("Host", "") not in allowed_hosts:
                self._send(403, b"forbidden host", "text/plain")
                return False
            if key is not None and need_token and not self._has_cookie():
                self._send(403, b"open the dashboard from your terminal: holdshort dashboard", "text/plain")
                return False
            origin = self.headers.get("Origin")
            if origin is not None and origin not in allowed_origins:
                self._send(403, b"forbidden origin", "text/plain")
                return False
            if need_token and not secrets.compare_digest(self.headers.get("X-Holdshort-Token", ""), token):
                self._send(403, b"bad token", "text/plain")
                return False
            return True

        def _body(self) -> dict | None:
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                self._send(415, b"json only", "text/plain")
                return None
            try:
                length = max(0, min(int(self.headers.get("Content-Length", "0")), 10_000))
                body = json.loads(self.rfile.read(length) or b"{}")
                return body if isinstance(body, dict) else {}
            except ValueError:
                self._json(400, {"ok": False})
                return None

        def do_GET(self):
            path, _, query = self.path.partition("?")
            if path in ("/", "/index.html"):
                if not self._guard(False):
                    return
                if key is None or self._has_cookie():
                    self._send(200, page.encode(), "text/html; charset=utf-8")
                elif secrets.compare_digest(urllib.parse.parse_qs(query).get("k", [""])[0], key):
                    # Swap the link's key for a cookie scripts can't read, and drop the key from the address bar.
                    self._send(303, b"", "text/plain", {"Location": "/", "Set-Cookie":
                               f"{cookie_name}={cookie_value}; HttpOnly; SameSite=Strict; Path=/"})
                else:
                    self._send(403, LOCKED_PAGE, "text/html; charset=utf-8")
                return
            if path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
                return
            if not self._guard(True):
                return
            if path == "/api/state":
                self._json(200, {"pending": store.pending(), "tools": store.tools(), "grants": store.grants(),
                                 "suggestions": store.suggestions(), "remembered": store.remembered(),
                                 "events": store.events(150), "frozen": store.frozen(),
                                 "stopped": store.guard_stopped(), "guard": store.guard_state("device"),
                                 "canaries": len(store.canaries()),
                                 "snapshots": list_snapshots(snap_root, 20), "version": __version__,
                                 "habits": store.habits() if policy().guard.get("habits", True) else [],
                                 "habits_off": not policy().guard.get("habits", True),
                                 "autopilot": autopilot(), "sessions": undo_sessions(), "daily": store.daily(14),
                                 "agents": agents()})
            elif path == "/api/verify":
                self._json(200, store.verify())
            elif path == "/api/export":
                fmt = "csv" if "format=csv" in query else "jsonl"
                body, ctype = export_rows(store, fmt)
                self._send(200, body, ctype,
                           {"Content-Disposition": f'attachment; filename="holdshort-audit.{fmt}"'})
            else:
                self._send(404, b"not found", "text/plain")

        def do_POST(self):
            if not self._guard(True):
                return
            body = self._body()
            if body is None:
                return
            try:
                if self.path == "/api/decide":
                    aid = int(body["id"])
                    decision = {"approve": "approved", "deny": "denied"}[body["decision"]]
                    a = store.get_approval(aid)
                    ok = store.decide(aid, decision)
                    minutes = body.get("minutes")
                    if ok and a and (body.get("remember") or minutes):
                        store.grant(a["server"], a["tool"], "allow" if decision == "approved" else "deny",
                                    minutes=max(1, min(int(minutes), 1440)) if minutes else None)
                    self._json(200, {"ok": ok})
                elif self.path == "/api/suggestion":
                    store.grant(str(body["server"]), str(body["tool"]), "allow",
                                args_match=body.get("args_match") or None, label=str(body.get("label", ""))[:200])
                    self._json(200, {"ok": True})
                elif self.path == "/api/revoke":
                    store.revoke_grant(int(body["id"]))
                    self._json(200, {"ok": True})
                elif self.path == "/api/trust":
                    self._json(200, {"ok": store.trust_tool(str(body["server"]), str(body["tool"]))})
                elif self.path == "/api/freeze":
                    store.freeze(str(body.get("reason") or "frozen from the dashboard")[:200], "local dashboard")
                    store.log("holdshort", "guard", None, "frozen", "high", {"reason": "frozen from the dashboard", "event": "freeze", "source": "local"})
                    self._json(200, {"ok": True})
                elif self.path == "/api/unfreeze":
                    f = store.frozen()
                    if f and f.get("source") == "cloud":
                        self._json(409, {"ok": False, "error": "This freeze came from Holdshort Cloud. Lift it there."})
                    elif body.get("confirm") != "unfreeze":
                        self._json(400, {"ok": False, "error": 'Type "unfreeze" to confirm.'})
                    else:
                        store.unfreeze()
                        store.guard_resume()
                        store.log("holdshort", "guard", None, "unfrozen", None, {"event": "unfreeze", "by": "local dashboard"})
                        self._json(200, {"ok": True})
                elif self.path == "/api/resume":
                    store.guard_resume(str(body["key"]))
                    store.log("holdshort", "guard", None, "unfrozen", None, {"event": "resume", "by": "local dashboard"})
                    self._json(200, {"ok": True})
                elif self.path == "/api/calm":
                    store.guard_clear_taint()
                    store.log("holdshort", "guard", None, None, None, {"event": "taint_cleared", "by": "local dashboard"})
                    self._json(200, {"ok": True})
                elif self.path == "/api/undo":
                    path = restore(snap_root, str(body["id"]))
                    store.log("holdshort", "guard", None, "undone", None, {"event": "undo", "snapshot": str(body["id"]), "path": path})
                    self._json(200, {"ok": True, "path": path})
                elif self.path == "/api/autopilot":
                    if autopilot()["forced"]:
                        self._json(409, {"ok": False, "error": "Autopilot is set by policy and can't be changed here."})
                    else:
                        on = body.get("on") is True
                        store.autopilot(on)
                        store.log("holdshort", "guard", None, "autopilot", None, {"event": f"autopilot {'on' if on else 'off'}", "by": "local dashboard"})
                        self._json(200, {"ok": True, "on": on})
                elif self.path == "/api/habit":
                    head, reason = str(body["head"])[:80], str(body["reason"])[:200]
                    if body.get("forget"):
                        store.drop_habit(head, reason)
                    else:
                        store.add_habit(head, reason, int(body.get("seen") or 0))     # refuses what can never be routine
                    store.log("holdshort", "guard", None, "habit", None, {"event": "habit removed" if body.get("forget") else "habit added",
                                                                     "command": head, "reason": reason, "by": "local dashboard"})
                    self._json(200, {"ok": True})
                elif self.path == "/api/learn":
                    # In its own process: reading a month of history borrows the clock, and this one must keep the real time.
                    days = max(1, min(int(body.get("days") or 30), 365))
                    run = subprocess.run([sys.executable, "-P", "-m", "holdshort", "learn", "--json", "--days", str(days)],
                                         capture_output=True, text=True, timeout=300,
                                         env=os.environ | {"HOLDSHORT_HOME": str(Path(store.path).parent),
                                                           "PYTHONPATH": str(Path(__file__).resolve().parent.parent)})
                    self._json(200, {"ok": True} | json.loads(run.stdout)) if run.returncode == 0 else \
                        self._json(500, {"ok": False, "error": (run.stderr or "couldn't read your history").strip()[-300:]})
                elif self.path == "/api/prove":
                    from . import prove
                    if body.get("command") is not None:
                        self._json(200, {"ok": True} | prove.try_commands([str(body["command"])[:20_000]], policy())[0])
                    else:
                        self._json(200, {"ok": True} | prove.run(policy()))
                elif self.path == "/api/undo-session":
                    group = next((g for g in sessions(snap_root, 50) if g["session"] == str(body["session"])), None)
                    if group is None:
                        self._json(404, {"ok": False, "error": "That session's copies are gone."})
                    else:
                        done = restore_session(snap_root, group)
                        store.log("holdshort", "guard", None, "undone", None, {"event": "undo session", "session": group["session"],
                                                                         "paths": done["restored"], "by": "local dashboard"})
                        self._json(200, {"ok": not done["failed"], "restored": done["restored"], "new": done["new"],
                                         "failed": [p for p, _ in done["failed"]]})
                elif self.path == "/api/forget":
                    store.forget(str(body["server"]), str(body["tool"]))
                    self._json(200, {"ok": True})
                else:
                    self._send(404, b"not found", "text/plain")
            except (KeyError, ValueError, TypeError, OSError, subprocess.SubprocessError) as e:
                self._json(400, {"ok": False, "error": str(e)[:200] if isinstance(e, (ValueError, OSError)) else ""})

    return Handler


class QuietServer(ThreadingHTTPServer):
    """A connection that is dropped or goes silent is not news: say nothing, where the stock server prints a stack trace
    into the terminal the dashboard was started from."""
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


def serve(port: int = 7777, open_browser: bool = True, store: Store | None = None) -> None:
    store = store or Store()
    token, key = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    try:
        httpd = QuietServer(("127.0.0.1", port), make_handler(store, token, port, key))
    except OSError:
        print(f"Port {port} is busy. Is the dashboard already open? Try: holdshort dashboard --port {port + 1}")
        return
    url = f"http://127.0.0.1:{port}/?k={key}"
    print(f"Holdshort dashboard running (Ctrl+C to stop). Your private link:\n  {url}", flush=True)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
