"""Holdshort gateway: the "hypervisor" mode.

Holdshort runs as its own service, holds the real MCP servers and their credentials,
and is the ONLY way an agent can reach them:

    agent (any user)  --HTTP + token-->  holdshort gateway (service account)  -->  MCP servers + secrets

The agent's config contains just the gateway URL and a client token. It never sees
the GitHub token, database password or API key. So removing Holdshort from the agent's
config doesn't hand the agent anything: it simply has no tools (fail closed). Run the
gateway under a separate OS account (see `holdshort harden`) and the agent can't read its
config, stop it, or change its policy either.

Endpoint per server:  POST http://127.0.0.1:7788/mcp/<server-name>   (MCP Streamable HTTP)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import queue
import secrets
import socketserver
import threading
import time
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .policy import Policy
from .proxy import Proxy
from .store import Store, default_home, warn
from .transport import HttpTransport, StdioTransport

EXAMPLE = """\
# Holdshort gateway: the MCP servers only Holdshort can reach. Keep this file readable by the
# Holdshort service account only (it holds secrets). Agents get a URL and a token instead.
[gateway]
listen = "127.0.0.1:7788"

[[server]]
name = "files"
command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/srv/shared"]

# [[server]]
# name = "github"
# command = ["npx", "-y", "@modelcontextprotocol/server-github"]
# env = { GITHUB_PERSONAL_ACCESS_TOKEN = "ghp_..." }   # the agent never sees this
#
# [[server]]
# name = "linear"
# url = "https://mcp.linear.app/mcp"
# headers = { Authorization = "Bearer lin_..." }
"""


def gateway_config_path() -> Path:
    return Path(os.environ.get("HOLDSHORT_GATEWAY_CONFIG", default_home() / "gateway.toml"))


def tokens_path() -> Path:
    return default_home() / "gateway_tokens.json"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def add_token(name: str) -> str:
    """Create a client token for one agent / app. Only its hash is stored; the token is shown once."""
    token = "blg_" + secrets.token_urlsafe(32)
    p = tokens_path()
    data = json.loads(p.read_text()) if p.exists() else {}
    data[name] = {"hash": _hash(token), "created": time.time()}
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    return token


def check_token(token: str) -> str | None:
    p = tokens_path()
    if not token or not p.exists():
        return None
    h = _hash(token)
    for name, rec in json.loads(p.read_text()).items():
        if hmac.compare_digest(rec["hash"], h):
            return name
    return None


class _Collector:
    """Stands in for the agent's stdout: routes responses to the waiting HTTP request."""

    def __init__(self):
        self.waiters: dict[str, queue.Queue] = {}
        self.lock = threading.Lock()
        self.refuse = None   # set by the session: answers requests the server sends to the client

    def expect(self, msg_id) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=1)
        with self.lock:
            self.waiters[json.dumps(msg_id)] = q
        return q

    def write(self, data: bytes) -> int:
        for line in data.splitlines():
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if isinstance(msg, dict) and "id" in msg and "method" not in msg:
                with self.lock:
                    q = self.waiters.pop(json.dumps(msg["id"]), None)
                if q:
                    q.put(msg)
            elif isinstance(msg, dict) and "id" in msg and "method" in msg and self.refuse:
                # The server is asking the client something (folder roots, a model reply, a question for
                # the user). The gateway answers one HTTP request at a time and can't carry that back, so
                # say no straight away; left unanswered, the server would wait and the call would hang.
                self.refuse(msg)
            # server notifications (progress, logs) are not forwarded in this version
        return len(data)

    def flush(self):
        pass


class Session:
    def __init__(self, sid: str, server_cfg: dict, policy: Policy, store: Store, client: str):
        self.id = sid
        self.client = client
        self.out = _Collector()
        if server_cfg.get("url"):
            t = HttpTransport(server_cfg["url"], {k: str(v) for k, v in (server_cfg.get("headers") or {}).items()})
        else:
            env = dict(os.environ) | {k: str(v) for k, v in (server_cfg.get("env") or {}).items()}
            t = StdioTransport(list(server_cfg["command"]), env)
        self.proxy = Proxy(t, server_cfg["name"], policy, store, agent_in=None, agent_out=self.out)
        self.proxy.agent = f"gw-{client}"   # one identity per gateway token, shared across its servers
        self.out.refuse = lambda m: self.proxy.handle_from_agent(json.dumps({
            "jsonrpc": "2.0", "id": m["id"],
            "error": {"code": -32601, "message": "not available through the Holdshort gateway"}}).encode() + b"\n")
        self.proxy.per_agent = True          # what one team's agent reads doesn't make another team's careful
        self.alive = True
        self.proxy.on_server_exit = lambda code: setattr(self, "alive", False)
        from .cloud import Client
        self.proxy.cloud = Client.load()
        self.proxy.start()
        self.last = time.time()

    def close(self):
        self.alive = False
        try:
            self.proxy.stop()
        except Exception:
            pass


class _Server(ThreadingHTTPServer):
    def server_bind(self):
        # The stock HTTP server looks up its own address in DNS between binding and listening.
        # A background service can start before DNS is usable, and that lookup can stall for a
        # long time with the port bound but refusing connections. We don't need the name.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class Gateway:
    def __init__(self, config: dict, policy_path: Path | None = None):
        self.cfg = config
        self.servers = {s["name"]: s for s in config.get("server", [])}
        self.listen = config.get("gateway", {}).get("listen", "127.0.0.1:7788")
        host, _, port = self.listen.rpartition(":")
        self.host, self.port = host or "127.0.0.1", int(port)
        extra = config.get("gateway", {}).get("allowed_hosts", [])
        self.allowed_hosts = {f"{self.host}:{self.port}", f"127.0.0.1:{self.port}", f"localhost:{self.port}", *extra}
        self.store = Store()
        self.policy_path = policy_path
        self.sessions: dict[str, Session] = {}
        self.lock = threading.Lock()

    @classmethod
    def from_file(cls, path: Path, policy_path: Path | None = None) -> "Gateway":
        return cls(tomllib.loads(path.read_text(encoding="utf-8")), policy_path)

    def handler(self):
        gw = self

        class H(BaseHTTPRequestHandler):
            server_version = "Holdshort-Gateway"
            sys_version = ""
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _send(self, code: int, body: dict | None = None, extra: dict | None = None):
                data = json.dumps(body).encode() if body is not None else b""
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                if code >= 400:
                    # We may be refusing before reading the request's body. On a kept-alive connection the
                    # unread body would be parsed as the next request, so end the connection instead.
                    self.send_header("Connection", "close")
                    self.close_connection = True
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def _auth(self) -> tuple[str, dict] | None:
                # DNS-rebinding defense required by the MCP spec for local servers
                if self.headers.get("Host", "") not in gw.allowed_hosts:
                    self._send(403, {"error": "forbidden host"})
                    return None
                origin = self.headers.get("Origin")
                if origin and origin not in {f"http://{h}" for h in gw.allowed_hosts}:
                    self._send(403, {"error": "forbidden origin"})
                    return None
                auth = self.headers.get("Authorization", "")
                client = check_token(auth[7:].strip()) if auth.startswith("Bearer ") else None
                if not client:
                    self._send(401, {"error": "missing or invalid Holdshort gateway token"}, {"WWW-Authenticate": "Bearer"})
                    return None
                parts = self.path.split("?")[0].strip("/").split("/")
                if len(parts) != 2 or parts[0] != "mcp" or parts[1] not in gw.servers:
                    self._send(404, {"error": "unknown server"})
                    return None
                return client, gw.servers[parts[1]]

            def do_GET(self):
                if self._auth():
                    self._send(405, {"error": "server-initiated streams are not supported"}, {"Allow": "POST, DELETE"})

            def do_DELETE(self):
                if not self._auth():
                    return
                with gw.lock:
                    s = gw.sessions.pop(self.headers.get("Mcp-Session-Id", ""), None)
                if s:
                    s.close()
                self._send(204)

            def do_POST(self):
                got = self._auth()
                if not got:
                    return
                client, server_cfg = got
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length > 5_000_000:
                        return self._send(413, {"error": "too large"})
                    raw = self.rfile.read(length)
                    msg = json.loads(raw)
                except ValueError:
                    return self._send(400, {"error": "invalid JSON"})
                if not isinstance(msg, dict):
                    return self._send(400, {"error": "batches are not supported"})
                sid = self.headers.get("Mcp-Session-Id")
                with gw.lock:
                    if msg.get("method") == "initialize":
                        # Don't promise the server things the gateway can't deliver (see _Collector).
                        caps = (msg.get("params") or {}).get("capabilities")
                        if isinstance(caps, dict):
                            for k in ("roots", "sampling", "elicitation"):
                                caps.pop(k, None)
                        sid = secrets.token_urlsafe(24)
                        try:
                            s = Session(sid, server_cfg, Policy.load(gw.policy_path), gw.store, client)
                        except Exception as e:
                            warn(f"gateway: couldn't start {server_cfg['name']}: {e!r}")
                            return self._send(502, {"error": "couldn't start the MCP server"})
                        gw.sessions[sid] = s
                    else:
                        s = gw.sessions.get(sid or "")
                if s is None or s.proxy.server != server_cfg["name"]:
                    return self._send(404, {"error": "unknown or expired session; initialize again"})
                if not s.alive:
                    return self._send(502, {"error": "the MCP server stopped"})
                s.last = time.time()
                line = json.dumps(msg).encode() + b"\n"
                if "method" in msg and "id" in msg:
                    q = s.out.expect(msg["id"])
                    try:
                        s.proxy.handle_from_agent(line)
                    except Exception as e:   # same rule as `holdshort run`: a bug fails closed, never open
                        warn(f"gateway: error handling a request: {e!r}")
                        s.proxy._fail_safe(line)
                    try:
                        reply = q.get(timeout=s.proxy.policy.approval_timeout + 60)
                    except queue.Empty:
                        return self._send(504, {"error": "timed out"})
                    return self._send(200, reply, {"Mcp-Session-Id": sid})
                try:
                    s.proxy.handle_from_agent(line)
                except Exception as e:
                    warn(f"gateway: error handling a message: {e!r}")
                self._send(202, None, {"Mcp-Session-Id": sid})

        return H

    def reap(self, idle: float = 3600):
        while True:
            time.sleep(60)
            with self.lock:
                dead = [k for k, s in self.sessions.items() if not s.alive or time.time() - s.last > idle]
                gone = [self.sessions.pop(k) for k in dead]
            for s in gone:
                s.close()

    def serve(self, ready: threading.Event | None = None) -> ThreadingHTTPServer:
        httpd = _Server((self.host, self.port), self.handler())
        httpd.daemon_threads = True
        self.httpd = httpd
        threading.Thread(target=self.reap, daemon=True).start()
        if ready:
            ready.set()
        return httpd
