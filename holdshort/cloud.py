"""Connect this device to Holdshort Cloud: signed fleet policy, phone approvals, central audit trail.

Trust model:
  * At enrollment the device creates its own hybrid (Ed25519 + ML-DSA-65) key and
    pins the server's hybrid key. Afterwards it accepts only policies and approval
    decisions signed by that pinned key, and refuses policy versions older than the
    newest it has seen (no rollback to a weaker policy).
  * Event batches are signed with the device key, so a stolen device token alone
    can't forge this device's history.
  * HTTPS only (TLS 1.3, hybrid post-quantum key exchange where OpenSSL supports it),
    no redirects. Plain http is allowed only for localhost development.
"""
from __future__ import annotations

import json
import os
import platform
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import __version__, pqsig
from .store import default_home, warn

LOCAL = {"localhost", "127.0.0.1", "::1"}


def config_path() -> Path:
    return default_home() / "cloud.json"


def policy_cache_path() -> Path:
    return default_home() / "cloud_policy.json"


class CloudError(Exception):
    pass


def _write_private(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirects are not followed", headers, fp)


def _opener(url: str):
    host = urllib.parse.urlparse(url).hostname
    ctx = ssl.create_default_context()
    if os.environ.get("HOLDSHORT_ALLOW_TLS12") != "1":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3  # needed for hybrid post-quantum key exchange
    extra = os.environ.get("HOLDSHORT_CA_BUNDLE")
    if extra:
        ctx.load_verify_locations(extra)
    if url.startswith("http://") and host not in LOCAL:
        raise CloudError("Holdshort Cloud must be reached over https://")
    return urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))


def _call(url: str, method: str = "GET", body: dict | None = None, token: str | None = None, timeout: float = 10) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json", "User-Agent": f"holdshort/{__version__}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _opener(url).open(req, timeout=timeout) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("error")
        except Exception:
            msg = None
        raise CloudError(msg or f"server returned HTTP {e.code}") from None
    except (urllib.error.URLError, socket.timeout, ConnectionError, ssl.SSLError) as e:
        raise CloudError(f"can't reach Holdshort Cloud ({getattr(e, 'reason', e)})") from None


def enroll(url: str, code: str, name: str | None = None) -> dict:
    if not pqsig.available():
        raise CloudError("this Python's 'cryptography' package lacks ML-DSA; run: pip install -U 'holdshort[cloud]'")
    url = url.rstrip("/")
    device_key = pqsig.generate()
    resp = _call(f"{url}/api/v1/enroll", "POST", {
        "code": code.strip().upper(), "pubkey": pqsig.public_of(device_key), "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}", "name": name or socket.gethostname(), "version": __version__})
    server_key = resp["server_key"]
    if pqsig.fingerprint(server_key) != resp.get("fingerprint"):
        raise CloudError("server key fingerprint mismatch")
    if not pqsig.verify(server_key, pqsig.canonical(resp.get("server_kem") or {}), resp.get("server_kem_sig") or {}):
        raise CloudError("the server's encryption key isn't signed by its signing key; refusing to connect")
    cfg = {"url": url, "device_id": resp["device_id"], "token": resp["token"], "org": resp["org"],
           "org_id": resp["org_id"], "server_key": server_key, "fingerprint": resp["fingerprint"],
           "device_key": device_key, "server_kem": resp["server_kem"], "policy_version": 0, "event_cursor": 0, "enrolled": time.time()}
    _write_private(config_path(), cfg)
    return cfg


def verified_policy_toml() -> tuple[str | None, str | None]:
    """The cached fleet policy, re-verified against the pinned key every time it's loaded.
    Returns (toml, problem)."""
    cp, pp = config_path(), policy_cache_path()
    if not cp.exists() or not pp.exists():
        return None, None
    try:
        cfg = json.loads(cp.read_text())
        cached = json.loads(pp.read_text())
        b = cached["bundle"]
        if not pqsig.verify(cfg["server_key"], pqsig.canonical(b), cached["sig"]):
            return None, "the saved fleet policy's signature doesn't verify (it may have been tampered with)"
        if b.get("type") != "policy" or b.get("org") != cfg["org_id"] or b.get("device") != cfg["device_id"]:
            return None, "the saved fleet policy belongs to a different organization or device"
        return b["toml"], None
    except RuntimeError as e:
        return None, str(e)
    except Exception as e:
        return None, f"can't read the saved fleet policy ({type(e).__name__})"


class Client:
    def __init__(self, cfg: dict):
        self.cfg = cfg

    @classmethod
    def load(cls) -> "Client | None":
        p = config_path()
        if not p.exists():
            return None
        try:
            return cls(json.loads(p.read_text()))
        except Exception:
            return None

    def _save(self) -> None:
        # Re-read first: several proxies may share this file.
        try:
            disk = json.loads(config_path().read_text())
        except Exception:
            disk = {}
        for k in ("policy_version", "event_cursor"):
            self.cfg[k] = max(self.cfg.get(k, 0), disk.get(k, 0))
        _write_private(config_path(), self.cfg)

    def call(self, path: str, method: str = "GET", body: dict | None = None, timeout: float = 10) -> dict:
        return _call(self.cfg["url"] + path, method, body, self.cfg["token"], timeout)

    def call_sealed(self, path: str, body: dict, timeout: float = 10) -> dict:
        """POST a report encrypted end-to-end to the server (X25519 + ML-KEM-768, AES-256-GCM),
        bound to this endpoint and device so it can't be read or replayed by anything in between."""
        sealed = pqsig.seal(self.cfg["server_kem"], pqsig.canonical(body), f"{path}|{self.cfg['device_id']}".encode())
        return self.call(path, "POST", {"sealed": sealed}, timeout)

    def _check(self, resp: dict, kind: str) -> dict:
        b, sig = resp.get("bundle") or {}, resp.get("sig") or {}
        if not pqsig.verify(self.cfg["server_key"], pqsig.canonical(b), sig):
            raise CloudError(f"{kind} from the server failed signature verification; ignoring it")
        if b.get("type") != kind or b.get("device") != self.cfg["device_id"]:
            raise CloudError(f"{kind} was meant for a different device; ignoring it")
        return b

    # ---- policy ---------------------------------------------------------
    def sync_policy(self) -> int:
        resp = self.call("/api/v1/policy")
        b = self._check(resp, "policy")
        if b.get("org") != self.cfg["org_id"]:
            raise CloudError("policy is for a different organization")
        if int(b["version"]) < int(self.cfg.get("policy_version", 0)):
            raise CloudError("server sent an older policy than this device already has; refusing the downgrade")
        from .policy import Policy, PolicyError
        try:
            Policy.from_toml("", b["toml"])
        except PolicyError as e:
            raise CloudError(f"fleet policy is invalid: {e}")
        _write_private(policy_cache_path(), resp)
        self.cfg["policy_version"] = int(b["version"])
        self._save()
        return int(b["version"])

    # ---- kill switch ----------------------------------------------------
    def sync_control(self, store) -> dict:
        """Apply the signed freeze/unfreeze state from the cloud. A replayed older 'unfrozen'
        answer can't lift a newer freeze: versions only move forward."""
        b = self._check(self.call("/api/v1/control", timeout=5), "control")
        if b.get("org") != self.cfg["org_id"]:
            raise CloudError("control message is for a different organization")
        v, have = int(b["version"]), store.control_version()
        if v < have:
            raise CloudError("server sent an older control state than this device has; ignoring it")
        cur = store.frozen()
        if b.get("frozen"):
            if not cur:
                store.freeze(str(b.get("reason") or "frozen from Holdshort Cloud")[:200], "cloud")
                store.log("holdshort", "guard", None, "frozen", "high", {"event": "freeze", "source": "cloud", "reason": b.get("reason")})
        elif cur and v > have and (cur.get("source") == "cloud" or b.get("clear_local")):
            store.unfreeze()
            if b.get("clear_local"):
                store.guard_resume()
            store.log("holdshort", "guard", None, "unfrozen", None, {"event": "unfreeze", "by": "cloud"})
        store.set_control_version(v)
        return b

    # ---- events ---------------------------------------------------------
    def push_events(self, store, batch: int = 500) -> int:
        sent = 0
        while True:
            rows = store.raw_events(after_id=int(self.cfg.get("event_cursor", 0)), limit=batch)
            if not rows:
                return sent
            events = [{"ts": r["ts"], "server": r["server"], "kind": r["kind"], "tool": r["tool"],
                       "decision": r["decision"], "risk": r["risk"], "detail": r["detail"],
                       "prev_hash": r["prev_hash"], "hash": r["hash"]} for r in rows if r["hash"]]
            body = {"events": events}
            body["sig"] = pqsig.sign(self.cfg["device_key"], pqsig.canonical({"device": self.cfg["device_id"], "events": events}))
            self.call_sealed("/api/v1/events", body, timeout=20)
            self.cfg["event_cursor"] = rows[-1]["id"]
            self._save()
            sent += len(events)

    # ---- inventory ------------------------------------------------------
    def heartbeat(self, store) -> dict:
        from .apps import find_configs, is_wrapped, servers
        apps = []
        for app, path in find_configs():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            apps.append({"app": app, "servers": [{"name": n, "protected": is_wrapped(c)} for n, c in servers(data)]})
        tools = [{k: t[k] for k in ("server", "name", "risk", "action", "changed")} for t in store.tools()][:2000]
        from .anchors import integrity
        return self.call_sealed("/api/v1/heartbeat", {"integrity": integrity(), "frozen": store.frozen(),
                                                       "guard": {"canaries": len(store.canaries())}, "version": __version__, "os": f"{platform.system()} {platform.release()}",
                                                       "hostname": socket.gethostname(), "apps": apps, "tools": tools})

    # ---- approvals ------------------------------------------------------
    def create_approval(self, server: str, tool: str, args: dict, reason: str, timeout: float) -> int:
        return int(self.call_sealed("/api/v1/approvals", {"server": server, "tool": tool, "args": args,
                                                           "reason": reason, "timeout": timeout}, timeout=5)["id"])

    def approval_status(self, approval_id: int) -> str:
        return self.approval_answer(approval_id)[0]

    def approval_answer(self, approval_id: int) -> tuple[str, int | None]:
        """(status, minutes to keep allowing this tool), from a server-signed answer."""
        b = self._check(self.call(f"/api/v1/approvals/{approval_id}", timeout=5), "approval")
        if b.get("approval") != approval_id:
            raise CloudError("approval answer is for a different request")
        m = b.get("grant_minutes")
        return b["status"], (max(1, min(int(m), 1440)) if m else None)


def background_sync(client: Client, store, stop, on_policy_change=None, every: float = 15) -> None:
    """Runs in a proxy thread: obey the kill switch, ship events, report inventory, pick up policy
    changes. Never raises."""
    last_beat = 0.0
    while not stop.is_set():
        try:
            client.sync_control(store)
        except CloudError as e:
            warn(f"cloud control: {e}")
        except Exception as e:  # pragma: no cover
            warn(f"cloud control error: {e!r}")
        try:
            client.push_events(store)
            if time.time() - last_beat > 60:
                info = client.heartbeat(store)
                last_beat = time.time()
                if int(info.get("policy_version", 0)) > int(client.cfg.get("policy_version", 0)):
                    client.sync_policy()
                    if on_policy_change:
                        on_policy_change()
        except CloudError as e:
            warn(f"cloud sync: {e}")
        except Exception as e:  # pragma: no cover
            warn(f"cloud sync error: {e!r}")
        stop.wait(every)
