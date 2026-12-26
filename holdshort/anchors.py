"""Anchors: keep Holdshort in place and notice when someone tries to take it out.

  * Watchdog   - finds AI-app MCP servers that don't go through Holdshort (someone unwrapped a
                 config, or a new server appeared), records a tamper event, alerts, and can
                 re-wrap automatically.
  * Integrity  - hashes Holdshort's own installed files and compares them with the manifest
                 written at build time, so a quietly edited Holdshort is noticed.
  * The cloud adds a third anchor: devices that stop reporting, or report tampering,
    are flagged on the dashboard and through your webhook.

On its own, a program running as your user can't stop another program running as your
user. That's why the strongest anchor is gateway mode under a separate account (`holdshort harden`).
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from .apps import find_configs, is_wrapped, servers, wrap
from .notify import Notifier
from .store import Store, warn

MANIFEST = Path(__file__).with_name("_manifest.json")


def _goes_through_gateway(cfg: dict) -> bool:
    url = str(cfg.get("url") or cfg.get("serverUrl") or "")
    return "/mcp/" in url and any(h in url for h in ("127.0.0.1:7788", "localhost:7788")) or \
        bool((cfg.get("headers") or {}).get("Authorization", "").startswith("Bearer blg_"))


def unprotected() -> list[tuple[str, Path, str]]:
    """(app, config path, server name) for every MCP server that bypasses Holdshort."""
    out = []
    for app, path in find_configs():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        for name, cfg in servers(data):
            if not is_wrapped(cfg) and not _goes_through_gateway(cfg):
                out.append((app, path, name))
    return out


def unhooked() -> list[tuple[str, str]]:
    """(app, settings path) for every coding agent where Holdshort's hook was installed and is now gone."""
    from .hooks import AGENTS, hook_files, installed
    try:
        was = set(Store()._get("hooks_installed") or [])
    except Exception:
        return []
    return [(AGENTS[a], str(p)) for a, p in hook_files() if str(p) in was and not installed(p)]


def switched_off(store: Store | None = None) -> list[tuple[str, str, str]]:
    """(app id, settings file, setting) wherever an app's own setting stops it running Holdshort's hook: in the person's
    settings (or their organization's), and in the project folders Holdshort has lately worked in. Only apps Holdshort is
    installed in count."""
    from .hooks import OFF_FILES, hook_files, installed, project_off, user_off
    files, out, seen = dict(hook_files()), [], set()
    mine = [a for a in OFF_FILES if installed(files[a])]
    for agent in mine:
        hit = user_off(agent)
        if hit:
            out.append((agent, str(hit[0]), hit[1]))
    try:
        folders = list((store or Store())._get("worked_in") or {})
    except Exception:
        folders = []
    for folder in folders[-40:]:
        for agent, path, setting in project_off(folder):
            if agent in mine and str(path) not in seen:
                seen.add(str(path))
                out.append((agent, str(path), setting))
    return out


# ---- integrity of Holdshort itself ------------------------------------------------
def package_files() -> list[Path]:
    root = Path(__file__).parent
    return sorted(p for p in root.rglob("*") if p.is_file() and (p.suffix in (".py", ".html", ".json") or p.parent.name == "bin")
                  and "__pycache__" not in p.parts and p.name != "_manifest.json")


def compute_manifest() -> dict:
    root = Path(__file__).parent
    return {str(p.relative_to(root)).replace("\\", "/"): hashlib.sha256(p.read_bytes()).hexdigest() for p in package_files()}


def write_manifest() -> Path:
    MANIFEST.write_text(json.dumps({"files": compute_manifest(), "built": time.time()}, indent=1, sort_keys=True))
    return MANIFEST


def integrity() -> dict:
    """{"status": ok|modified|no-manifest, "changed": [...], "digest": ...}"""
    current = compute_manifest()
    digest = hashlib.sha256(json.dumps(current, sort_keys=True).encode()).hexdigest()[:16]
    if not MANIFEST.exists():
        return {"status": "no-manifest", "changed": [], "digest": digest}
    expected = json.loads(MANIFEST.read_text()).get("files", {})
    changed = sorted(k for k in set(expected) | set(current) if expected.get(k) != current.get(k))
    return {"status": "ok" if not changed else "modified", "changed": changed[:20], "digest": digest}


# ---- the watchdog -------------------------------------------------------------
def scan() -> list[dict]:
    findings = [{"type": "unprotected", "app": app, "server": name, "config": str(path)}
                for app, path, name in unprotected()]
    findings += [{"type": "unhooked", "app": app, "config": path} for app, path in unhooked()]
    from .hooks import AGENTS, off_words
    findings += [{"type": "switched_off", "app": AGENTS[a], "config": path, "setting": setting, "words": off_words(a, Path(path), setting)}
                 for a, path, setting in switched_off()]
    integ = integrity()
    if integ["status"] == "modified":
        findings.append({"type": "modified", "files": integ["changed"]})
    return findings


def respond(findings: list[dict], store: Store, notify: dict | None = None, rewrap: bool = False,
            source: str = "watchdog") -> list[str]:
    """Record, alert and (optionally) re-wrap. Returns the server names re-wrapped."""
    fixed: list[str] = []
    bypass = [f for f in findings if f["type"] == "unprotected"]
    if bypass:
        if rewrap:
            for path in {f["config"] for f in bypass}:
                try:
                    fixed += wrap(Path(path))[0]
                except Exception as e:
                    warn(f"couldn't re-wrap {path}: {e}")
        names = ", ".join(f"{f['app']} / {f['server']}" for f in bypass)
        store.log(source, "tamper", None, "rewrapped" if fixed else "detected", "high",
                  {"reasons": [f"MCP servers not protected by Holdshort: {names}"], "rewrapped": fixed})
        Notifier(notify or {}).flagged(source, "Holdshort protection", [f"unprotected servers: {names}"])
    gone = [f for f in findings if f["type"] == "unhooked"]
    if gone:
        back = []
        if rewrap:
            from .hooks import hook_files, install
            for agent, path in hook_files():
                if str(path) in {f["config"] for f in gone}:
                    try:
                        install(agent, path)
                        back.append(agent)
                    except Exception as e:
                        warn(f"couldn't put the hook back in {path}: {e}")
        names = ", ".join(f["app"] for f in gone)
        store.log(source, "tamper", None, "rewrapped" if back else "detected", "high",
                  {"reasons": [f"Holdshort's hook was removed from: {names}"], "rewrapped": back})
        Notifier(notify or {}).flagged(source, "Holdshort protection", [f"hook removed from {names}"])
        fixed += back
    off = [f for f in findings if f["type"] == "switched_off"]
    if off:
        store.log(source, "tamper", None, "detected", "high", {"reasons": [f["words"] + ". Nothing that app does there is checked "
                                                                           "until that setting is removed." for f in off]})
        Notifier(notify or {}).flagged(source, "Holdshort protection", [f["words"] for f in off])
    for f in findings:
        if f["type"] == "modified":
            store.log(source, "tamper", None, "detected", "high",
                      {"reasons": ["Holdshort's own files were modified: " + ", ".join(f["files"][:5])]})
            Notifier(notify or {}).flagged(source, "Holdshort integrity", ["Holdshort's files were modified"])
    return fixed


def check(store: Store, notify: dict | None = None, rewrap: bool = False) -> list[dict]:
    findings = scan()
    if findings:
        respond(findings, store, notify, rewrap)
    return findings


def watch(interval: float, rewrap: bool, notify: dict, stop=None) -> None:
    """Re-check every `interval` seconds; alert only when something new appears."""
    store = Store()
    last: set = set()
    while not (stop and stop.is_set()):
        found = scan()
        key = {json.dumps(f, sort_keys=True) for f in found}
        if found and key != last:
            respond(found, store, notify, rewrap)
            warn(f"anchor check: {len(found)} problem(s); see the dashboard")
        elif found and rewrap:
            respond(found, store, notify, rewrap)
        last = key if not rewrap else set()
        if stop:
            stop.wait(interval)
        else:
            time.sleep(interval)
