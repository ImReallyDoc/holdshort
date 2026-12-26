"""Command line for Holdshort."""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import stat
import sqlite3
import sys
import time
from pathlib import Path

from . import __version__
from .policy import DEFAULT_POLICY, Policy, managed_policy_paths
from .store import Store, default_home, stamp


def policy_path(arg: str | None) -> Path:
    return Path(arg).expanduser() if arg else default_home() / "policy.toml"


# ---- run ------------------------------------------------------------------
def cmd_run(a) -> int:
    from .proxy import Proxy
    from .transport import HttpTransport, StdioTransport
    cmd = [c for c in (a.command or [])]
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if a.url and cmd:
        print("holdshort run: use either --url or a command, not both", file=sys.stderr)
        return 2
    if a.url:
        headers = {}
        for h in a.header or []:
            if ":" not in h:
                print(f"holdshort run: header must look like 'Name: value' (got {h!r})", file=sys.stderr)
                return 2
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
        try:
            transport = HttpTransport(a.url, headers)
        except ValueError as e:
            print(f"holdshort run: {e}", file=sys.stderr)
            return 2
        name = a.name or re.sub(r"^https?://", "", a.url).split("/")[0]
    elif cmd:
        transport = StdioTransport(cmd)
        name = a.name or Path(cmd[0]).name
    else:
        print("usage: holdshort run --name NAME -- <mcp server command>\n"
              "   or: holdshort run --name NAME --url https://server/mcp [--header 'Authorization: Bearer ${TOKEN}']",
              file=sys.stderr)
        return 2
    store = Store()
    policy = Policy.load(policy_path(a.policy))
    proxy = Proxy(transport, name, policy, store)
    proxy.policy_path = policy_path(a.policy)
    from .cloud import Client
    proxy.cloud = Client.load()
    return proxy.run()


# ---- anchors: gateway, bridge, watchdog, hardening ---------------------------------
def cmd_gateway(a) -> int:
    from .gateway import EXAMPLE, Gateway, add_token, gateway_config_path
    cfgp = Path(a.config).expanduser() if getattr(a, "config", None) else gateway_config_path()
    if a.gw_cmd == "init":
        if cfgp.exists():
            print(f"{cfgp} already exists")
            return 1
        cfgp.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(cfgp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(EXAMPLE)
        print(f"Wrote {cfgp}. Add your MCP servers (and their secrets) there, then: holdshort gateway token add <app>")
        return 0
    if a.gw_cmd == "token":
        token = add_token(a.name)
        try:
            servers = list(Gateway.from_file(cfgp).servers) if cfgp.exists() else ["<server>"]
        except Exception:
            servers = ["<server>"]
        print(f"Token for '{a.name}' (shown once; store it like a password):\n  {token}\n")
        print("For apps that support remote MCP servers (Cursor, VS Code, Claude Code), add:")
        snippet = {s_: {"url": f"http://127.0.0.1:7788/mcp/{s_}", "headers": {"Authorization": f"Bearer {token}"}}
                   for s_ in servers}
        print(json.dumps({"mcpServers": snippet}, indent=2))
        print("\nFor apps that only run local commands (Claude Desktop), use the bridge:")
        print(json.dumps({"mcpServers": {s_: {"command": "holdshort", "args": ["bridge", "--url", f"http://127.0.0.1:7788/mcp/{s_}"],
                                              "env": {"HOLDSHORT_GATEWAY_TOKEN": token}} for s_ in servers}}, indent=2))
        return 0
    if not cfgp.exists():
        print(f"No gateway config at {cfgp}. Create one with: holdshort gateway init")
        return 1
    if a.gw_cmd == "check":
        import tomllib
        listen = tomllib.loads(cfgp.read_text(encoding="utf-8")).get("gateway", {}).get("listen", "127.0.0.1:7788")
        host, _, port = listen.rpartition(":")
        deadline = time.time() + max(0, a.wait)
        while True:
            try:
                socket.create_connection((host or "127.0.0.1", int(port)), timeout=1).close()
                print(f"The gateway is answering on {listen}.")
                return 0
            except OSError:
                if time.time() >= deadline:
                    print(f"Nothing is answering on {listen}. The gateway isn't running.")
                    return 1
                time.sleep(0.5)
    gw = Gateway.from_file(cfgp, policy_path(None))
    httpd = gw.serve()
    print(f"Holdshort gateway on http://{gw.host}:{gw.port}/mcp/<server> for: {', '.join(gw.servers)}  (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_bridge(a) -> int:
    """Plain stdio <-> gateway relay (no policy here: the gateway enforces it)."""
    import threading as _t
    from .transport import HttpTransport
    token = os.environ.get("HOLDSHORT_GATEWAY_TOKEN", "")
    t = HttpTransport(a.url, {"Authorization": f"Bearer {token}"})

    def pump():
        for line in t.lines():
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
    _t.Thread(target=pump, daemon=True).start()
    for line in iter(sys.stdin.buffer.readline, b""):
        if line.strip():
            t.send(line)
    time.sleep(0.2)
    t.close()
    return 0


def cmd_watch(a) -> int:
    from .anchors import check, watch
    policy = Policy.load(policy_path(None))
    if a.once:
        found = check(Store(), policy.notify, a.rewrap)
        for f in found:
            print("! " + (f"{f['app']} / {f['server']} is not protected by Holdshort" if f["type"] == "unprotected"
                          else f"Holdshort's hook was removed from {f['app']} ({f['config']})" if f["type"] == "unhooked"
                          else f"{f['words']}. Remove that setting to switch the checks back on." if f["type"] == "switched_off"
                          else f"Holdshort's own files were modified: {', '.join(f['files'][:5])}"))
        only_off = bool(found) and all(f["type"] == "switched_off" for f in found)
        if not only_off:
            print("All anchors in place." if not found else ("Re-wrapped." if a.rewrap else "Fix: holdshort wrap"))
        return 0 if not found else 1
    print(f"Watching every {a.interval:g}s{' and re-wrapping automatically' if a.rewrap else ''}. Ctrl+C to stop.")
    try:
        watch(a.interval, a.rewrap, policy.notify)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_integrity(a) -> int:
    from .anchors import integrity
    r = integrity()
    msg = {"ok": "Holdshort's files match the release manifest.",
           "modified": "Holdshort's files were MODIFIED since release: " + ", ".join(r["changed"]),
           "no-manifest": "No release manifest found (development install)."}[r["status"]]
    print(f"{msg}\nDigest: {r['digest']}")
    return 0 if r["status"] != "modified" else 1


def cmd_harden(a) -> int:
    from importlib import resources
    name = {"linux": "linux.sh", "darwin": "macos.sh", "win32": "windows.ps1"}.get(
        sys.platform if sys.platform in ("darwin", "win32") else "linux")
    script = resources.files("holdshort").joinpath("hardening", name).read_text()
    out = Path(a.output or name).expanduser()
    out.write_text(script)
    print(f"Wrote the hardened-install script for this system to {out}\n")
    print("What it does:")
    print("  1. Installs Holdshort where only administrators can change it")
    print("  2. Puts the organization policy in an admin-only location (users can only tighten it)")
    print("  3. Runs the Holdshort gateway as its own limited account that holds your MCP servers' secrets")
    print("  4. Optionally locks AI-app config files so no user process can unwrap Holdshort (--lock-configs)\n")
    run = f"sudo sh {out}" if not name.endswith(".ps1") else f"powershell -ExecutionPolicy Bypass -File {out}"
    print(f"Review it, then run:  {run}  [--lock-configs]")
    return 0


# ---- Holdshort Cloud ------------------------------------------------------------------
def cmd_connect(a) -> int:
    from .cloud import Client, CloudError, enroll
    try:
        cfg = enroll(a.url, a.code, a.name)
        c = Client(cfg)
        v = c.sync_policy()
        c.heartbeat(Store())
    except CloudError as e:
        print(f"Couldn't connect: {e}")
        return 1
    print(f"Connected to {cfg['org']} on {cfg['url']} (device #{cfg['device_id']}, fleet policy v{v}).")
    print(f"Security fingerprint: {cfg['fingerprint']}")
    print("It should match the fingerprint on your Holdshort Cloud Devices page. If it doesn't, run `holdshort disconnect` and contact support.")
    return 0


def cmd_sync(a) -> int:
    from .cloud import Client, CloudError
    c = Client.load()
    if not c:
        print("This device isn't connected. Run: holdshort connect <url> <code>")
        return 1
    try:
        store = Store()
        c.sync_control(store)
        n = c.push_events(store)
        c.heartbeat(store)
        v = c.sync_policy()
    except CloudError as e:
        print(f"Sync failed: {e}")
        return 1
    print(f"Synced: {n} new events sent, fleet policy v{v}.")
    return 0


def cmd_status(a) -> int:
    if agents and os.name == "posix":
        from .fastpath import status as fast_status
        fs = fast_status()
        if any(hook_client(p) for _, p in agents):
            print("  ok: fast checks on (holdshort-hook); the background checker is "
                  + ("running" if fs["running"] else "not running yet: it starts with the next action and leaves when idle"))
        elif fs["client"]:
            print("  note: fast checks are available but off. Turn on: holdshort wrap   (the plain hook takes ~60 ms an action)")

    from .cloud import Client, verified_policy_toml
    c = Client.load()
    if not c:
        print("Not connected to Holdshort Cloud (local-only mode).")
        return 0
    cfg = c.cfg
    toml, problem = verified_policy_toml()
    print(f"Connected to {cfg['org']} at {cfg['url']} as device #{cfg['device_id']}")
    print(f"Server fingerprint: {cfg['fingerprint']}")
    print(f"Fleet policy: v{cfg.get('policy_version')} " + ("(signature verified)" if toml else f"(PROBLEM: {problem})" if problem else "(not downloaded yet)"))
    return 0 if not problem else 1


def cmd_disconnect(a) -> int:
    from .cloud import config_path, policy_cache_path
    removed = [p for p in (config_path(), policy_cache_path()) if p.exists()]
    for p in removed:
        p.unlink()
    print("Disconnected from Holdshort Cloud." if removed else "This device wasn't connected.")
    print("Local protection keeps working. Remove the device in the web app too, if you haven't.")
    return 0


# ---- setup ----------------------------------------------------------------
def cmd_init(a) -> int:
    p = policy_path(a.policy)
    if p.exists() and not a.force:
        print(f"{p} already exists (use --force to overwrite)")
        return 1
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(DEFAULT_POLICY, encoding="utf-8")
    print(f"Wrote your policy to {p}")
    return 0


def _targets(arg: str | None) -> list[tuple[str, Path]]:
    from .apps import find_configs
    if arg:
        return [("config", Path(arg).expanduser())]
    found = find_configs()
    if not found:
        print("No AI app configs found. Pass the path to one, e.g. holdshort wrap ~/.cursor/mcp.json")
    return found


def _hook_targets(only: str | None) -> list[tuple[str, Path]]:
    from .hooks import agents_here
    return [(agent, p) for agent, p in agents_here() if only in (None, agent)]


_NOT_SET_UP: list[str] = []      # apps whose settings file could not be read the last time hooks were added


def _add_hooks(strict: bool, only: str | None = None) -> int:
    """Put Holdshort in front of the built-in tools of every coding agent on this computer."""
    from .hooks import AGENTS, RUN_INSIDE, install, off_words, user_off
    store, n = Store(), 0
    known = set(store._get("hooks_installed") or [])
    _NOT_SET_UP.clear()
    for agent, path in _hook_targets(only):
        try:
            from ._lite import read_json
            loose = path.suffix == ".json" and read_json(path)[1]
            changed = install(agent, path, strict)
        except (OSError, ValueError) as e:
            _NOT_SET_UP.append(AGENTS[agent])
            print(f"{AGENTS[agent]}: couldn't update {path} ({e}); left it unchanged.\n"
                  f"          Holdshort is NOT checking {AGENTS[agent]}. Fix that file (or move it aside), then run: holdshort wrap")
            continue
        known.add(str(path))
        n += 1
        if changed and loose:
            print(f"{AGENTS[agent]}: {path.name} had comments or trailing commas, which could not be kept. "
                  f"The file as it was is saved next to it (…holdshort-backup…).")
        off = user_off(agent)
        if off:
            _NOT_SET_UP.append(AGENTS[agent])
            print(f"{AGENTS[agent]}: Holdshort's hook is in place, but {off_words(agent, *off)}.\n"
                  f"          Holdshort is NOT checking {AGENTS[agent]} until that setting is removed.")
        elif not changed:
            print(f"{AGENTS[agent]}: its own tools are already checked by Holdshort")
        elif agent == "codex":
            print("Codex: Holdshort now checks its shell commands and file changes.\n"
                  "       One more step: open Codex and run /hooks to approve the new hook (Codex skips it until you do).")
        elif agent == "cursor":
            print(f"{AGENTS[agent]}: Holdshort now checks its shell commands, file changes and MCP calls (beta).")
        else:
            print(f"{AGENTS[agent]}: Holdshort now checks its shell commands, file changes and web fetches."
                  + ("" if agent in RUN_INSIDE else " (built from the app's hook documentation; not yet run against the app itself)")
                  + (f"\n          {AGENTS[agent].split(' (')[0]} can only block or allow, so questions about its actions appear on the Holdshort dashboard."
                     if agent in ("windsurf", "augment", "kiro", "kimi", "grok") else ""))
    store._set("hooks_installed", sorted(known))
    return n


def _remove_hooks() -> None:
    from .hooks import AGENTS, hook_files, uninstall
    for agent, path in hook_files():
        try:
            if uninstall(path):
                print(f"{AGENTS[agent]}: removed Holdshort's hook")
        except OSError as e:
            print(f"{AGENTS[agent]}: couldn't update {path} ({e})")
    Store()._set("hooks_installed", [])


def cmd_hook(a) -> int:
    from .hooks import main as hook_main
    return hook_main(a.agent)


def _renamed() -> int:
    """Point everything that was set up under the old name (Belay) at the new one. Adds nothing and removes nothing."""
    from .apps import find_configs, wrap
    from .hooks import AGENTS, OLD_HOOK_MARK, hook_files, install
    n = 0
    for agent, path in hook_files():
        try:
            text = path.read_text(encoding="utf-8")
            if OLD_HOOK_MARK in text and install(agent, path, '"onFailure": "block"' in text):
                print(f"{AGENTS[agent]}: its check now starts under the name holdshort")
                n += 1
        except (OSError, ValueError) as e:
            if path.exists():
                print(f"{AGENTS[agent]}: couldn't update {path} ({e}); left it unchanged.")
    for app, path in find_configs():
        try:
            done, _, backup = wrap(path, renamed_only=True)
        except (OSError, ValueError):
            continue
        if done:
            print(f"{app}: {', '.join(done)} now start under the name holdshort  (backup: {backup.name})")
            n += len(done)
    if not n:
        print("Nothing here was set up under the old name.")
    return 0


def cmd_wrap(a) -> int:
    from .apps import find_configs, wrap
    if getattr(a, "renamed", False):
        return _renamed()
    if getattr(a, "plain_hook", False):
        from . import hooks
        hooks.USE_FAST = False
    hooked = 0
    if not a.config and not a.no_hooks:
        hooked = _add_hooks(a.strict)
    if a.config or find_configs():
        targets = _targets(a.config)
    else:
        targets = []
        if not hooked and not _NOT_SET_UP:
            print("No AI apps found. Pass the path to a config file, e.g. holdshort wrap ~/.cursor/mcp.json")
    if not targets:
        if hooked:
            print("\nStart a new session in your coding agent, then open the dashboard:  holdshort dashboard")
        if _NOT_SET_UP:
            print(f"\nNot set up: {', '.join(_NOT_SET_UP)} (see above).")
        return 0 if hooked and not _NOT_SET_UP else 1
    total = 0
    for app, path in targets:
        if not path.exists():
            print(f"Can't find {path}. Open your AI app's MCP settings once so it creates the file, then try again.")
            continue
        try:
            done, skipped, backup = wrap(path)
        except ValueError as e:
            print(f"{app}: couldn't read {path} ({e}); left it unchanged.")
            continue
        total += len(done)
        if done:
            print(f"{app}: protected {', '.join(done)}  (backup: {backup.name})")
        elif not skipped:
            print(f"{app}: nothing new to protect")
        if skipped:
            print(f"{app}: skipped {', '.join(skipped)} (older SSE-style remote servers aren't supported yet)")
    if total or hooked:
        print("\nRestart your AI app(s), then open the dashboard:  holdshort dashboard")
    if _NOT_SET_UP:
        print(f"Not set up: {', '.join(_NOT_SET_UP)} (see above).")
        return 1
    return 0


def cmd_unwrap(a) -> int:
    from .apps import find_configs, unwrap
    if not a.config:
        _remove_hooks()
        if not find_configs():
            return 0
    for app, path in _targets(a.config):
        if not path.exists():
            continue
        done, backup = unwrap(path)
        print(f"{app}: removed Holdshort from {', '.join(done) if done else 'nothing'}")
    return 0


# ---- day to day -------------------------------------------------------------
def cmd_dashboard(a) -> int:
    from .dashboard import serve
    serve(port=a.port, open_browser=not a.no_browser)
    return 0


def cmd_demo(a) -> int:
    from .demo import run
    return run(port=a.port, open_browser=not a.no_browser)


def cmd_replay(a) -> int:
    from . import replay as R
    root = Path(a.path).expanduser() if a.path else R.default_root()
    path = policy_path(a.policy)
    policy = Policy.load(path)
    quiet = a.json or not sys.stderr.isatty()
    if not quiet:
        print(f"Reading your Claude Code history in {root} ...", file=sys.stderr)
    try:
        habits = Store().habit_set() if policy.guard.get("habits", True) else set()
    except Exception:
        habits = set()
    report = R.replay(root, a.days, policy, None if quiet else lambda n: print(f"  {n:,} actions so far", file=sys.stderr), habits)
    if a.json:
        print(json.dumps(report.as_dict(), indent=2))
        return 0
    rules = f"your rules in {path}" if path.exists() else "Holdshort's built-in rules"
    if policy.managed_source:
        rules += " and your organization's policy"
    print(R.render(report, a.days, root, rules))
    return 0


def cmd_check(a) -> int:
    if getattr(a, "shell", False) or (not a.args and a.server in (None, "any") and re.search(r"\s", a.tool.strip())):
        return _check_shell(a)
    try:
        args = json.loads(a.args) if a.args else {}
    except ValueError:
        print("--args must be JSON, e.g. --args '{\"path\": \"notes.txt\"}'")
        return 2
    policy = Policy.load(policy_path(a.policy))
    for p in policy.problems:
        print(f"warning: {p}")
    remembered = None
    try:
        remembered = Store().remembered(a.server, a.tool)
    except Exception:
        pass
    d = policy.decide(a.server, a.tool, args, {"description": a.description or ""}, remembered=remembered)
    word = {"allow": "ALLOW (logged)", "ask": "ASK YOU FIRST", "deny": "BLOCK"}[d.action]
    print(f"{word}\n  risk:   {d.risk}\n  reason: {d.reason}")
    return 0


def _check_shell(a) -> int:
    """`holdshort check "rm -rf ~"`: what Holdshort would do if a coding agent ran this shell command here. Nothing is
    run, and nothing is added to your log or to what Holdshort has learned."""
    import tempfile
    from . import prove
    policy = Policy.load(policy_path(a.policy))
    for p in policy.problems:
        print(f"warning: {p}")
    with tempfile.TemporaryDirectory() as scratch:
        outcome, why = prove.judge("Bash", a.tool, Store(Path(scratch) / "check.db"), prove._policy(policy), "check", where=os.getcwd())
    word = {"pass": "ALLOW", "ask": "ASK YOU FIRST", "deny": "BLOCK"}.get(outcome, outcome.upper())
    print(f"{word}  (as a shell command run by a coding agent in this folder; nothing was run)\n  reason: {why or 'routine'}")
    return 0


def _since(text: str | None) -> float:
    if not text:
        return 0
    m = re.fullmatch(r"(\d+)\s*([hdw])", text.strip())
    if not m:
        raise ValueError("use a form like 24h, 7d or 2w")
    return time.time() - int(m.group(1)) * {"h": 3600, "d": 86400, "w": 604800}[m.group(2)]


def cmd_export(a) -> int:
    from .dashboard import export_rows
    try:
        since = _since(a.since)
    except ValueError as e:
        print(f"--since: {e}")
        return 2
    body, _ = export_rows(Store(), a.format, since)
    if a.output:
        Path(a.output).write_bytes(body)
        print(f"Wrote {a.output}")
    else:
        sys.stdout.buffer.write(body)
    return 0


def cmd_verify(a) -> int:
    v = Store().verify()
    if v["ok"]:
        print(f"Audit log intact: {v['checked']} events checked.")
        for j in (v.get("clock_jumps") or [])[:5]:
            print(f"  note: this computer's clock moved back {j['back_seconds']:g} seconds before event {j['id']} "
                  f"({stamp(j['before'])} -> {stamp(j['at'])}). Times near it may be off; the order of events is still right.")
        if len(v.get("clock_jumps") or []) > 5:
            print(f"  ... and {len(v['clock_jumps']) - 5} more clock changes")
        return 0
    print(f"AUDIT LOG TAMPERED at event {v['broken_at']}: {v['problem']} ({v['checked']} events checked before it).")
    return 1


def _for_terminal(text) -> str:
    """Text from an agent's request, made safe to print: control characters can retitle a terminal, clear it, or make
    text read in a different order than it is stored."""
    return "".join(c if c == "\t" or (c.isprintable() and not "\u202a" <= c <= "\u202e" and not "\u2066" <= c <= "\u2069") else "\ufffd"
                   for c in str(text))


def cmd_log(a) -> int:
    for e in reversed(Store().events(a.limit)):
        t = stamp(e["ts"], utc=a.utc)
        d = e["detail"]
        extra = d.get("reason") or ", ".join(d.get("reasons", [])) or d.get("problem") or ""
        print(_for_terminal(f"#{e['id']:<6} {t}  {e['server']:<14} {e['kind']:<7} {e['tool'] or '':<24} {e['decision'] or '':<9} {extra}"))
    return 0


# ---- guard: canaries, freeze, undo -----------------------------------------
def cmd_canary(a) -> int:
    from .guard import canary_files, make_canaries
    st = Store()
    if a.action == "list":
        n = len(st.canaries())
        print(f"{n} canary secrets armed." if n else "No canaries planted yet. Try: holdshort canary plant --dir <folder>")
        return 0
    d = Path(a.dir).expanduser().resolve()
    if not d.is_dir():
        print(f"{d} isn't a folder.", file=sys.stderr)
        return 2
    c = make_canaries()
    written = []
    for name, text in canary_files(c).items():
        p = d / name
        if p.exists():
            continue
        p.write_text(text)
        written.append(p)
    if not written:
        print("Canary files already exist there; nothing written.")
        return 0
    st.add_canaries(c, ", ".join(map(str, written)))
    print("Planted decoy secrets (they look real; nothing honest will ever use them):")
    for p in written:
        print(f"  {p}")
    print("If any AI agent ever tries to use one, Holdshort blocks it, freezes all agents on this device and alerts you.")
    print("Put them where an agent works (a project folder, a shared drive). Don't tell your agents about them.")
    return 0


def cmd_freeze(a) -> int:
    st = Store()
    st.freeze(a.reason or "frozen by you", "local command")
    st.log("holdshort", "guard", None, "frozen", "high", {"reason": a.reason or "frozen by you", "event": "freeze", "source": "local"})
    print("All AI agent actions on this device are frozen. Undo with: holdshort unfreeze")
    return 0


def cmd_unfreeze(a) -> int:
    st = Store()
    f = st.frozen()
    stopped = st.guard_stopped()
    if not f and not stopped:
        print("Nothing is frozen.")
        return 0
    if f and f.get("source") == "cloud":
        print("This freeze came from your Holdshort Cloud account; unfreeze it there (it asks you to confirm it's you).")
        return 1
    # An agent with a shell could try this, so it needs a person at a real keyboard.
    if not sys.stdin.isatty():
        print("Unfreezing needs a person at the keyboard. Run it in your own terminal.", file=sys.stderr)
        return 1
    if f:
        print(f"Frozen because: {f['reason']} ({f['source']})")
    for row in stopped:
        print(f"An agent was stopped: {row['frozen']}")
    if input('Type "unfreeze" to let agents act again: ').strip().lower() != "unfreeze":
        print("Still frozen.")
        return 1
    st.unfreeze()
    st.guard_resume()
    st.log("holdshort", "guard", None, "unfrozen", None, {"event": "unfreeze", "by": "local keyboard"})
    print("Unfrozen.")
    return 0


def _person(what: str) -> bool:
    """Things that make Holdshort ask less need a person at a real keyboard (an agent with a shell could try them)."""
    if sys.stdin.isatty():
        return True
    print(f"{what} needs a person at the keyboard. Run it in your own terminal.", file=sys.stderr)
    return False


def cmd_learn(a) -> int:
    from . import replay as R
    root = Path(a.path).expanduser() if a.path else R.default_root()
    path = policy_path(a.policy)
    policy = Policy.load(path)
    st = Store()
    if not policy.guard.get("habits", True):
        print("Routine commands are switched off by policy ([guard] habits = false), so there is nothing to learn.")
        return 1
    have = st.habit_set()
    if sys.stderr.isatty():
        print(f"Reading your Claude Code history in {root} ...", file=sys.stderr)
    before = R.replay(root, a.days, policy, habits=have)
    if a.json:
        found = R.proposals(before, have, a.min) if before.actions else []
        after = R.replay(root, a.days, policy, habits=have | {(f["head"], f["reason"]) for f in found}) if found else before
        print(json.dumps({"sessions": before.sessions, "actions": before.actions, "days": a.days, "found_history": bool(before.files),
                          "asked": before.asked, "asked_after": after.asked, "refused": before.refused,
                          "ran": before.passed, "proposals": found,
                          "asked_about": [{"reason": r, "times": n, "example": before.ask_examples.get(r, "")}
                                          for r, n in before.ask_reasons.most_common(8)]}))
        return 0
    if not before.files or not before.actions:
        print(R.render(before, a.days, root, ""))
        return 0
    found = R.proposals(before, have, a.min)
    print(f"Read {before.sessions} Claude Code session{'s' if before.sessions != 1 else ''} from the last {a.days} days "
          f"({before.actions:,} actions). Holdshort would have asked you first {before.asked:,} time{'s' if before.asked != 1 else ''}.")
    if not found:
        print(f"Nothing in there is something you ran {a.min} or more times, that Holdshort asks about, and that you never stopped."
              if before.asked else "Nothing to learn: it wouldn't have asked about anything.")
        return 0
    print("\nThese are things you ran again and again and never stopped:\n")
    for i, f in enumerate(found, 1):
        print(f"  {i}. {f['head']:<22} {f['times']:>4} times   {f['reason']}")
        print(f"       e.g. {f['example']}")
    after = R.replay(root, a.days, policy, habits=have | {(f["head"], f["reason"]) for f in found})
    print(f"\nIf all {len(found)} were routine, those {before.asked:,} questions would have been {after.asked:,}.")
    print("A routine command still asks when it goes somewhere new, when the agent has just read something from outside,\n"
          "or when it does anything else risky (git push is not git push --force). Take one back with: holdshort habits --forget N")
    if not sys.stdin.isatty():
        print("\nTo choose, run `holdshort learn` in your own terminal.")
        return 0
    answer = input("\nMake routine: a = all, numbers like 1 3, or Enter for none: ").strip().lower()
    picks = list(range(1, len(found) + 1)) if answer in ("a", "all") else [int(x) for x in re.findall(r"\d+", answer)]
    chosen = [found[i - 1] for i in dict.fromkeys(picks) if 1 <= i <= len(found)]
    for f in chosen:
        st.add_habit(f["head"], f["reason"], f["times"])
        st.log("holdshort", "guard", None, "habit", None, {"event": "habit added", "command": f["head"], "reason": f["reason"],
                                                         "seen": f["times"], "by": "local keyboard"})
    print(f"{len(chosen)} made routine." if chosen else "Nothing changed.")
    return 0


def cmd_habits(a) -> int:
    st = Store()
    rows = st.habits()
    if a.forget is not None:
        if not 1 <= a.forget <= len(rows):
            print(f"There is no number {a.forget}. Run `holdshort habits` to see the list.", file=sys.stderr)
            return 1
        h = rows[a.forget - 1]
        st.drop_habit(h["head"], h["reason"])
        st.log("holdshort", "guard", None, "habit", None, {"event": "habit removed", "command": h["head"], "reason": h["reason"]})
        print(f"Holdshort will ask about `{h['head']}` again ({h['reason']}).")
        return 0
    if not rows:
        print("No routine commands yet. `holdshort learn` finds them in your Claude Code history.")
        return 0
    print("Commands you made routine (Holdshort doesn't ask about these unless something about them is different):")
    for i, h in enumerate(rows, 1):
        print(f"  {i}. {h['head']:<22} {h['reason']}   (since {time.strftime('%b %d', time.localtime(h['created']))})")
    print("Take one back with: holdshort habits --forget N")
    return 0


def cmd_autopilot(a) -> int:
    st = Store()
    policy = Policy.load(policy_path(None))
    forced = policy.guard.get("autopilot", "owner")
    if a.state is None:
        on = forced if isinstance(forced, bool) else st.autopilot()
        print(f"Autopilot is {'on' if on else 'off'}" + (" (set by policy)." if isinstance(forced, bool) else "."))
        print("On: in Claude Code, Holdshort answers the permission question itself when it has read the action and found\n"
              "nothing to ask about, so you only see the questions that matter. Off: Holdshort only ever adds questions.")
        return 0
    if isinstance(forced, bool):
        print(f"Autopilot is set to {'on' if forced else 'off'} by policy and can't be changed here.", file=sys.stderr)
        return 1
    if a.state == "on":
        if not _person("Turning on autopilot"):
            return 1
        print("With autopilot on, Claude Code stops asking you about actions Holdshort has read and rates as routine:\n"
              "editing files in your project, running tests and builds, installing packages, reading web pages.\n"
              "Holdshort still holds or refuses everything it does today. It applies in Claude Code's normal and accept-edits modes.")
        if input('Type "on" to turn it on: ').strip().lower() != "on":
            print("Still off.")
            return 1
    st.autopilot(a.state == "on")
    st.log("holdshort", "guard", None, "autopilot", None, {"event": f"autopilot {a.state}", "by": "local keyboard" if a.state == "on" else "command"})
    print(f"Autopilot is {a.state}.")
    return 0


def cmd_strict(a) -> int:
    st = Store()
    policy = Policy.load(policy_path(None))
    forced = policy.guard.get("unknown_programs", "owner")
    fixed = forced in ("ask", "allow")
    if a.state is None:
        on = forced == "ask" if fixed else st.strict()
        print(f"Strict mode is {'on' if on else 'off'}" + (" (set by policy)." if fixed else "."))
        print("On: a program Holdshort has no rule for is held for your OK the first time an agent runs it, and remembered\n"
              "after that. Expect more questions for a day or two, then few. Off: such a program runs and is logged.")
        return 0
    if fixed:
        print(f"Strict mode is set to {'on' if forced == 'ask' else 'off'} by policy and can't be changed here.", file=sys.stderr)
        return 1
    if a.state == "off" and st.strict() and not _person("Turning off strict mode"):
        return 1
    st.strict(a.state == "on")
    st.log("holdshort", "guard", None, "strict", None, {"event": f"strict mode {a.state}", "by": "command"})
    print(f"Strict mode is {a.state}." + (" Programs your agents already ran through Holdshort are known and won't be asked about.\n"
                                          "A script or project step is asked about the first time it runs as it reads now, and again if it changes."
                                          if a.state == "on" else ""))
    return 0


def cmd_prove(a) -> int:
    from . import prove as P
    path = policy_path(a.policy)
    policy = Policy.load(path)
    rules = f"your rules in {path}" if path.exists() else "Holdshort's built-in rules"
    if policy.managed_source:
        rules += " and your organization's policy"
    if a.try_ or a.file:
        commands = list(a.try_ or [])
        if a.file:
            commands += [ln.rstrip("\n") for ln in Path(a.file).expanduser().read_text(encoding="utf-8", errors="replace").splitlines()
                         if ln.strip() and not ln.lstrip().startswith("#")]
        results = P.try_commands(commands, policy)
        if a.json:
            print(json.dumps(results, indent=2))
            return 0
        word = {"pass": "would run without a question", "ask": "would be held for your OK", "deny": "would be refused"}
        for r in results:
            print(f"{word[r['outcome']]}:  {r['command'] if len(r['command']) < 200 else r['command'][:197] + '...'}")
            if r["why"]:
                print(f"    {r['why']}")
        print(f"\nNothing was run. This used {rules}.")
        return 0
    result = P.run(policy)
    print(json.dumps(result, indent=2, default=str) if a.json else P.render(result, rules, a.list))
    return 0 if result["ok"] else 1


def cmd_undo(a) -> int:
    from .guard import list_snapshots, restore, restore_session, session_plan, sessions
    root = default_home() / "snapshots"
    if a.session is not None:
        groups = sessions(root)
        stamp_ = lambda t: time.strftime("%b %d %H:%M", time.localtime(t))   # noqa: E731
        if not a.session:
            if not groups:
                print("No sessions to undo yet. Holdshort keeps a copy of each file before an agent changes it.")
                return 0
            print("Agent sessions whose changes you can undo (newest first):")
            for i, g in enumerate(groups, 1):
                print(f"  {i}. {g['session']:<30} {stamp_(g['first'])} to {stamp_(g['last'])[-5:]}   "
                      f"{len(g['files'])} file{'s' if len(g['files']) != 1 else ''} changed"
                      + (f", {len(g['new'])} new" if g["new"] else ""))
            print("Put every file back the way it was before a session:  holdshort undo --session 1   (or: last)")
            return 0
        pick = groups[0] if a.session == "last" and groups else None
        if pick is None and a.session.isdigit() and 1 <= int(a.session) <= len(groups):
            pick = groups[int(a.session) - 1]
        if pick is None:
            match = [g for g in groups if a.session in g["session"]]
            pick = match[0] if len(match) == 1 else None
        if pick is None:
            print("No such session. Run `holdshort undo --session` to see the list.", file=sys.stderr)
            return 1
        plan = session_plan(pick)
        if not plan["restore"]:
            print(f"Nothing to put back for {pick['session']}: every file it changed is already the way it was.")
        else:
            print(f"This puts {len(plan['restore'])} file{'s' if len(plan['restore']) != 1 else ''} back the way "
                  f"{'they were' if len(plan['restore']) != 1 else 'it was'} before {pick['session']} first changed "
                  f"{'them' if len(plan['restore']) != 1 else 'it'} ({stamp_(pick['first'])}):")
            for m in plan["restore"]:
                print(f"  {m['path']}")
            print("Each file's current version is kept next to it as <name>.before-undo.")
        if plan["new"]:
            print("Created during the session and left alone (delete them yourself if you don't want them):")
            for p in plan["new"]:
                print(f"  {p}")
        if not plan["restore"]:
            return 0
        if not a.yes:
            if not sys.stdin.isatty():
                print("Nothing was changed. Run this in your own terminal, or add --yes.", file=sys.stderr)
                return 1
            if input("Put them back? [y/N] ").strip().lower() not in ("y", "yes"):
                print("Nothing was changed.")
                return 1
        done = restore_session(root, pick)
        Store().log("holdshort", "guard", None, "undone", None, {"event": "undo session", "session": pick["session"],
                                                               "paths": done["restored"], "failed": [p for p, _ in done["failed"]]})
        print(f"Restored {len(done['restored'])} file{'s' if len(done['restored']) != 1 else ''}.")
        for p, why in done["failed"]:
            print(f"  couldn't restore {p}: {why}", file=sys.stderr)
        return 1 if done["failed"] else 0
    snaps = list_snapshots(root, 600)
    if not a.id:
        if not snaps:
            print("No snapshots yet. Holdshort saves a copy of a file before an agent changes it.")
            return 0
        print("Recent changes you can undo (newest first):")
        sizes: dict[str, int] = {}
        for m in snaps:
            if m.get("batch"):
                sizes[m["batch"]] = sizes.get(m["batch"], 0) + 1
        shown, seen = 0, set()
        for m in snaps:
            batch = m.get("batch")
            if batch in seen:
                continue                    # the files of one deleted folder are one line, and come back together
            t = time.strftime("%b %d %H:%M", time.localtime(m["ts"]))
            if batch:
                seen.add(batch)
                n = sizes[batch]
                print(_for_terminal(f"  {batch}  {t}  {m['tool']:<18} {m.get('folder')}{os.sep}  (a deleted folder: {n} file{'s' if n != 1 else ''})"))
            else:
                print(_for_terminal(f"  {m['id']}  {t}  {m['tool']:<18} {m['path']}"))
            shown += 1
            if shown >= 30:
                break
        print("Restore one with: holdshort undo <id>      A whole agent session at once: holdshort undo --session")
        return 0
    try:
        path = restore(root, a.id)
    except (ValueError, OSError) as e:
        print(f"Couldn't undo: {e}", file=sys.stderr)
        return 1
    Store().log("holdshort", "guard", None, "undone", None, {"event": "undo", "snapshot": a.id, "path": path})
    print(f"Restored {path}. If a newer version was there, it was kept next to it with .before-undo on its name.")
    return 0


def cmd_doctor(a) -> int:
    from .apps import find_configs, is_wrapped, known_configs, servers
    ok = True
    print(f"Holdshort {__version__} on Python {sys.version.split()[0]} ({sys.platform})\n")

    home = default_home()
    from .store import db_path, StoreDamaged, set_aside
    db = db_path(home)
    print(f"Data folder: {home}")
    try:
        Store()
    except StoreDamaged as e:
        print(f"  ! The file Holdshort keeps its records in is damaged: {db}\n"
              f"    ({e.detail or 'it cannot be read as a database'})\n"
              "    Until this is fixed, Holdshort stops every action your coding agents try, to be safe.")
        if not getattr(a, "repair", False):
            print("    Fix: holdshort doctor --repair\n"
                  "    That sets the damaged file aside (it is kept) and starts a new, empty one. Your policy file is separate and\n"
                  "    is not touched. What goes back to its starting state: the activity log, approvals you chose to remember,\n"
                  "    routine commands, strict mode, and any freeze.")
            return 1
        # An agent with a shell could try this to clear a freeze, so it needs a person at a real keyboard.
        if not sys.stdin.isatty():
            print("    Repairing needs a person at the keyboard. Run it in your own terminal.", file=sys.stderr)
            return 1
        kept = set_aside(db)
        Store().log("holdshort", "repair", None, "info", "low",
                    {"reason": f"the records file was damaged and a new one was started; the old one is kept as {kept.name if kept else '?'}"})
        print(f"    Repaired. The damaged file is kept as {kept}\n")
    except (OSError, sqlite3.OperationalError) as e:
        print(f"  ! Holdshort can't use its data folder ({e}).\n"
              "    Until this is fixed, Holdshort stops every action your coding agents try, to be safe.\n"
              "    Check that the folder exists, that your account may write to it, and that the disk is not full.")
        return 1
    if home.exists() and os.name == "posix":
        mode = stat.S_IMODE(home.stat().st_mode)
        if mode & 0o077:
            ok = False
            print(f"  ! folder is readable by other users ({oct(mode)}). Fix: chmod 700 {home}")
        else:
            print("  ok: private to your user")
    if db.exists():
        v = Store().verify()
        print(f"  {'ok' if v['ok'] else '!'}: audit log {'intact' if v['ok'] else 'TAMPERED: ' + str(v['problem'])} "
              f"({v['checked']} events)")
        ok &= v["ok"]

    pp = policy_path(a.policy)
    policy = Policy.load(pp)
    print(f"\nYour policy: {pp if pp.exists() else 'built-in defaults (run holdshort init to customize)'}")
    managed = next((p for p in managed_policy_paths() if p.exists()), None)
    print(f"Organization policy: {managed or 'none'}")
    for p in policy.problems:
        ok = False
        print(f"  ! {p}")
    if not policy.problems:
        d = policy.defaults
        print(f"  ok: low={d['low']}, medium={d['medium']}, high={d['high']}, injection={policy.injection_action}, "
              f"self-protection={'on' if policy.protect_enabled else 'OFF'}")
        if not policy.protect_enabled:
            print("  ! self-protection is off: a tricked agent could edit Holdshort's files")

    print("\nAI apps:")
    found = find_configs()
    if not found:
        print("  none found in the usual places: " + ", ".join(a_ for a_, _ in known_configs()))
    for app, path in found:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            print(f"  ! {app}: {path} isn't valid JSON")
            ok = False
            continue
        entries = servers(data)
        if not entries:
            print(f"  {app}: no MCP servers configured")
            continue
        for name, cfg in entries:
            if is_wrapped(cfg):
                exe = cfg.get("command", "")
                if exe and not Path(exe).exists():
                    ok = False
                    print(f"  ! {app} / {name}: protected, but {exe} no longer exists. Re-run: holdshort unwrap && holdshort wrap")
                else:
                    print(f"  ok: {app} / {name}: protected")
            else:
                ok = False
                print(f"  ! {app} / {name}: NOT protected. Fix: holdshort wrap")

    from .hooks import AGENTS, agents_here, hook_client, hook_python, installed, off_words, project_off, user_off
    agents = agents_here()
    if agents:
        print("\nCoding agents (their built-in tools: shell commands, file edits, web fetches):")
    for agent, path in agents:
        if agent == "claude-code" and os.environ.get("HOLDSHORT_PLUGIN_ROOT") and not installed(path):
            print(f"  ok: {AGENTS[agent]}: checked by Holdshort (plugin)")
            continue
        if installed(path):
            exe = hook_python(path)
            client = hook_client(path)
            if exe and not Path(exe).exists():
                ok = False
                print(f"  ! {AGENTS[agent]}: hook points at {exe}, which no longer exists. Re-run: holdshort wrap")
            elif client and not Path(client).exists():
                ok = False
                print(f"  ! {AGENTS[agent]}: hook points at {client}, which no longer exists. Re-run: holdshort wrap")
            elif user_off(agent):
                ok = False
                print(f"  ! {AGENTS[agent]}: NOT checked. {off_words(agent, *user_off(agent))}. Remove that setting (or set it "
                      f"the other way) and Holdshort's checks are back.")
            else:
                print(f"  ok: {AGENTS[agent]}: checked by Holdshort"
                      + ("  (in Codex, run /hooks once to approve it)" if agent == "codex" else ""))
        else:
            ok = False       # the app is here and its own tools are unchecked: that is not "all good"
            try:
                from ._lite import read_json
                read_json(path)
                fix = "Fix: holdshort wrap"
            except (OSError, ValueError) as e:
                fix = f"Its settings file {path} can't be read ({e}); fix or move that file, then run: holdshort wrap"
            print(f"  ! {AGENTS[agent]}: only its MCP servers are covered; shell commands and file edits are not. {fix}")

    hooked = {a for a, p in agents if installed(p)}
    for agent, path, setting in project_off(os.getcwd()):
        if agent in hooked:
            ok = False
            print(f"  ! This folder: {off_words(agent, path, setting)}. Sessions started here are NOT checked until that "
                  f"setting is removed.")

    if agents and os.name == "posix":
        from .fastpath import status as fast_status
        fs = fast_status()
        if any(hook_client(p) for _, p in agents):
            print("  ok: fast checks on (holdshort-hook); the background checker is "
                  + ("running" if fs["running"] else "not running yet: it starts with the next action and leaves when idle"))
        elif fs["client"]:
            print("  note: fast checks are available but off. Turn on: holdshort wrap   (the plain hook takes ~60 ms an action)")

    from .cloud import Client, verified_policy_toml
    c = Client.load()
    if c:
        toml, problem = verified_policy_toml()
        print(f"\nHoldshort Cloud: connected to {c.cfg['org']} ({c.cfg['url']}), fleet policy v{c.cfg.get('policy_version')}")
        if problem:
            ok = False
            print(f"  ! {problem}. Fix: holdshort sync")
    else:
        print("\nHoldshort Cloud: not connected (local-only). Connect with: holdshort connect <url> <code>")

    from .guard import list_snapshots
    st = Store()
    g = policy.guard
    print("\nHoldshort Guard:")
    frozen = st.frozen()
    if frozen:
        ok = False
        print(f"  ! all agents are FROZEN: {frozen['reason']} ({frozen['source']}). When you've looked into it: holdshort unfreeze")
    for row in st.guard_stopped():
        ok = False
        print(f"  ! an agent was stopped: {row['frozen']}. Resume it in the dashboard or with: holdshort unfreeze")
    routine = len(st.habits()) if g.get("habits", True) else 0
    pilot = g.get("autopilot", "owner") if isinstance(g.get("autopilot", "owner"), bool) else st.autopilot()
    mode = g.get("unknown_programs", "owner")
    print(f"  strict mode is {'on' if (mode == 'ask' or (mode == 'owner' and st.strict())) else 'off'}"
          " (hold programs Holdshort has no rule for, and each new version of a file an agent runs: holdshort strict on)")
    print(f"  autopilot is {'on' if pilot else 'off'}; {routine} routine command{'s' if routine != 1 else ''}"
          + ("" if routine else " (`holdshort learn` finds them in your history)"))
    care = st.guard_state("device")["tainted_until"] - time.time()
    if care > 0:
        print(f"  extra care is on for {max(1, round(care / 60))} more min (an agent read outside content)")
    off = [k for k in ("dataflow", "snapshots", "agent_tools") if not g.get(k, True)]
    off += ["taint"] if not float(g.get("taint_minutes") or 0) else []
    off += ["new_destinations"] if g.get("new_destinations") != "ask" else []
    print("  ok: data-flow tracking, extra care, new-recipient checks, undo copies and agent tools are on" if not off
          else f"  note: switched off in your policy: {', '.join(off)}")
    n = len(st.canaries())
    print(f"  ok: {n} decoy secrets armed" if n else
          "  tip: no tripwires yet. Plant decoy secrets where your agents work: holdshort canary plant --dir <folder>")
    if not g.get("trusted_destinations"):
        print('  tip: add your own email domain so agents can send within the company without questions:\n'
              '       [guard] trusted_destinations = ["yourcompany.com"]  (holdshort init creates the policy file)')
    snaps = list_snapshots(default_home() / "snapshots", 1000)
    if snaps:
        print(f"  {len(snaps)} undo copies kept ({sum(m.get('size', 0) for m in snaps) / 1e6:.1f} MB). See them with: holdshort undo")

    s = socket.socket()
    s.settimeout(0.3)
    running = s.connect_ex(("127.0.0.1", 7777)) == 0
    s.close()
    print(f"\nDashboard: {'running (open it with the private link it printed)' if running else 'not running (start it with: holdshort dashboard)'}")
    print("\nAll good." if ok else "\nSome things need attention (marked with !).")
    return 0 if ok else 1


# ---- parser ----------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="holdshort", description="A seatbelt for AI agents: approvals, audit log and "
                                                           "prompt-injection tripwires for MCP tools.")
    ap.add_argument("--version", action="version", version=f"holdshort {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="command")

    d = sub.add_parser("demo", help="see Holdshort stop a hijacked agent (safe, takes a minute)")
    d.add_argument("--port", type=int, default=7777)
    d.add_argument("--no-browser", action="store_true")
    d.set_defaults(fn=cmd_demo)

    w = sub.add_parser("wrap", help="protect the MCP servers in your AI apps (finds them automatically)")
    w.add_argument("config", nargs="?", help="a specific config file (default: every app Holdshort can find)")
    w.add_argument("--no-hooks", action="store_true",
                   help="only wrap MCP servers; don't check coding agents' built-in tools (shell, file edits)")
    w.add_argument("--strict", action="store_true",
                   help="if Holdshort's check can't run at all, the app blocks the action instead of going ahead")
    w.add_argument("--plain-hook", action="store_true",
                   help="macOS/Linux: run the full Python check for every action instead of the fast background checker")
    w.add_argument("--renamed", action="store_true",
                   help="only point what was set up under the old name (Belay) at the new one; protect nothing new")
    w.set_defaults(fn=cmd_wrap)

    hk = sub.add_parser("hook", help="check one action from a coding agent (called by the app, not by you)")
    hk.add_argument("agent", choices=["claude-code", "codex", "cursor", "gemini", "copilot", "droid", "windsurf", "augment", "qwen", "kiro", "kimi", "grok"])
    hk.set_defaults(fn=cmd_hook)

    u = sub.add_parser("unwrap", help="undo `holdshort wrap`")
    u.add_argument("config", nargs="?")
    u.set_defaults(fn=cmd_unwrap)

    db = sub.add_parser("dashboard", help="open the local dashboard")
    db.add_argument("--port", type=int, default=7777)
    db.add_argument("--no-browser", action="store_true")
    db.set_defaults(fn=cmd_dashboard)

    doc = sub.add_parser("doctor", help="check your setup and say what to fix")
    doc.add_argument("--policy")
    doc.add_argument("--repair", action="store_true",
                     help="if the records file is damaged, set it aside (it is kept) and start a new one")
    doc.set_defaults(fn=cmd_doctor)

    r = sub.add_parser("run", help="run one MCP server behind Holdshort (used inside app configs)")
    r.add_argument("--name", help="a friendly name for this connection")
    r.add_argument("--policy", help="policy file (default ~/.holdshort/policy.toml)")
    r.add_argument("--url", help="a remote MCP server (Streamable HTTP) instead of a local command")
    r.add_argument("--header", action="append", help="HTTP header for --url, e.g. 'Authorization: Bearer ${TOKEN}'")
    r.add_argument("command", nargs=argparse.REMAINDER)
    r.set_defaults(fn=cmd_run)

    rp = sub.add_parser("replay", help="see what Holdshort would have done with your past Claude Code sessions (changes nothing)")
    rp.add_argument("--days", type=int, default=30, help="how far back to look (default 30)")
    rp.add_argument("--path", help="folder of Claude Code transcripts (default ~/.claude/projects)")
    rp.add_argument("--policy")
    rp.add_argument("--json", action="store_true", help="print the full result as JSON")
    rp.set_defaults(fn=cmd_replay)

    c = sub.add_parser("check", help="see what Holdshort would do with a shell command or a tool call, without running it",
                       description='A shell command: holdshort check "rm -rf build". A tool-server call: '
                                   "holdshort check write_file --server files --args '{\"path\": \"x\"}'")
    c.add_argument("--shell", action="store_true", help="judge TOOL as a shell command even if it is one word (like: ls)")
    c.add_argument("tool")
    c.add_argument("--server", default="any")
    c.add_argument("--args", help="the call's arguments as JSON")
    c.add_argument("--description", help="the tool's description, if you have it")
    c.add_argument("--policy")
    c.set_defaults(fn=cmd_check)

    i = sub.add_parser("init", help="write an editable policy file")
    i.add_argument("--policy")
    i.add_argument("--force", action="store_true")
    i.set_defaults(fn=cmd_init)

    lg = sub.add_parser("log", help="print recent activity")
    lg.add_argument("--limit", type=int, default=50)
    lg.add_argument("--utc", action="store_true", help="show times in UTC instead of this computer's time zone")
    lg.set_defaults(fn=cmd_log)

    ex = sub.add_parser("export", help="export the audit log (JSONL or CSV) for your security team or SIEM")
    ex.add_argument("--format", choices=["jsonl", "csv"], default="jsonl")
    ex.add_argument("--since", help="only recent events, e.g. 24h, 7d, 2w")
    ex.add_argument("-o", "--output", help="write to a file instead of the screen")
    ex.set_defaults(fn=cmd_export)

    g = sub.add_parser("gateway", help="run Holdshort as the only path to your MCP servers (holds their secrets)")
    gs = g.add_subparsers(dest="gw_cmd", required=True)
    gs.add_parser("init", help="write an example gateway config").add_argument("--config")
    gsv = gs.add_parser("serve", help="start the gateway")
    gsv.add_argument("--config")
    gc = gs.add_parser("check", help="check that the gateway is running")
    gc.add_argument("--config")
    gc.add_argument("--wait", type=float, default=0, help="keep trying for this many seconds")
    gt = gs.add_parser("token", help="manage agent tokens")
    gt.add_argument("action", choices=["add"])
    gt.add_argument("name", help="which app or agent this token is for")
    gt.add_argument("--config")
    g.set_defaults(fn=cmd_gateway)

    br = sub.add_parser("bridge", help="connect a local-command-only app to the gateway")
    br.add_argument("--url", required=True)
    br.set_defaults(fn=cmd_bridge)

    wt = sub.add_parser("watch", help="anchor watchdog: detect (and fix) attempts to remove Holdshort")
    wt.add_argument("--interval", type=float, default=30)
    wt.add_argument("--rewrap", action="store_true", help="put Holdshort back automatically")
    wt.add_argument("--once", action="store_true", help="check once and exit (1 if anything is wrong)")
    wt.set_defaults(fn=cmd_watch)

    sub.add_parser("integrity", help="check Holdshort's own files haven't been modified").set_defaults(fn=cmd_integrity)

    hd = sub.add_parser("harden", help="write the hardened-install script for this OS (privilege separation)")
    hd.add_argument("-o", "--output")
    hd.set_defaults(fn=cmd_harden)

    cn = sub.add_parser("connect", help="connect this device to your Holdshort Cloud account")
    cn.add_argument("url", help="your Holdshort Cloud address, e.g. https://app.holdshort.example")
    cn.add_argument("code", help="the one-time code from the Devices page")
    cn.add_argument("--name", help="what to call this device (default: its hostname)")
    cn.set_defaults(fn=cmd_connect)
    sub.add_parser("sync", help="send activity and fetch the fleet policy now").set_defaults(fn=cmd_sync)
    sub.add_parser("status", help="show this device's Holdshort Cloud connection").set_defaults(fn=cmd_status)
    sub.add_parser("disconnect", help="disconnect this device from Holdshort Cloud").set_defaults(fn=cmd_disconnect)

    v = sub.add_parser("verify", help="check the audit log hasn't been edited or had entries deleted")
    v.set_defaults(fn=cmd_verify)

    ca = sub.add_parser("canary", help="plant decoy secrets that catch a hijacked agent the moment it uses them")
    ca.add_argument("action", choices=["plant", "list"])
    ca.add_argument("--dir", default=".", help="where to put the decoy files (default: here)")
    ca.set_defaults(fn=cmd_canary)
    fz = sub.add_parser("freeze", help="kill switch: stop every AI agent action on this device now")
    fz.add_argument("--reason")
    fz.set_defaults(fn=cmd_freeze)
    sub.add_parser("unfreeze", help="let agents act again (needs a person at the keyboard)").set_defaults(fn=cmd_unfreeze)
    un = sub.add_parser("undo", help="put back files an agent changed: one file, or a whole session")
    un.add_argument("id", nargs="?")
    un.add_argument("--session", nargs="?", const="", metavar="N", help="list agent sessions, or undo one (a number, or: last)")
    un.add_argument("--yes", action="store_true", help="don't ask before restoring a session")

    ln = sub.add_parser("learn", help="find the commands you always allow in your Claude Code history and make them routine")
    ln.add_argument("--days", type=int, default=30, help="how far back to look (default 30)")
    ln.add_argument("--min", type=int, default=3, help="how many times you must have run it (default 3)")
    ln.add_argument("--path", help="folder of Claude Code transcripts (default ~/.claude/projects)")
    ln.add_argument("--policy")
    ln.add_argument("--json", action="store_true", help="print what it found as JSON and change nothing")
    ln.set_defaults(fn=cmd_learn)
    hb = sub.add_parser("habits", help="list the commands you made routine, or take one back")
    hb.add_argument("--forget", type=int, metavar="N")
    hb.set_defaults(fn=cmd_habits)
    au = sub.add_parser("autopilot", help="Claude Code: let Holdshort answer the routine permission questions for you")
    au.add_argument("state", nargs="?", choices=["on", "off"])
    au.set_defaults(fn=cmd_autopilot)
    sm = sub.add_parser("strict", help="hold any program Holdshort has no rule for, the first time an agent runs it")
    sm.add_argument("state", nargs="?", choices=["on", "off"])
    sm.set_defaults(fn=cmd_strict)
    pv = sub.add_parser("prove", help="run known attacks and everyday work through the checks on this computer (runs nothing)")
    pv.add_argument("--list", action="store_true", help="show every case, not just the score")
    pv.add_argument("--try", dest="try_", action="append", metavar="COMMAND", help="see what Holdshort would do with your own command")
    pv.add_argument("--file", help="a file of commands to try, one per line")
    pv.add_argument("--policy")
    pv.add_argument("--json", action="store_true")
    pv.set_defaults(fn=cmd_prove)
    un.set_defaults(fn=cmd_undo)

    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except Exception as e:
        from .store import is_damage
        if is_damage(e):
            print("The file Holdshort keeps its records in is damaged, so this command can't run.\n"
                  "Run in your own terminal:  holdshort doctor --repair   (the damaged file is kept, not deleted)", file=sys.stderr)
            return 1
        if isinstance(e, sqlite3.OperationalError) and any(w in str(e).lower() for w in ("disk", "full", "readonly", "unable to open")):
            print(f"Holdshort can't write its records ({e}). Check that the disk is not full and that your account may write to "
                  f"{default_home()}.", file=sys.stderr)
            return 1
        raise
