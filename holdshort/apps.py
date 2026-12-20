"""Find AI apps' MCP config files and put Holdshort in front of their servers (or take it out)."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

# -P keeps Python from looking in the current folder first. Without it, a project that contains its own
# folder called "holdshort" would be run in place of the real one.
WRAP_MARK = ["-P", "-m", "holdshort", "run"]
OLD_MARK = ["-m", "holdshort", "run"]
BELAY_MARKS = (["-P", "-m", "belay", "run"], ["-m", "belay", "run"])     # from before the rename; they still work, and get rewritten       # how versions before 0.8 wrapped; still recognized, upgraded by `holdshort wrap`


def known_configs() -> list[tuple[str, Path]]:
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    if sys.platform == "darwin":
        claude = home / "Library/Application Support/Claude/claude_desktop_config.json"
        vscode = home / "Library/Application Support/Code/User/mcp.json"
    elif sys.platform == "win32":
        claude = appdata / "Claude/claude_desktop_config.json"
        vscode = appdata / "Code/User/mcp.json"
    else:
        claude = home / ".config/Claude/claude_desktop_config.json"
        vscode = home / ".config/Code/User/mcp.json"
    return [
        ("Claude Desktop", claude),
        ("Claude Code", home / ".claude.json"),
        ("Cursor", home / ".cursor/mcp.json"),
        ("Windsurf", home / ".codeium/windsurf/mcp_config.json"),
        ("VS Code", vscode),
        ("Gemini CLI", home / ".gemini/settings.json"),
    ]


def find_configs() -> list[tuple[str, Path]]:
    return [(app, p) for app, p in known_configs() if p.exists()]


def _server_maps(data: dict) -> list[dict]:
    """Every {name: server} map in a config (top level, VS Code's "servers", Claude Code projects)."""
    maps = []
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            maps.append(data[key])
    for proj in (data.get("projects") or {}).values() if isinstance(data.get("projects"), dict) else []:
        if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict):
            maps.append(proj["mcpServers"])
    return maps


def is_wrapped(cfg: dict) -> bool:
    args = cfg.get("args") or []
    return args[:4] == WRAP_MARK or args[:3] == OLD_MARK or any(args[:len(m)] == m for m in BELAY_MARKS)


def servers(data: dict) -> list[tuple[str, dict]]:
    return [(n, c) for m in _server_maps(data) for n, c in m.items() if isinstance(c, dict)]


def _wrap_one(name: str, cfg: dict) -> str | None:
    """Rewrite one server entry in place. Returns a note, or None if skipped."""
    if is_wrapped(cfg):
        return None
    if "command" in cfg:
        cfg["args"] = WRAP_MARK + ["--name", name, "--", cfg["command"], *(cfg.get("args") or [])]
        cfg["command"] = sys.executable
        return "local"
    url = cfg.get("url") or cfg.get("serverUrl")
    if url and cfg.get("type") not in ("sse",) and not str(url).rstrip("/").endswith("/sse"):
        args = WRAP_MARK + ["--name", name, "--url", url]
        env = cfg.setdefault("env", {})
        for i, (k, v) in enumerate((cfg.get("headers") or {}).items(), 1):
            # Header values (often tokens) go in env, not in args: args are visible to
            # every user on the machine through the process list.
            var = f"HOLDSHORT_HEADER_{i}"
            env[var] = v
            args += ["--header", f"{k}: ${{{var}}}"]
        if not env:
            cfg.pop("env")
        for k in ("url", "serverUrl", "headers"):
            cfg.pop(k, None)
        if "type" in cfg:
            cfg["type"] = "stdio"
        cfg["command"], cfg["args"] = sys.executable, args
        return "remote"
    return None


def _unwrap_one(cfg: dict) -> bool:
    if not is_wrapped(cfg):
        return False
    args = cfg["args"]
    if "--url" in args:
        url = args[args.index("--url") + 1]
        headers = {}
        env = cfg.get("env") or {}
        for i, a in enumerate(args):
            if a == "--header" and i + 1 < len(args) and ":" in args[i + 1]:
                k, v = args[i + 1].split(":", 1)
                v = v.strip()
                m = re.fullmatch(r"\$\{(HOLDSHORT_HEADER_\d+)\}", v)
                if m and m.group(1) in env:
                    v = env.pop(m.group(1))
                headers[k.strip()] = v
        if "env" in cfg and not cfg["env"]:
            del cfg["env"]
        cfg.pop("command", None)
        cfg.pop("args", None)
        cfg["url"] = url
        if headers:
            cfg["headers"] = headers
        if cfg.get("type") == "stdio":
            cfg["type"] = "http"
        return True
    rest = args[args.index("--") + 1:]
    cfg["command"], cfg["args"] = rest[0], rest[1:]
    if not cfg["args"]:
        del cfg["args"]
    return True


def _load(path: Path) -> dict:
    from ._lite import read_json
    data, _ = read_json(path)          # comments, trailing commas and a Windows byte-order mark are all fine
    return data


def _save(path: Path, data: dict) -> Path:
    backup = path.with_name(path.name + f".holdshort-backup-{int(time.time())}")
    shutil.copy2(path, backup)
    tmp = path.with_name(path.name + ".holdshort-tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        shutil.copymode(path, tmp)
    except OSError:
        pass
    os.replace(tmp, path)  # atomic: the app never sees a half-written file
    return backup


def wrap(path: Path, renamed_only: bool = False) -> tuple[list[str], list[str], Path | None]:
    """Returns (protected names, skipped names, backup path). With renamed_only, nothing new is protected: servers
    already wrapped under the old name are pointed at the new one and everything else is left as it is."""
    data = _load(path)
    done, skipped = [], []
    for name, cfg in servers(data):
        if renamed_only and not (is_wrapped(cfg) and any((cfg.get("args") or [])[:len(m)] == m for m in BELAY_MARKS)):
            continue
        if is_wrapped(cfg):
            args = cfg.get("args") or []
            if args[:3] == OLD_MARK:
                cfg["args"] = ["-P"] + args
                done.append(name)
            for old in BELAY_MARKS:                    # wrapped when this was called Belay: same thing, new name
                if args[:len(old)] == old:
                    cfg["args"] = WRAP_MARK + args[len(old):]
                    done.append(name)
                    break
            continue
        note = _wrap_one(name, cfg)
        (done if note else skipped).append(name)
    backup = _save(path, data) if done else None
    return done, skipped, backup


def unwrap(path: Path) -> tuple[list[str], Path | None]:
    data = _load(path)
    done = [name for name, cfg in servers(data) if _unwrap_one(cfg)]
    backup = _save(path, data) if done else None
    return done, backup
