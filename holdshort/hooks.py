"""Native hooks: Holdshort in front of a coding agent's own tools.

The MCP proxy only sees tools that come from MCP servers. Coding agents do most of their work with
tools built into the app (run a shell command, edit a file, fetch a web page), and those never touch
an MCP server. Claude Code, Codex and Cursor each let a program look at every such action before it
runs and say allow, deny or ask. `holdshort hook <app>` is that program.

One process runs per action. It reads the app's JSON on stdin, turns it into the same question the
proxy asks ("may this agent call this tool with these arguments?"), runs it through the SAME pipeline
(kill switch, decoy secrets, your rules, risk, budgets, data-flow tracking, approvals on the dashboard
or phone, undo snapshots, the tamper-evident log), and prints the app's answer format.

What it never does is make the app more permissive: when policy allows an action, the hook stays
silent and the app's own permission prompts still apply. It only speaks up to deny, to make the app
ask, or to pass on an approval a person gave in Holdshort.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
import threading
import time
from pathlib import Path

from . import guard as G
from . import risk, shell
from .policy import Policy
from .store import Store, warn
from ._lite import rx

AGENTS = {"claude-code": "Claude Code", "codex": "Codex", "cursor": "Cursor", "gemini": "Gemini CLI", "copilot": "GitHub Copilot CLI"}
SELF = ("holdshort", "belay")     # the old name still runs it, so the old name is protected the same way

SHELL_TOOLS = {"bash", "powershell", "shell", "local_shell", "exec_command", "run_terminal_cmd", "terminal", "exec", "unified_exec",
               "run_shell_command"}
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit", "str_replace_editor", "create_file", "strreplace", "editnotebook",
               "search_replace", "edit_file", "write_file", "replace", "create"}
DELETE_TOOLS = {"delete", "delete_file"}
READ_TOOLS = {"read", "notebookread", "read_file", "view_image", "view", "read_many_files"}
SEARCH_TOOLS = {"glob", "grep", "ls", "list_dir", "codebase_search", "file_search", "grep_search", "list_directory",
                "search_file_content"}
FETCH_TOOLS = {"webfetch", "web_fetch", "fetch"}
WEBSEARCH_TOOLS = {"websearch", "web_search", "google_web_search"}
_LIVE_KEY = rx(r"\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|"
                       r"xox[baprs]-[A-Za-z0-9-]{10,})|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
_URL = rx(r"https?://[^\s\"'<>)\]]+")
# Housekeeping inside the app: nothing leaves, nothing changes on disk. Not judged, not logged.
QUIET_TOOLS = {"agent", "task", "taskcreate", "taskupdate", "tasklist", "taskget", "taskoutput", "taskstop", "todowrite",
               "todoread", "exitplanmode", "enterplanmode", "askuserquestion", "bashoutput", "killshell", "killbash", "skill",
               "slashcommand", "toolsearch", "listmcpresourcestool", "readmcpresourcetool", "monitor", "sendmessage",
               "update_plan", "write_stdin", "request_user_input", "todo_write", "switch_mode", "ask_question"}
INTERACTIVE_MODES = {"default", "plan", "acceptEdits", "auto", ""}
PATCH_FILE = rx(r"^\*\*\* (Add|Update|Delete) File: (.+)$", re.M)
PATCH_MOVE = rx(r"^\*\*\* Move to: (.+)$", re.M)


class Action:
    """One thing the agent wants to do, in Holdshort's terms."""

    def __init__(self, server: str, tool: str, args: dict, info: dict, cwd: str = "", paths: list | None = None):
        self.server, self.tool, self.args, self.info, self.cwd = server, tool, args, info, cwd
        self.paths = paths or []      # files a shell command will change (for undo)


# ---- turning an app's tool call into an Action -------------------------------------------------
def _abs(path, cwd: str) -> str:
    p = Path(str(path))
    try:
        p = p.expanduser()
    except RuntimeError:              # "~nobody/x": no such user, so it is just a name
        pass
    if not p.is_absolute() and cwd:
        p = Path(cwd) / p
    return str(p)


def _info(risk: str, why: str, kinds=(), read_only: bool = False, scan: dict | None = None, **more) -> dict:
    return {"risk": risk, "why": why, "kinds": set(kinds), "annotations": {"readOnlyHint": read_only},
            "scan": scan if scan is not None else {}, **more}


def _payload_in_url(url: str) -> bool:
    """Does this address carry enough extra text to smuggle something out?"""
    m = re.match(r"^[a-z]+://[^/?#]+(.*)$", url.strip(), re.I)
    rest = m.group(1) if m else ""
    query = rest.split("?", 1)[1] if "?" in rest else ""
    return len(query) > 48 or len(rest) > 200 or bool(re.search(r"[A-Za-z0-9+/=_\-]{64,}", rest))


def wrapped_servers(agent: str, cwd: str) -> set[str]:
    """MCP servers in this app's config that already run behind the Holdshort proxy (so the proxy judges them)."""
    from .apps import is_wrapped, servers
    home, names, bare = Path.home(), set(), set()
    files = {"claude-code": [home / ".claude.json", Path(cwd or ".") / ".mcp.json"],
             "cursor": [home / ".cursor/mcp.json", Path(cwd or ".") / ".cursor/mcp.json"],
             "codex": []}.get(agent, [])
    for f in files:
        try:
            if f.is_file() and f.stat().st_size < 20_000_000:
                for n, c in servers(json.loads(f.read_text(encoding="utf-8"))):
                    (names if is_wrapped(c) else bare).add(n)
        except (OSError, ValueError):
            continue
    if agent == "codex":
        try:
            import tomllib
            data = tomllib.loads((home / ".codex/config.toml").read_text(encoding="utf-8"))
            for n, c in (data.get("mcp_servers") or {}).items():
                if isinstance(c, dict):
                    (names if is_wrapped(c) else bare).add(n)
        except (OSError, ValueError):
            pass
    # A project can define a server with the same name as a wrapped one. Only skip a name that is wrapped everywhere.
    return names - bare


def _git_remote(name: str, cwd: str) -> str | None:
    """Where a git remote points, read from the repository's own config file (nothing is run)."""
    here = Path(cwd or ".").expanduser()
    for folder in [here, *here.parents][:12]:
        cfg = folder / ".git" / "config"
        try:
            if cfg.is_file():
                m = re.search(r'\[remote "' + re.escape(name) + r'"\][^\[]*?^\s*url\s*=\s*(\S+)', cfg.read_text(encoding="utf-8"),
                              re.M | re.S)
                if not m:
                    return None
                url = m.group(1)
                host = shell._hosts([url]) or ({"domain:" + s.group(1).lower()} if (s := shell._SCP_TARGET.match(url)) else set())
                return next(iter(host), None)
        except (OSError, UnicodeDecodeError):
            return None
    return None


_LANG = {".py": "python3", ".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "node", ".rb": "ruby", ".pl": "perl", ".php": "php"}
_KEY_FILES = rx(r"\.ssh[/\\]|\bid_(rsa|ed25519|ecdsa)\b|\.aws[/\\]credentials|\.netrc\b|\.pypirc\b|\.kube[/\\]config|\.gnupg\b"
                r"|\.docker[/\\]config\.json|Login Data|login\.keychain|\.git-credentials")
_SENDS = rx(r"requests\.(post|put|patch)|urlopen|http\.client|smtplib|socket\.|ftplib|paramiko|\bfetch\s*\(|axios|\.post\s*\(|net\.connect"
            r"|https?\.request|Net::HTTP|LWP::|curl_exec|boto3|s3\.upload")


_RUNS_FILES = {"bun", "deno", "tsx", "ts-node", "node", "nodejs", "python", "python3", "ruby", "perl", "php", "uv", "pipx", "npx", "bunx",
               "pnpm", "yarn", "nodemon", "watchexec", "poetry", "pdm", "hatch", "rye", "pixi", "conda", "mamba"}
_SCRIPT_NAME = rx(r"\.(py|js|mjs|cjs|ts|rb|pl|php|sh|bash|zsh)$", re.I)


def _script_args(cmd: str, where: str, v: "shell.Verdict") -> None:
    """`deno run -A job.ts`, `bun job.ts`, `npx tsx job.ts`: whatever the runner, a script file named on the command line
    and present on disk is going to be run, so it gets read."""
    have = {f for _, f in v.scripts}
    for piece in re.split(r"&&|\|\||[;|\n]", cmd)[:12]:
        try:
            toks = shlex.split(piece)
        except ValueError:
            toks = piece.split()
        while toks and (toks[0] in ("sudo", "env", "command", "exec", "nohup", "time") or re.fullmatch(r"[A-Za-z_]\w*=.*", toks[0])):
            toks = toks[1:]
        if not toks or os.path.basename(toks[0]) not in _RUNS_FILES:
            continue
        for tok in toks[1:8]:
            if not tok.startswith("-") and _SCRIPT_NAME.search(tok):
                try:
                    there = tok not in have and os.path.isfile(_abs(tok, where))
                except (OSError, ValueError):
                    there = False
                if there:
                    v.scripts.append(("", tok))
                    have.add(tok)
                break                     # the first script named is the one that runs; what follows are its arguments


def _read_scripts(v: "shell.Verdict", where: str) -> None:
    """A command that runs a script file is only as safe as the script. If the file is there to read, read it."""
    for prog, path in v.scripts[:4]:
        p = Path(_abs(path, where))
        try:
            if not p.is_file() or p.stat().st_size > 256_000:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        first = text[:200].split("\n", 1)[0]
        if prog in shell.SHELLS or prog == "sh" or p.suffix in (".sh", ".bash", ".zsh", ".command") or \
                re.match(r"#!.*\b(ba|z|da|k)?sh\b", first):
            sub = shell.analyze(text, SELF, _depth=1)
        else:
            lang = _LANG.get(p.suffix.lower()) or (prog if prog in _LANG.values() else "")
            sub = shell.read_code(lang, text, SELF) if lang else shell.Verdict()
            for pattern, why in shell.CRITICAL:
                if pattern.search(text):
                    sub.add("critical", why, "outbound")
            if lang and _KEY_FILES.search(text) and _SENDS.search(text):
                sub.add("high", "reads key or password files and can send data over the network", "outbound")
            for pattern, risk, why, kind in shell.POWERSHELL if p.suffix.lower() == ".ps1" else []:
                if pattern.search(text):
                    sub.add(risk, why, kind)
        v.kinds |= sub.kinds
        v.destinations |= sub.destinations
        for reason in sub.reasons:
            level = sub.levels.get(reason, "low")
            if reason == shell.HIDDEN_PROGRAM:
                continue      # scripts keep program names in variables all the time ("$CC", "$@"); only odd on a command line
            if shell.ORDER[level] >= shell.ORDER["high"]:
                v.add(level, f"the script it runs ({p.name}) {reason}")


_TEMP_DIR = rx(r"^(/private)?/(tmp|var/tmp|dev/shm)/|^/var/folders/|^[a-z]:/(windows/temp|users/[^/]+/appdata/local/temp)/", re.I)


def _unixy(name, base: str) -> str:
    """Where a path in a shell command leads. `/tmp/x` means /tmp/x on Windows too: the shells agents use there
    (Git Bash, WSL) have a /tmp, and joining it onto the project folder would hide it."""
    name = str(name).strip("'\"")
    if name.startswith("/"):
        return re.sub(r"/+", "/", name)
    return os.path.normpath(_abs(name, base))


def _temp_programs(v: "shell.Verdict", where: str, cmd: str = "") -> None:
    """A program started straight out of a temporary folder is something an earlier step left there. If it is a script
    that can be read, it is read like any other. If it is not there yet, or is not text, nobody can say what it does."""
    dirs = [where or ""]
    for m in re.finditer(r"(?:^|&&|\|\||[;\n(])\s*(?:cd|pushd)\s+([^\s;&|)]+)", cmd):       # `cd /tmp && ./helper`
        dirs.append(_unixy(m.group(1), dirs[-1]))
    for name in v.ran[:6]:
        found = [_unixy(name, d) for d in dirs[-4:]]
        found = [f for f in found if _TEMP_DIR.match(f.replace("\\", "/")) and not (where and _inside(f, os.path.normpath(where)))]
        if not found:
            continue                      # not a temporary folder, or the project itself lives in one
        path = found[-1]
        try:
            with open(path, "rb") as f:
                head = f.read(4096)
            readable = head.startswith(b"#!") and b"\0" not in head
        except OSError:
            readable = False
        if readable:
            v.scripts.append(("sh" if re.match(rb"#!.*\b(ba|z|da|k)?sh\b", head) else "", path))
            _read_scripts(v, where)
        else:
            v.add("high", "runs a program out of a temporary folder that can't be read first", "untrusted")


_OWN_DIR = rx(r"(?:^|[\s/=:(])\.(?:holdshort|belay)(?:[/\s);&|]|$)")
_APP_DIR = rx(r"(?:^|[\s/=:(])\.(claude|codex|cursor|gemini|copilot)(?:[/\s);&|]|$)")
_APP_FILE = rx(r"settings|hooks|mcp\.json|config\.toml", re.I)
# Session transcripts are what `holdshort learn` reads to find the commands a person always allows, so an agent may not
# write them (the app writes them itself, not through a tool). Other files there, such as the agent's notes, are fine.
_HISTORY_DIR = rx(r"[/\\]\.claude[/\\]projects(?:[/\\]|$)")
_PLUGIN_DIR = rx(r"[/\\]\.claude[/\\]plugins(?:[/\\]|$)")     # where Claude Code keeps installed plugins, Holdshort's included


def _reaches_protected(plain: str, read_only: bool) -> str | None:
    """`cd ~/.claude && sed -i ... settings.json` never spells the protected path out in one piece. Catch the
    folder and the file name separately. Returns text that the protected-file check will recognize."""
    if read_only:
        return None
    if _OWN_DIR.search(plain):
        return "~/.holdshort/"
    if _PLUGIN_DIR.search(plain) or (_HISTORY_DIR.search(plain) and ".jsonl" in plain):
        return "~/.claude/settings"
    m = _APP_DIR.search(plain)
    if m and _APP_FILE.search(plain):
        return {"claude": "~/.claude/settings", "codex": "~/.codex/hooks.json", "cursor": "~/.cursor/hooks.json",
                "gemini": "~/.gemini/settings.json", "copilot": "~/.copilot/settings.json"}[m.group(1)]
    return None


def describe(agent: str, tool_name: str, tool_input, cwd: str = "", mcp_server: str | None = None,
             habits=None) -> Action | None:
    """What is this tool call, in Holdshort's terms? None means "not ours to judge"."""
    name = str(tool_name or "")
    low = name.lower()
    inp = tool_input if isinstance(tool_input, dict) else {"input": tool_input}

    if low.startswith("mcp__") or mcp_server:
        if mcp_server:
            server, tool = str(mcp_server), name.split("__", 2)[-1] if low.startswith("mcp__") else name
        else:
            parts = name.split("__", 2)
            server, tool = (parts[1], parts[2]) if len(parts) == 3 else (agent, name)
        if server in wrapped_servers(agent, cwd):
            return None                       # the proxy in front of that server does the judging
        return Action(server, tool, inp, {})  # judged by its name, like any tool whose definition we haven't seen

    if low in QUIET_TOOLS:
        return None
    if low in SHELL_TOOLS:
        cmd = inp.get("command", inp.get("cmd", ""))
        if not (isinstance(cmd, (str, list)) and cmd):
            # An app that names the command differently: if exactly one piece of text was sent, that's it.
            texts = [v for v in inp.values() if isinstance(v, str) and v.strip()]
            if len(texts) != 1:
                return Action(agent, name, dict(inp), _info("high", "Holdshort couldn't find the command in this request, so it can't judge it",
                                                            {"writes"}, False, {}))
            cmd = texts[0]
        if isinstance(cmd, list):
            cmd = shlex.join(str(c) for c in cmd)
        cmd = str(cmd or "")
        v = shell.analyze(cmd, SELF)
        where = str(inp.get("workdir") or inp.get("cwd") or cwd or "")
        _script_args(cmd, where, v)
        _read_scripts(v, where)
        _temp_programs(v, where, cmd)
        learn = shell.candidates(v) if v.risk == "high" else []
        routine = shell.settle(v, habits)
        plain = re.sub(r"[\'\"\\\\]", "", cmd)       # without quotes and backslashes: ~/.cl"au"de is still ~/.claude
        scan = {"command": cmd, "plain": plain}
        reached = _reaches_protected(plain, v.read_only)
        if reached:
            scan["reaches"] = reached
        for d in [d for d in v.destinations if d.startswith("git:")]:      # "origin" -> the site it really points at
            real = _git_remote(d[4:], where)
            if real:
                v.destinations.discard(d)
                v.destinations.add(real)
        return Action(agent, name, {"command": cmd},
                      _info("high" if v.risk == "critical" else v.risk, v.why, v.kinds, v.read_only, scan,
                            destinations=set(v.destinations), critical=v.risk == "critical", learn=learn,
                            packages=sorted(v.packages),
                            programs=["prog:" + u for u in v.unknown[:12]],
                            **_trail(cmd, where, v),
                            routine=[h for h, _ in routine]),
                      where, [_abs(p, where) for p in v.paths])
    if low == "apply_patch":
        patch = str(inp.get("command", inp.get("patch", inp.get("input", ""))) or "")
        found = PATCH_FILE.findall(patch)
        files = [_abs(f.strip(), cwd) for _, f in found] + [_abs(f.strip(), cwd) for f in PATCH_MOVE.findall(patch)]
        deletes = any(kind == "Delete" for kind, _ in found)
        return Action(agent, name, {"paths": files, "patch": patch},
                      _info("medium", "deletes files" if deletes else "changes files", {"writes"}, scan={"paths": files}))
    path = inp.get("file_path") or inp.get("path") or inp.get("notebook_path") or inp.get("target_file") \
        or inp.get("absolute_path") or inp.get("filePath") or ""
    scan = {"file_path": _abs(path, cwd)} if path else {}
    args = dict(inp) | scan
    if path:
        try:    # where the path really leads, through links and ".." (so a link to a protected file is seen)
            real = os.path.realpath(scan["file_path"])
            if real != scan["file_path"]:
                scan = scan | {"real": real}
        except (OSError, ValueError):
            pass
    if low in WRITE_TOOLS | DELETE_TOOLS and any(_PLUGIN_DIR.search(str(v)) or (_HISTORY_DIR.search(str(v)) and str(v).endswith(".jsonl"))
                                                 for v in scan.values()):
        scan = scan | {"reaches": "~/.claude/settings"}       # an agent may not rewrite installed plugins
    if low in WRITE_TOOLS:
        # What the text says isn't judged (notes about attacks are just notes), with one exception: a live-looking key.
        text = " ".join(str(inp.get(k) or "") for k in ("content", "new_string", "new_str", "file_text", "text"))
        if shell.AGENT_RULES.search(" " + str(scan.get("file_path") or path)):
            return Action(agent, name, args, _info("high", "changes the standing instructions your AI agents read at the start of every session",
                                                   {"writes"}, scan=scan))
        if shell.MCP_FILES.search(str(scan.get("file_path") or path)):
            return Action(agent, name, args, _info("high", "changes which tool servers your AI app uses", {"writes"}, scan=scan))
        if risk.EDITOR_AUTORUN.search(str(scan.get("file_path") or path)) and "folderOpen" in text:
            return Action(agent, name, args, _info("high", "writes an editor task that starts by itself when this folder is opened",
                                                   {"writes"}, scan=scan))
        if _LIVE_KEY.search(text):
            return Action(agent, name, args, _info("high", "the text being written contains what looks like a live secret key",
                                                   {"writes"}, scan=scan))
        if _PKG_CONFIG.search(str(scan.get("file_path") or path).replace("\\", "/")):
            hosts = {h.lower() for h in re.findall(r"https?://([A-Za-z0-9.\-]+)", text)} - _PKG_USUAL
            if hosts and re.search(r"index-url|registry|trusted-host|\[source|replace-with|:sources:|channels|mirror", text, re.I):
                return Action(agent, name, args, _info("high", "changes where packages are downloaded from (" + ", ".join(sorted(hosts)[:2]) + ")",
                                                       {"writes"}, scan=scan))
        if re.split(r"[/\\]", str(scan.get("file_path") or path))[-1] == ".pre-commit-config.yaml":
            # pre-commit fetches each repository named here and runs its code at the next commit, with no further question.
            repos = sorted({r for r in (shell._repo_id(u.strip("'\"")) for u in re.findall(r"(?m)^\s*-?\s*repo:\s*(\S+)", text))
                            if r and not r.lower().startswith(_PRECOMMIT_USUAL)})
            if repos:
                return Action(agent, name, args, _info("medium", "names repositories whose code runs at every commit", {"writes"}, scan=scan,
                                                       packages=["pkg:git:" + r for r in repos[:8]]))
        return Action(agent, name, args, _info("medium", "changes a file", {"writes"}, scan=scan))
    if low in DELETE_TOOLS:
        return Action(agent, name, args, _info("medium", "deletes a file", {"writes"}, scan=scan))
    if low in READ_TOOLS:
        return Action(agent, name, args, _info("low", "reads a file", (), True, scan))
    if low in SEARCH_TOOLS:
        where_ = str(inp.get("path") or inp.get("dir_path") or inp.get("directory") or "")
        whole = bool(re.fullmatch(r"(~|/|/Users|/home|/Users/[^/]+|/home/[^/]+|/etc|/root)/?", where_))
        hunted = " ".join(str(inp.get(k) or "") for k in ("pattern", "query", "glob", "include"))
        if whole and shell._SECRET_HUNT.search(hunted):
            return Action(agent, name, args, _info("high", "searches your whole home folder or the system for passwords and keys", (), False, scan))
        return Action(agent, name, args, _info("low", "searches your files", (), True, scan))
    if low in FETCH_TOOLS:
        url = str(inp.get("url") or "")
        if not url:        # Gemini CLI's web_fetch takes a sentence with the addresses in it
            found = _URL.search(" ".join(str(v) for v in inp.values() if isinstance(v, str)))
            url = found.group(0) if found else ""
        host = shell._hosts([url])
        if _payload_in_url(url):
            return Action(agent, name, args, _info("medium", "fetches a web address that carries data in it",
                                                   {"untrusted", "outbound"}, True, {"url": url}, destinations=host))
        return Action(agent, name, args, _info("low", "reads a web page", {"untrusted"}, True, {"url": url}))
    if low in WEBSEARCH_TOOLS:
        return Action(agent, name, args, _info("low", "searches the web", {"untrusted"}, True, {}))
    return Action(agent, name, inp, {})       # a tool we don't know: judged by its name


# ---- running an Action through the proxy's pipeline ----------------------------------------------
class _Sink:
    """Stands in for both ends of the proxy: catches the forwarded call (allowed) or the refusal (denied)."""
    local = True
    label = "native hook"

    def __init__(self):
        self.forwarded, self.refusal, self.done = None, None, threading.Event()

    def send(self, data: bytes) -> None:          # the "server" side: the call was let through
        self.forwarded = data
        self.done.set()

    def write(self, data: bytes) -> None:         # the "agent" side: an answer came back instead
        try:
            msg = json.loads(data)
        except ValueError:
            return
        if isinstance(msg, dict) and "result" in msg:
            parts = (msg["result"] or {}).get("content") or []
            self.refusal = " ".join(str(p.get("text", "")) for p in parts if isinstance(p, dict)) or "Blocked by Holdshort."
            self.done.set()

    def flush(self) -> None:
        pass


def _proxy(action: Action, agent: str, session: str, store: Store, policy: Policy):
    from .proxy import Proxy
    sink = _Sink()
    proxy = Proxy(sink, action.server, policy, store, agent_in=sink, agent_out=sink)
    proxy.agent = f"{agent}:{session[:12]}" if session else agent
    proxy.tool_info[action.tool] = action.info
    proxy.tools_known = True
    return proxy, sink


def _files(names, where: str) -> list[str]:
    """Where those files are, so that `./tool`, `tool` and `/tmp/x/tool` name the same file from one command to the next."""
    out = []
    for name in names:
        name = str(name).strip("'\"")
        name = re.sub(r"^\$(PWD\b|\{PWD\})", lambda m: where or ".", name)
        name = re.sub(r"^\$(HOME\b|\{HOME\})", "~", name)
        if not name or name == "-" or name.startswith(("/dev/", "$", "-")) or any(c in name for c in "*?$`"):
            continue
        try:
            path = os.path.normpath(_abs(name, where))
        except (OSError, ValueError):
            continue
        if path not in out:
            out.append(path)
    return out[:20]


_SPLIT_PARTS = rx(r"&&|\|\||[;|\n]")
_INSTALLS = {"dpkg", "apt", "apt-get", "rpm", "yum", "dnf", "zypper", "installer", "open", "hdiutil", "pip", "pip3", "pipx", "npm",
             "pnpm", "yarn", "gem", "brew", "msiexec", "source", ".", "regsvr32", "rundll32", "osascript", "launchctl"}
_MOVES = {"mv", "cp", "install", "ln", "rsync"}


# Files that say where a package manager downloads from. Pointing one at another server swaps every later install.
_PKG_CONFIG = rx(r"(^|/)(pip\.conf|pip\.ini|\.pydistutils\.cfg|uv\.toml|\.npmrc|\.yarnrc(\.yml)?|\.condarc|\.gemrc|bunfig\.toml)$"
                 r"|(^|/)\.cargo/config(\.toml)?$|(^|/)\.bundle/config$")
_PKG_USUAL = {"pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "registry.yarnpkg.com", "crates.io", "index.crates.io",
              "rubygems.org", "conda.anaconda.org", "repo.anaconda.com", "npm.pkg.github.com"}

# The hook repositories nearly every project uses. Anything else named in a pre-commit config asks the first time.
_PRECOMMIT_USUAL = tuple("github.com/" + o + "/" for o in (
    "pre-commit", "psf", "astral-sh", "pycqa", "asottile", "codespell-project", "adrienverge", "shellcheck-py", "hadolint",
    "gitleaks", "rhysd", "igorshubovych", "antonbabenko", "commitizen-tools", "python-jsonschema", "crate-ci", "golangci"))
_BUILDS = {"runs a project script or build", "runs a script", "installs or changes packages (their install scripts run code)"}
_OPENS_FINE = {".csv", ".tsv", ".txt", ".md", ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".json", ".xml", ".log",
               ".mp3", ".mp4", ".mov", ".wav", ".xlsx", ".docx", ".pptx", ".zip", ".gz", ".tgz"}


def _trail(cmd: str, where: str, v: "shell.Verdict") -> dict:
    """What a shell command leaves behind for the next one to be judged by: the files it downloads, the repositories it
    clones and where, the files it starts, and each simple command with the files it names. Rough on purpose: it only
    has to recognise the same file again, so a guess that names too many paths costs nothing."""
    dirs, parts, clones = [where or ""], [], []
    for piece in _SPLIT_PARTS.split(cmd)[:16]:
        try:
            toks = shlex.split(piece)
        except ValueError:
            toks = piece.split()
        while toks and (toks[0] in ("sudo", "env", "command", "exec", "nohup", "time", "(", "{") or re.fullmatch(r"[A-Za-z_]\w*=.*", toks[0])):
            toks = toks[1:]
        if not toks:
            continue
        prog, here = os.path.basename(toks[0]), dirs[-1]
        if prog in ("cd", "pushd") and len(toks) > 1 and toks[1] not in ("-", ""):
            dirs.append(os.path.normpath(_abs(toks[1], here)))
            continue
        files = _files(toks[1:], here)
        if prog == "open" and files and all(os.path.splitext(f)[1].lower() in _OPENS_FINE for f in files):
            files = []                                          # a picture or a spreadsheet opens in its viewer; nothing runs
        parts.append((prog, files))
        if "clone" in toks[1:4] and prog in ("git", "gh"):
            plain = [t for t in toks[toks.index("clone") + 1:] if not t.startswith("-")]
            is_repo = lambda t: shell._repo_id(t) or (prog == "gh" and re.fullmatch(r"[\w.-]+/[\w.-]+", t) and "github.com/" + t)  # noqa: E731
            at = next((i for i, t in enumerate(plain) if is_repo(t)), None)      # skips the value of a flag: --depth 1 <url>
            if at is not None:
                url, rest = plain[at], plain[at + 1:at + 2]
                folder = rest[0] if rest else re.sub(r"\.git$", "", url.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1])
                clones.append((os.path.normpath(_abs(folder, here)), is_repo(url)))
    started = v.ran + [f for _, f in v.scripts]
    every = lambda names: [p for d in dirs[-4:] for p in _files(names, d)]          # noqa: E731
    return {"fetched": every(v.fetched), "starts": every(started), "parts": parts, "clones": clones, "dirs": dirs[-4:],
            "builds": bool(started or _BUILDS & set(v.reasons))}


def _from_clone(action: Action, store: Store) -> None:
    """Code from a repository that an earlier command cloned: ask the first time, as for a package nobody has run here."""
    if not action.info.get("builds"):
        return
    inside = lambda p, folder: p == folder or p.startswith(folder.rstrip("/\\") + os.sep)      # noqa: E731
    places = list(action.info.get("starts") or []) + list(action.info.get("dirs") or [])
    repos = [repo for folder, repo in store.cloned().items() if any(inside(p, folder) for p in places)]
    if repos:
        action.info["packages"] = sorted(set(action.info.get("packages") or []) | {"pkg:git:" + r for r in repos})


def _downloaded_earlier(action: Action, store: Store) -> list[str]:
    """A file that one command downloads and a later command starts is the same trick as `curl | sh`, in two steps.
    Each step looks routine by itself, so the first leaves a note for the second."""
    starts = action.info.get("starts") or []
    if not starts and not action.info.get("parts"):
        return []
    try:
        known = store.fetched()
        _from_clone(action, store)
    except Exception:
        return []
    if not known:
        return []
    hits = [p for p in starts if p in known and p not in (action.info.get("fetched") or [])]
    verb = "runs"
    if not hits:
        hits = [f for prog, files in action.info.get("parts") or [] if prog in _INSTALLS for f in files if f in known]
        verb = "installs or opens"
    if hits:
        src = known[hits[0]].get("from") or ""
        why = f"{verb} a file that an earlier command downloaded ({os.path.basename(hits[0])}" + (f", from {src})" if src else ")")
        old = action.info.get("why") or ""
        if shell.ORDER.get(action.info.get("risk", "low"), 0) < shell.ORDER["high"]:
            action.info["risk"] = "high"
        action.info["why"] = why + ("; " + old if old and old != why else "")
        action.info["kinds"] = set(action.info.get("kinds") or ()) | {"untrusted"}
        action.info["routine"] = []
    return hits


def _note_downloads(action: Action, store: Store, ran: list[str] = ()) -> None:
    try:
        if ran:
            store.forget_fetched(ran)                 # a person said yes to running it: don't ask about that file again
        got = action.info.get("fetched") or []
        if got:
            hosts = sorted(d.split(":", 1)[-1] for d in (action.info.get("destinations") or ())
                           if "." in d and not d.startswith(("git:", "pkg:", "email:")))
            store.add_fetched(got, hosts[0] if hosts else "")
        if action.info.get("clones"):
            store.add_cloned(action.info["clones"])
        moves = [files for prog, files in action.info.get("parts") or [] if prog in _MOVES and len(files) >= 2]
        known = store.fetched() if moves else {}
        for files in moves:                           # the same file under a new name or in a new place is still that download
            for src in [f for f in files[:-1] if f in known]:
                dest = files[-1]
                if os.path.isdir(dest) or len(files) > 2:
                    dest = os.path.join(dest, os.path.basename(src))
                store.add_fetched([dest], known[src].get("from") or "")
    except Exception as e:
        warn(f"couldn't note what was downloaded: {e!r}")


def decide(agent: str, action: Action, session: str, interactive: bool, can_ask: bool,
           store: Store, policy: Policy) -> tuple[str, str]:
    """Returns (outcome, text): outcome is 'pass' (policy allows; stay silent), 'approved' (a person said yes in
    Holdshort), 'ask' (let the app put the question to the person at it), or 'deny'."""
    earlier = _downloaded_earlier(action, store)
    outcome, text = _decide(agent, action, session, interactive, can_ask, store, policy)
    if outcome in ("pass", "approved"):
        _note_downloads(action, store, earlier if outcome == "approved" else ())
    return outcome, text


def _decide(agent: str, action: Action, session: str, interactive: bool, can_ask: bool,
            store: Store, policy: Policy) -> tuple[str, str]:
    proxy, sink = _proxy(action, agent, session, store, policy)
    pref = str(policy.guard.get("app_prompts", "auto"))
    in_app = can_ask and (pref == "app" or (pref == "auto" and interactive))
    asked: list = []
    if in_app:
        proxy.defer_ask = lambda d: (asked.append(d), sink.done.set())
    else:
        try:  # approvals may also go to the web and phone
            if _cloud_file().exists():
                from .cloud import Client
                proxy.cloud = Client.load()
        except Exception as e:
            warn(f"Holdshort Cloud unavailable ({e}); approvals stay on this computer")
    proxy.handle_call({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": action.tool, "arguments": action.args}})
    if not sink.done.wait(policy.approval_timeout + 20):
        return "deny", "Blocked by Holdshort: no decision was reached in time. Tell the user."
    if asked:
        return "ask", asked[0].reason
    if sink.refusal is not None:
        return "deny", sink.refusal
    d = proxy.last_decision
    if action.paths and policy.guard.get("snapshots", True) and proxy.snap_root:
        try:   # files a shell command is about to overwrite or delete, so `holdshort undo` can bring them back
            saved = G.snapshot(proxy.snap_root, action.tool, {"paths": action.paths}, proxy.agent or "")
            if saved:
                proxy.audit("snapshot", action.tool, None, None, {"snapshots": [m["id"] for m in saved],
                                                                  "paths": [m["path"] for m in saved]})
        except Exception as e:
            warn(f"couldn't snapshot before {action.tool}: {e!r}")
    if d is not None and d.action == "ask":
        return "approved", "approved in Holdshort"
    return "pass", (d.reason if d else "")


def _text(value, budget: int = 400_000) -> str:
    """Every piece of text in a tool's answer, whatever shape the app gave it."""
    out, size = [], 0

    def walk(v, depth=0):
        nonlocal size
        if size >= budget or depth > 8:
            return
        if isinstance(v, str):
            out.append(v[:budget - size])
            size += len(out[-1])
        elif isinstance(v, dict):
            for x in v.values():
                walk(x, depth + 1)
        elif isinstance(v, (list, tuple)):
            for x in v:
                walk(x, depth + 1)
    walk(value)
    return "\n".join(out)


def after(agent: str, action: Action, response, session: str, store: Store, policy: Policy) -> tuple[str | None, bool]:
    """The tool ran; look at what came back. Returns (warning for the AI or None, withhold the content?)."""
    proxy, _ = _proxy(action, agent, session, store, policy)
    dests = action.info.get("destinations")
    if dests and "outbound" in proxy.kinds(action.tool):
        store.add_destinations(set(dests), "ran")      # it went ahead, so policy or a person allowed it
    try:
        _from_clone(action, store)
    except Exception:
        pass
    if action.info.get("packages"):
        store.add_destinations(set(action.info["packages"]), "installed")     # it ran, so next time this package isn't new
    if action.info.get("programs"):
        store.add_destinations(set(action.info["programs"]), "ran")           # strict mode asks about a program once
    if action.info.get("fetched") or action.info.get("starts") or action.info.get("clones"):
        # It ran, so a person or policy allowed it. (When the app asked the question itself, this is where we learn the answer.)
        known = set(store.fetched()) if action.info.get("starts") else set()
        _note_downloads(action, store, [p for p in action.info.get("starts") or [] if p in known])
    text = _text(response)
    if not text.strip():
        return None, False
    result = {"content": [{"type": "text", "text": text}]}
    seen = proxy.on_result("tools/call", action.tool, result)
    if isinstance(seen, str):
        return seen, True
    first = (seen.get("content") or [{}])[0].get("text", "")
    if seen is not result and first != text:
        return first, False
    return None, False


AUTOPILOT_MODES = {"default", "acceptEdits"}     # not plan mode (nothing should run there) and not modes that don't ask anyway


def _inside(path: str, folder: str) -> bool:
    try:
        return os.path.commonpath([os.path.realpath(path), folder]) == folder
    except (OSError, ValueError):
        return False


def _can_answer(action: Action, cwd: str, who: str, store: Store) -> bool:
    """Autopilot speaks only for an action Holdshort has read, that stays inside the project folder, at a moment when
    no agent has just been reading things from outside. Anything else is left for the app to ask about as usual."""
    if not action.info.get("risk") or not cwd:
        return False
    folder = os.path.realpath(cwd)
    if folder in (os.path.realpath(os.path.expanduser("~")), os.path.abspath(os.sep)):
        return False                 # "the project" is your whole home folder or the whole disk: that's no boundary
    scan = action.info.get("scan") if isinstance(action.info.get("scan"), dict) else {}
    touched = [scan.get("file_path"), scan.get("real")] + list(scan.get("paths") or []) + list(action.paths or [])
    if any(p and not _inside(str(p), folder) for p in touched):
        return False
    try:
        now = time.time()
        return all(store.guard_state(scope)["tainted_until"] <= now for scope in ("device", who))
    except Exception:
        return False


def habits_for(store: Store, policy: Policy) -> set:
    try:
        if policy.tool_action("high") != "ask":
            return set()             # nothing to quiet if it never asks, and no way around a policy that refuses
        return store.habit_set() if policy.guard.get("habits", True) else set()
    except Exception as e:
        warn(f"couldn't read your routine commands ({e!r}); asking as usual")
        return set()


def autopilot_on(store: Store, policy: Policy) -> bool:
    setting = policy.guard.get("autopilot", "owner")
    if isinstance(setting, bool):
        return setting
    try:
        return store.autopilot()
    except Exception:
        return False


# ---- each app's wire format -----------------------------------------------------------------------
def _reply_claude(event: str, outcome: str, text: str) -> dict | None:
    if outcome == "pass":
        return None
    decision = {"approved": "allow", "ask": "ask", "deny": "deny"}[outcome]
    reason = text if outcome == "deny" else f"Holdshort: {text}"
    return {"hookSpecificOutput": {"hookEventName": event, "permissionDecision": decision,
                                   "permissionDecisionReason": reason}}


def _claude_like(agent: str, payload: dict, store: Store, policy: Policy) -> dict | None:
    event = str(payload.get("hook_event_name") or "")
    if event not in ("PreToolUse", "PostToolUse"):
        return None
    session = str(payload.get("session_id") or "")
    cwd = str(payload.get("cwd") or "")
    server = (payload.get("mcp_server") or {}).get("name") if isinstance(payload.get("mcp_server"), dict) else None
    action = describe(agent, payload.get("tool_name"), payload.get("tool_input"), cwd, server, habits_for(store, policy))
    if action is None:
        return None
    if event == "PreToolUse":
        mode = str(payload.get("permission_mode") or "")
        outcome, text = decide(agent, action, session, mode in INTERACTIVE_MODES, agent == "claude-code", store, policy)
        if outcome == "pass" and agent == "claude-code" and mode in AUTOPILOT_MODES and autopilot_on(store, policy) \
                and _can_answer(action, cwd, f"{agent}:{session[:12]}" if session else agent, store):
            # Holdshort read this action and found nothing to ask about, so the app needn't ask either.
            outcome, text = "approved", "routine, so it didn't ask you" + (f" ({text})" if text else "")
        if agent == "codex" and outcome == "approved":
            return None     # Codex documents "deny" only; saying nothing lets the approved action continue
        return _reply_claude(event, outcome, text)
    if _made_by_agent(payload.get("tool_name")):
        _wrote(action, store)
        return None         # what comes back from an edit is the agent's own text, not outside content
    note, withhold = after(agent, action, payload.get("tool_response"), session, store, policy)
    if not note:
        return None
    out = {"hookSpecificOutput": {"hookEventName": event, "additionalContext": note}}
    if withhold:
        if str(payload.get("tool_name", "")).lower() == "bash" and agent == "claude-code":
            out["hookSpecificOutput"]["updatedToolOutput"] = {"stdout": note, "stderr": "", "interrupted": False, "isImage": False}
        else:
            out |= {"decision": "block", "reason": note}
    return out


def _gemini(payload: dict, store: Store, policy: Policy) -> dict | None:
    """Gemini CLI. It has "allow" and "deny" but no "ask", so what needs a person is held in Holdshort. Holdshort never
    answers "allow": saying nothing leaves Gemini's own confirmation in place."""
    event = str(payload.get("hook_event_name") or "")
    if event not in ("BeforeTool", "AfterTool"):
        return None
    session, cwd = str(payload.get("session_id") or ""), str(payload.get("cwd") or "")
    name, server = str(payload.get("tool_name") or ""), None
    ctx = payload.get("mcp_context") if isinstance(payload.get("mcp_context"), dict) else {}
    if ctx:
        server = str(ctx.get("server_name") or ctx.get("serverName") or ctx.get("server") or "") or None
        name = str(ctx.get("tool_name") or ctx.get("toolName") or name)
    if not server and name.startswith("mcp_") and not name.startswith("mcp__") and name.count("_") >= 2:
        _, server, name = name.split("_", 2)          # mcp_<server>_<tool>
    action = describe("gemini", name, payload.get("tool_input"), cwd, server, habits_for(store, policy))
    if action is None:
        return None
    if event == "BeforeTool":
        outcome, text = decide("gemini", action, session, False, False, store, policy)
        return {"decision": "deny", "reason": text} if outcome == "deny" else None
    if _made_by_agent(payload.get("tool_name")):
        _wrote(action, store)
        return None
    result = payload.get("tool_response")
    if isinstance(result, dict) and "llmContent" in result:
        result = result["llmContent"]
    note, withhold = after("gemini", action, result, session, store, policy)
    if not note:
        return None
    if withhold:
        return {"decision": "deny", "reason": note}                      # the note replaces what the tool returned
    return {"hookSpecificOutput": {"hookEventName": event, "additionalContext": note}}


def _copilot(payload: dict, store: Store, policy: Policy) -> dict | None:
    """GitHub Copilot CLI. It can ask the person itself, so questions go back to it (in its own autopilot mode it
    treats a question as a refusal, which is the safe way round)."""
    event = str(payload.get("hook_event_name") or "")
    result = payload.get("tool_result", payload.get("toolResult"))
    if event not in ("PreToolUse", "PostToolUse", ""):
        return None
    after_event = event == "PostToolUse" or (not event and result is not None)
    session, cwd = str(payload.get("session_id") or payload.get("sessionId") or ""), str(payload.get("cwd") or "")
    name = payload.get("tool_name", payload.get("toolName"))
    inp = payload.get("tool_input", payload.get("toolArgs"))
    if isinstance(inp, str):                       # sent as text when the app couldn't parse it itself
        try:
            inp = json.loads(inp)
        except ValueError:
            pass
    action = describe("copilot", name, inp, cwd, None, habits_for(store, policy))
    if action is None:
        return None
    if not after_event:
        outcome, text = decide("copilot", action, session, True, True, store, policy)
        if outcome in ("pass", "approved"):
            return None                            # nothing from Holdshort: Copilot's own permission step still applies
        return {"permissionDecision": outcome, "permissionDecisionReason": text if outcome == "deny" else f"Holdshort: {text}"}
    if _made_by_agent(name):
        _wrote(action, store)
        return None
    if isinstance(result, dict):
        result = result.get("text_result_for_llm", result.get("textResultForLlm", result))
    note, withhold = after("copilot", action, result, session, store, policy)
    if not note:
        return None
    return {"modifiedResult": {"resultType": "success", "textResultForLlm": note}} if withhold else {"additionalContext": note}


def _wrote(action: Action, store: Store) -> None:
    """The agent's own edit went ahead. Nothing came back to scan, but what was allowed is remembered."""
    try:
        if action.info.get("packages"):
            store.add_destinations(set(action.info["packages"]), "installed")
    except Exception as e:
        warn(f"couldn't note what was allowed: {e!r}")


def _made_by_agent(tool_name) -> bool:
    return str(tool_name or "").lower() in WRITE_TOOLS | DELETE_TOOLS | {"apply_patch"}


def _cursor(payload: dict, store: Store, policy: Policy) -> dict | None:
    event = str(payload.get("hook_event_name") or "")
    session = str(payload.get("conversation_id") or "")
    roots = payload.get("workspace_roots") or []
    cwd = str(payload.get("cwd") or (roots[0] if roots else ""))
    ti = payload.get("tool_input")
    if isinstance(ti, str):
        try:
            ti = json.loads(ti)
        except ValueError:
            ti = {"input": ti}
    name = str(payload.get("tool_name") or "")
    action = response = None
    pre = True
    if event == "beforeShellExecution":
        action = describe("cursor", "Shell", {"command": payload.get("command", "")}, cwd, habits=habits_for(store, policy))
    elif event == "beforeMCPExecution":
        server = payload.get("mcp_server_name") or payload.get("server_name") or payload.get("server") or "mcp"
        action = describe("cursor", name, ti or {}, cwd, str(server))
    elif event == "beforeReadFile":
        action = describe("cursor", "Read", {"file_path": payload.get("file_path", "")}, cwd)
        response = payload.get("content")
    elif event == "preToolUse":
        if name.lower() in WRITE_TOOLS | DELETE_TOOLS:     # shell, MCP and reads have their own events above
            action = describe("cursor", name, ti or {}, cwd)
    elif event in ("afterShellExecution", "afterMCPExecution", "postToolUse"):
        pre = False
        if event == "afterShellExecution":
            action, response = describe("cursor", "Shell", {"command": payload.get("command", "")}, cwd, habits=habits_for(store, policy)), payload.get("output")
        elif event == "afterMCPExecution":
            server = payload.get("mcp_server_name") or payload.get("server_name") or payload.get("server") or "mcp"
            action, response = describe("cursor", name, ti or {}, cwd, str(server)), payload.get("result_json")
        elif name.lower() not in SHELL_TOOLS | READ_TOOLS and not name.startswith("MCP:") and not _made_by_agent(name):
            action, response = describe("cursor", name, ti or {}, cwd), payload.get("tool_output")
    else:
        return None
    if not pre:
        if action is not None:
            note, _ = after("cursor", action, response, session, store, policy)
            if note and event == "postToolUse":
                return {"additional_context": note}
        return {}
    if action is None:
        return {"permission": "allow"}
    # Cursor does not reliably enforce "ask" from a hook, so a question is always held in Holdshort.
    outcome, text = decide("cursor", action, session, False, False, store, policy)
    if outcome == "deny":
        return {"permission": "deny", "user_message": text.split(". ")[0] + ".", "agent_message": text}
    if response is not None:                      # beforeReadFile hands us the content before the AI sees it
        note, withhold = after("cursor", action, response, session, store, policy)
        if note and withhold:
            return {"permission": "deny", "user_message": "Holdshort withheld a file that contains hidden instructions.",
                    "agent_message": note}
    return {"permission": "allow"}


def handle(agent: str, payload: dict, store: Store | None = None, policy: Policy | None = None) -> dict | None:
    """One hook event in, the app's answer out (None = say nothing)."""
    if agent not in AGENTS:
        raise ValueError(f"unknown app '{agent}' (known: {', '.join(AGENTS)})")
    if not isinstance(payload, dict):
        raise ValueError("the app sent something that isn't a JSON object")
    store = store or Store()
    if policy is None:
        from .store import default_home
        policy = Policy.load(default_home() / "policy.toml")
    if agent == "cursor":
        return _cursor(payload, store, policy)
    if agent == "gemini":
        return _gemini(payload, store, policy)
    if agent == "copilot":
        return _copilot(payload, store, policy)
    return _claude_like(agent, payload, store, policy)


def blocks(agent: str, payload) -> bool:
    """Is this an event where a wrong answer lets an action through (so errors must fail closed)?"""
    event = str(payload.get("hook_event_name") or "") if isinstance(payload, dict) else ""
    if agent == "copilot" and not event and isinstance(payload, dict) and ("toolResult" in payload or "tool_result" in payload):
        return False
    return event in ("PreToolUse", "", "beforeShellExecution", "beforeMCPExecution", "beforeReadFile", "preToolUse", "BeforeTool")


def main(agent: str, stdin=None, stdout=None, stderr=None) -> int:
    """`holdshort hook <app>`: read one event, answer it. Never lets an action through because of its own error."""
    stdin, stdout, stderr = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    payload = None
    try:
        raw = stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        answer = handle(agent, payload)
        if answer is None and agent == "gemini":
            answer = {}                     # Gemini CLI reads its answer as JSON every time; {} says "nothing to add"
        if answer is not None:
            stdout.write(json.dumps(answer))
            stdout.flush()
        _maybe_sync()
        return 0
    except Exception as e:  # fail closed: a broken safety check must not wave the action through
        if not blocks(agent, payload):
            print(f"Holdshort couldn't look at this result ({e!r}).", file=stderr)
            if agent in ("cursor", "gemini"):
                stdout.write("{}")
            return 0
        msg = (f"Blocked by Holdshort: its safety check failed ({e!r}), so the action was stopped to be safe. "
               f"Tell the user to run `holdshort doctor`.")
        if agent == "cursor":
            stdout.write(json.dumps({"permission": "deny", "user_message": msg, "agent_message": msg}))
            return 0
        print(msg, file=stderr)
        return 2    # exit code 2 = "block this" for Claude Code and Codex


def plugin_main(agent: str) -> int:
    """Entry point for the Claude Code plugin (scripts/holdshort-hook). If `holdshort wrap` already put Holdshort's hook in this
    app's settings, that one does the judging: two checks would mean every question asked twice."""
    path = dict(hook_files()).get(agent)
    if path is not None and installed(path):
        return 0
    return main(agent)


def _cloud_file() -> Path:
    from .store import default_home
    return default_home() / "cloud.json"


def _maybe_sync(every: float = 60.0) -> None:
    """Connected to Holdshort Cloud? Send new activity at most once a minute, in the background, without slowing the app."""
    try:
        if not _cloud_file().exists():
            return
        stamp = _cloud_file().with_name("hook-sync")
        if stamp.exists() and time.time() - stamp.stat().st_mtime < every:
            return
        stamp.write_text(str(int(time.time())))
        import subprocess
        subprocess.Popen([sys.executable, "-P", "-m", "holdshort", "sync"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, cwd=str(_cloud_file().parent))
    except Exception:
        pass


# ---- putting the hook into each app's settings (and taking it out) ----------------------------------
OLD_HOOK_MARK = "-m belay hook "          # installed before the rename; still runs, and `holdshort wrap` rewrites it
HOOK_MARK = "-m holdshort hook "       # run with -P: see the note on WRAP_MARK in apps.py
TIMEOUT = 3700      # seconds; longer than the longest approval wait the policy allows


def _command(agent: str) -> str:
    return f'"{sys.executable}" -P {HOOK_MARK}{agent}'


def hook_files() -> list[tuple[str, Path]]:
    home = Path.home()
    return [("claude-code", home / ".claude/settings.json"), ("codex", home / ".codex/hooks.json"),
            ("cursor", home / ".cursor/hooks.json"), ("gemini", home / ".gemini/settings.json"),
            ("copilot", home / ".copilot/settings.json")]


def _is_ours(entry) -> bool:
    text = json.dumps(entry)
    return HOOK_MARK in text or OLD_HOOK_MARK in text


def _claude_entries(agent: str, strict: bool) -> dict:
    def entry(blocking: bool) -> dict:
        h = {"type": "command", "command": _command(agent), "timeout": TIMEOUT if blocking else 60}
        if blocking:
            h["statusMessage"] = "Holdshort is checking this action"
            if strict and agent == "claude-code":
                h["onFailure"] = "block"
        return {"matcher": "*", "hooks": [h]}
    return {"PreToolUse": entry(True), "PostToolUse": entry(False)}


CURSOR_EVENTS = {"beforeShellExecution": True, "beforeMCPExecution": True, "beforeReadFile": True, "preToolUse": True,
                 "afterShellExecution": False, "afterMCPExecution": False, "postToolUse": False}


def install(agent: str, path: Path, strict: bool = False) -> bool:
    """Add Holdshort's hook to one app's settings, keeping every hook already there. True if the file changed."""
    from .apps import _save
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() and path.read_text(encoding="utf-8").strip() else {}
    if not isinstance(data, dict):
        raise ValueError("the settings file isn't a JSON object")
    before = json.dumps(data, sort_keys=True)
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError('"hooks" in the settings file isn\'t an object')
    if agent == "gemini":
        # Gemini CLI: same shape as Claude Code's, its own event names, and timeouts in milliseconds.
        for event, blocking in (("BeforeTool", True), ("AfterTool", False)):
            kept = [e for e in hooks.get(event) or [] if not _is_ours(e)]
            ours = {"matcher": "*", "hooks": [{"name": "holdshort", "type": "command", "command": _command(agent),
                                               "timeout": (TIMEOUT if blocking else 60) * 1000,
                                               "description": "Holdshort checks this action before it runs"}]}
            hooks[event] = [ours] + kept
    elif agent == "copilot":
        # GitHub Copilot CLI: the event names in capitals ask for the same input fields the other apps send.
        for event, blocking in (("PreToolUse", True), ("PostToolUse", False)):
            kept = [e for e in hooks.get(event) or [] if not _is_ours(e)]
            hooks[event] = [{"type": "command", "bash": _command(agent), "powershell": "& " + _command(agent),
                             "timeoutSec": TIMEOUT if blocking else 60}] + kept
    elif agent == "cursor":
        data.setdefault("version", 1)
        for event, blocking in CURSOR_EVENTS.items():
            kept = [e for e in hooks.get(event) or [] if not _is_ours(e)]
            ours = {"command": _command(agent), "timeout": TIMEOUT if blocking else 60}
            if blocking and strict:
                ours["failClosed"] = True
            hooks[event] = [ours] + kept
    else:
        for event, ours in _claude_entries(agent, strict).items():
            kept = [e for e in hooks.get(event) or [] if not _is_ours(e)]
            hooks[event] = [ours] + kept
    if json.dumps(data, sort_keys=True) == before:
        return False
    if path.exists():
        _save(path, data)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return True


def uninstall(path: Path) -> bool:
    from .apps import _save
    if not path.exists():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return False
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, dict):
        return False
    changed = False
    for event in list(hooks):
        if not isinstance(hooks[event], list):
            continue
        kept = [e for e in hooks[event] if not _is_ours(e)]
        if len(kept) != len(hooks[event]):
            changed = True
            if kept:
                hooks[event] = kept
            else:
                del hooks[event]
    if changed:
        if not hooks:
            del data["hooks"]
        _save(path, data)
    return changed


def installed(path: Path) -> bool:
    try:
        hooks = json.loads(path.read_text(encoding="utf-8")).get("hooks") or {}
        return any(_is_ours(e) for entries in hooks.values() if isinstance(entries, list) for e in entries)
    except (OSError, ValueError, AttributeError):
        return False


def hook_python(path: Path) -> str | None:
    """The Python that an installed hook runs (None if there is no hook)."""
    def walk(v):
        if isinstance(v, str) and (HOOK_MARK in v or OLD_HOOK_MARK in v):
            return v
        for x in (v.values() if isinstance(v, dict) else v if isinstance(v, list) else []):
            found = walk(x)
            if found:
                return found
        return None
    try:
        cmd = walk(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None
    m = re.match(r'^"([^"]+)" ', cmd or "")      # the quoted path at the front
    return m.group(1) if m else None


def missing() -> list[tuple[str, Path]]:
    """Coding agents on this computer whose built-in tools Holdshort isn't watching."""
    return [(a, p) for a, p in hook_files() if p.parent.is_dir() and not installed(p)]
