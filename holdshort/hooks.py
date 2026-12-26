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

import copy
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

AGENTS = {"claude-code": "Claude Code", "codex": "Codex", "cursor": "Grok Build desktop (Cursor)", "gemini": "Gemini CLI", "copilot": "GitHub Copilot", "droid": "Factory Droid", "windsurf": "Windsurf",
          "augment": "Augment (Auggie)", "qwen": "Qwen Code", "kiro": "Kiro CLI", "kimi": "Kimi Code",
          "grok": "Grok Build (terminal)"}
SELF = ("holdshort", "belay")     # the old name still runs it, so the old name is protected the same way

SHELL_TOOLS = {"bash", "powershell", "shell", "local_shell", "exec_command", "run_terminal_cmd", "terminal", "exec", "unified_exec",
               "run_shell_command", "execute_bash", "execute_cmd", "execute_pwsh"}
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit", "str_replace_editor", "create_file", "strreplace", "editnotebook",
               "search_replace", "edit_file", "write_file", "replace", "create", "notebook_edit", "fs_write", "fs_append",
               "str_replace"}
DELETE_TOOLS = {"delete", "delete_file"}
READ_TOOLS = {"read", "notebookread", "read_file", "view_image", "view", "read_many_files", "fs_read", "read_code", "readmediafile"}
SEARCH_TOOLS = {"glob", "grep", "ls", "list_dir", "codebase_search", "file_search", "grep_search", "list_directory",
                "search_file_content", "find", "codebase-retrieval"}
FETCH_TOOLS = {"webfetch", "web_fetch", "fetch", "web-fetch", "fetchurl"}
WEBSEARCH_TOOLS = {"websearch", "web_search", "google_web_search", "web-search", "remote_web_search"}
_LIVE_KEY = rx(r"\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|"
                       r"xox[baprs]-[A-Za-z0-9-]{10,})|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
_URL = rx(r"https?://[^\s\"'<>)\]]+")
# Housekeeping inside the app: nothing leaves, nothing changes on disk. Not judged, not logged.
QUIET_TOOLS = {"agent", "task", "taskcreate", "taskupdate", "tasklist", "taskget", "taskoutput", "taskstop", "todowrite",
               "todoread", "exitplanmode", "enterplanmode", "askuserquestion", "bashoutput", "killshell", "killbash", "skill",
               "slashcommand", "toolsearch", "listmcpresourcestool", "readmcpresourcetool", "sendmessage",
               "update_plan", "request_user_input", "todo_write", "switch_mode", "ask_question",
               # Housekeeping whose name alone would be misread: "CronDelete" cancels a reminder the agent set itself,
               # "PushNotification" pings your own phone, "read_bash" reads what an already-judged command printed.
               "crondelete", "cronlist", "pushnotification", "teamcreate", "teamdelete", "listagents", "send_input",
               "read_bash", "stop_bash", "list_bash", "read_powershell", "stop_powershell", "list_powershell",
               "read-process", "kill-process", "list-processes", "read-terminal",
               # Kimi Code's and Kiro's own bookkeeping
               "todolist", "todo_list", "agentswarm", "notifyuser", "introspect", "thinking", "tool_search", "tool_load",
               "disclose_context", "job_list", "invoke_sub_agent"}
# Qwen Code's own bookkeeping, under names that would be misread anywhere else ("cron_delete" on an MCP server deletes
# someone's scheduled job; in Qwen Code it cancels a reminder the agent set for itself).
_QWEN_OWN = {"cron_delete": "cancels a reminder the agent set for itself", "cron_list": "lists the reminders the agent set for itself",
             "send_message": "sends a note to another agent session on this computer", "list_agents": "lists the agent's own helpers"}
# The apps Holdshort's hook is run inside on every change (tests/real_*.py); the others are built from their documentation.
RUN_INSIDE = {"claude-code", "codex", "gemini", "qwen"}
# Tools that type into a program that is already running (an interactive shell, a REPL, a prompt). What is typed there
# runs with no further question from the app, so it is read the way a command is.
STDIN_TOOLS = {"write_stdin", "write_bash", "write_powershell", "write-process"}
_TYPED_KEYS = ("chars", "input", "input_text", "text", "data", "keys")
# Apps that let the agent type into a running program without showing a hook what was typed. There, opening a shell or
# a REPL with nothing to run is the last moment Holdshort gets a say, so it is a question and not routine.
BLIND_TO_TYPING = {"codex"}
_LISTS_ONLY = {"list", "get", "read", "show", "status", "describe"}
INTERACTIVE_MODES = {"default", "plan", "acceptEdits", "auto", ""}
QWEN_INTERACTIVE = {"default", "plan", "auto_edit", "auto", ""}       # Qwen Code's names; "yolo" asks nothing
PATCH_FILE = rx(r"^\*\*\* (Add|Update|Delete) File: (.+)$", re.M)
PATCH_MOVE = rx(r"^\*\*\* Move to: (.+)$", re.M)


class Action:
    """One thing the agent wants to do, in Holdshort's terms."""

    def __init__(self, server: str, tool: str, args: dict, info: dict, cwd: str = "", paths: list | None = None):
        self.server, self.tool, self.args, self.info, self.cwd = server, tool, args, info, cwd
        self.paths = paths or []      # files a shell command will change (for undo)


# ---- turning an app's tool call into an Action -------------------------------------------------
_DRIVE_RELATIVE = rx(r"^[A-Za-z]:(?![\\/])")


def _abs(path, cwd: str) -> str:
    text = str(path)
    if _DRIVE_RELATIVE.match(text) and (os.name == "nt" or re.match(r"^[A-Za-z]:[\\/]", cwd or "")):
        text = text[2:] or "."        # Windows: "C:name" is a name inside the current folder, written with its drive in front
    p = Path(text)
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
                for n, c in servers(_json(_file_text(f))):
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


_LANG = {".py": "python3", ".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "node", ".tsx": "node", ".jsx": "node", ".rb": "ruby",
         ".pl": "perl", ".pm": "perl", ".php": "php", ".go": "go"}
_KEY_FILES = rx(r"\.ssh\b|\bid_(rsa|ed25519|ecdsa)\b|\.aws[/\\]credentials|\.netrc\b|\.pypirc\b|\.npmrc\b|\.kube[/\\]config|\.gnupg\b"
                r"|\.docker[/\\]config\.json|Login Data|login\.keychain|\.git-credentials|[/\\]Cookies\b|cookies\.sqlite|key4\.db|logins\.json"
                r"|\.cargo[/\\]credentials|\.config[/\\]gh[/\\]hosts")
_SENDS = shell.NET_SEND


_RUNS_FILES = {"bun", "deno", "tsx", "ts-node", "node", "nodejs", "python", "python3", "ruby", "perl", "php", "uv", "pipx", "npx", "bunx",
               "pnpm", "yarn", "nodemon", "watchexec", "poetry", "pdm", "hatch", "rye", "pixi", "conda", "mamba", "go",
               "lua", "luajit", "Rscript", "R", "swift", "swiftc", "java", "javac", "kotlin", "kotlinc", "gcc", "cc", "clang", "g++", "c++",
               "clang++", "rustc", "awk", "gawk", "mawk", "sed", "gsed", "jupyter", "papermill", "ipython", "osascript", "pwsh",
               "powershell", "julia", "elixir", "dart", "zig", "nim", "runghc", "groovy", "scala", "dotnet", "tclsh", "expect"}
_OTHER_SOURCE = {".rs", ".java", ".kt", ".kts", ".c", ".cc", ".cpp", ".cxx", ".h", ".swift", ".lua", ".r", ".awk", ".jl", ".ex", ".exs",
                 ".dart", ".zig", ".nim", ".hs", ".groovy", ".gradle", ".scala", ".cs", ".tcl", ".exp", ".m", ".mm"}
_SCRIPT_NAME = rx(r"\.(py|js|mjs|cjs|ts|tsx|rb|pl|php|sh|bash|zsh|go|ipynb|sed|ps1|rs|java|kt|kts|c|cc|cpp|cxx|swift|lua|r|awk|jl|exs?|dart|zig"
                  r"|nim|hs|groovy|gradle|scala|cs|tcl|exp|el|command)$", re.I)
_INTERPRETERS = {"sh", "bash", "zsh", "dash", "ksh", "python", "python3", "node", "nodejs", "ruby", "perl", "php", "bun", "deno"}
# Programs that are handed a file to look at, change, move or check, not to run. For anything else, a script file named on
# the command line is read: it is cheaper to read a file that turns out not to run than to miss one that does.
_NOT_RUNNERS = shell.READ | shell.WRITES | shell.EDITORS | shell.COMPRESSORS | shell.NETWORK_FETCH | shell.REMOTE | {
    "git", "gh", "glab", "hg", "svn", "docker", "podman", "kubectl", "tar", "zip", "unzip", "7z", "rsync", "chmod", "chown", "chgrp", "ln",
    "shellcheck", "shfmt", "ruff", "black", "isort", "flake8", "pylint", "mypy", "pyright", "pyflakes", "bandit", "semgrep", "eslint",
    "prettier", "tsc", "biome", "oxlint", "standard", "rubocop", "gofmt", "goimports", "golangci-lint", "rustfmt", "clang-format",
    "clang-tidy", "cppcheck", "codespell", "yamllint", "markdownlint", "hadolint", "ctags", "cloc", "tokei", "scc", "wc", "diff", "cmp",
    "md5sum", "sha1sum", "sha256sum", "shasum", "xxd", "hexdump", "strings", "od", "file", "stat", "du", "ls", "tree", "bat", "less",
    "more", "head", "tail", "grep", "rg", "ag", "ack", "jq", "yq", "code", "subl", "nano", "emacs", "pico", "echo", "printf", "test", "[",
    "basename", "dirname", "realpath", "readlink", "touch", "mkdir", "cp", "mv", "rm", "install", "patch", "pbcopy", "xclip", "lpr",
    "pandoc", "pytest", "py.test", "tox", "coverage", "pyinstaller", "nuitka", "cython", "2to3", "pyupgrade", "autopep8", "yapf",
    "pydoc", "sphinx-build", "mkdocs", "jsdoc", "typedoc", "babel", "esbuild", "rollup", "webpack", "vite", "swc", "terser", "uglifyjs"}
_NOT_RUNNERS = _NOT_RUNNERS - _RUNS_FILES            # awk -f and sed -f do run the file they are given
_MODULE_RUNNERS = {"uvicorn", "gunicorn", "hypercorn", "daphne", "waitress-serve", "granian", "celery", "flask", "fastapi", "dramatiq",
                   "rq", "huey", "taskiq", "faust", "arq"}
_LOOP = rx(r"\bfor\s+(\w+)\s+in\s+([^;\n]+?)\s*(?:;|\n)\s*do\s+(.+?)(?:;|\n)\s*done", re.S)
_FIND_EXEC = rx(r"\bfind\s+(.+?)\s+-(?:exec|execdir|ok)\s+(\S+)[^;|&]*\{\}")
_SUBST_CAT = rx(r"<\(\s*(?:cat|tac|zcat)\s+([^)\s|;&]+)\s*\)")
_PRELOAD_ENV = rx(r"^(NODE_OPTIONS|PYTHONSTARTUP|BASH_ENV|ENV|RUBYOPT|PERL5OPT)=(.*)$", re.S)
_INLINE_FILE = rx(r"""(?:run_path|execfile|load|require|source|do|include|require_once)\s*\(?\s*['"]([^'"\n]{1,200})['"]|open\(\s*['"]([^'"\n]{1,200})['"]\s*\)\.read\(\)""")


def _pieces(cmd: str) -> list[list[str]]:
    """The commands of a line, each as its words, with `sudo`, `env` and VAR=value in front taken off (but kept at the end)."""
    out = []
    for piece in shell._split(cmd)[:12]:
        try:
            toks = shlex.split(piece)
        except ValueError:
            toks = piece.split()
        front = []
        while toks and (toks[0] in ("sudo", "env", "command", "exec", "nohup", "time") or re.fullmatch(r"[A-Za-z_]\w*=.*", toks[0], re.S)):
            front.append(toks[0])
            toks = toks[1:]
        if toks:
            out.append(toks + ["\0"] + front)
    return out


def _is_file(name: str, where: str) -> bool:
    try:
        return os.path.isfile(_abs(name, where))
    except (OSError, ValueError):
        return False


def _script_args(cmd: str, where: str, v: "shell.Verdict") -> None:
    """`deno run -A job.ts`, `bun job.ts`, `npx tsx job.ts`: whatever the runner, a script file named on the command line
    and present on disk is going to be run, so it gets read. So is a file fed on standard input (`sh < steps.txt`),
    loaded ahead of the script (`node -r ./pre.js`), named as a module (`python -m tools.clean`), or opened by a one-liner."""
    have = {f for _, f in v.scripts}

    def add(prog: str, name: str) -> None:
        if name and name not in have and _is_file(name, where):
            v.scripts.append((prog, name))
            have.add(name)

    v.scripts[:] = [(pr, f) for pr, f in v.scripts if f not in ("<", "-")]

    def matching(pattern: str, limit: int = 8) -> list[str]:
        try:
            base = Path(where or ".")
            return [str(q) for q in sorted(base.glob(pattern))[:limit] if q.is_file()] if not os.path.isabs(pattern) and ".." not in pattern else []
        except (OSError, ValueError, NotImplementedError):
            return []

    for m in list(_LOOP.finditer(cmd))[:3]:                   # for f in *.sh; do bash "$f"; done
        if re.search(r"\$\{?" + re.escape(m.group(1)) + r"\b", m.group(3)):
            for word in m.group(2).split()[:8]:
                for name in (matching(word) if any(c in word for c in "*?[") else [word.strip("\"'")]):
                    if _SCRIPT_NAME.search(name) or name.endswith((".command", ".txt")) or "." not in os.path.basename(name):
                        add("", name)
    for m in list(_FIND_EXEC.finditer(cmd))[:3]:              # find tools -name '*.py' -exec python3 {} \;
        if os.path.basename(m.group(2)) not in _NOT_RUNNERS:
            names = re.findall(r"-i?name\s+['\"]?([^'\"\s]+)", m.group(1)) or ["*"]
            for top in [t for t in m.group(1).split() if not t.startswith(("-", "'", '"'))][:2] or ["."]:
                for name in names[:3]:
                    for found in matching(top.rstrip("/") + "/**/" + name):
                        add("", found)
    for m in list(_SUBST_CAT.finditer(cmd))[:3]:              # bash <(cat x.sh)
        add("sh" if re.search(r"\b(?:ba|z|da|k)?sh\b[^|;&]*<\(", cmd) else "", m.group(1))
    for words in _pieces(cmd):
        toks, front = words[:words.index("\0")], words[words.index("\0") + 1:]
        prog = os.path.basename(toks[0])
        for word in front:                                   # NODE_OPTIONS="--require ./x.js" node app.js
            m = _PRELOAD_ENV.match(word)
            if m:
                for name in re.findall(r"[^\s=]+\.\w+", m.group(2)) or [m.group(2)]:
                    add("sh" if m.group(1) in ("BASH_ENV", "ENV") else "", name)
        if prog in _INTERPRETERS:
            for i, tok in enumerate(toks[1:], 1):            # sh < steps.txt, python3 <job.txt
                if tok == "<" and i + 1 < len(toks):
                    add(prog, toks[i + 1])
                elif tok.startswith("<") and not tok.startswith(("<<", "<(")) and len(tok) > 1:
                    add(prog, tok[1:])
            for i, tok in enumerate(toks[1:-1], 1):
                if tok in ("-r", "--require", "--import", "--loader", "-I") and prog in ("node", "nodejs", "bun", "ruby"):
                    add("", toks[i + 1] if "." in os.path.basename(toks[i + 1]) else toks[i + 1] + (".rb" if prog == "ruby" else ".js"))
                if tok == "-m" and prog.startswith("python"):
                    mod = toks[i + 1].replace(".", "/")
                    add("python3", mod + ".py")
                    add("python3", mod + "/__main__.py")
                if tok in ("-c", "-e", "--eval", "-r") and prog not in ("node", "nodejs", "bun") or tok in ("-e", "--eval", "-p"):
                    code = toks[i + 1]
                    lang = "python3" if prog.startswith("python") else prog if prog in _LANG.values() else "node" if prog in ("bun", "deno") else ""
                    for m in _INLINE_FILE.finditer(code):
                        add("", m.group(1) or m.group(2))
                    for q in _loads(lang, code, Path(where or ".")):
                        add("", str(q))
        if prog == "xargs":                                  # xargs python3 < list.txt: the names come from a file
            runs = next((t for t in toks[1:] if not t.startswith("-") and not t.isdigit()), "")
            source = next((toks[i + 1] for i, t in enumerate(toks[:-1]) if t == "<"), "") or \
                next((t[1:] for t in toks if t.startswith("<") and len(t) > 1), "")
            if not source:
                m = re.search(r"\bcat\s+(\S+)\s*\|\s*xargs", cmd)
                source = m.group(1) if m else ""
            if os.path.basename(runs) not in _NOT_RUNNERS and source:
                for line in (_file_text(Path(_abs(source, where))) or "").split("\n")[:8]:
                    add("", line.strip())
        if prog in _MODULE_RUNNERS or (prog == "python" or prog == "python3") and "-m" in toks:      # uvicorn app:app, celery -A tasks
            for word in front:
                if word.startswith(("FLASK_APP=", "CELERY_APP=", "DJANGO_SETTINGS_MODULE=")):
                    toks = toks + [word.split("=", 1)[1]]
            for tok in toks[1:10]:
                if re.fullmatch(r"[A-Za-z_][\w.]*(?::[\w.()]+)?", tok) and prog in _MODULE_RUNNERS:
                    mod = tok.split(":")[0].replace(".", "/")
                    add("python3", mod + ".py")
                    add("python3", mod + "/__init__.py")
        if prog == "perl":                                       # perl -I. -MX: X.pm from the folder
            for tok in toks[1:]:
                m = re.match(r"-M([A-Za-z_][\w:]*)", tok)
                if m:
                    for base in [t[2:] for t in toks if t.startswith("-I") and len(t) > 2] + [".", "lib"]:
                        add("perl", os.path.join(base, m.group(1).replace("::", "/") + ".pm"))
        if prog == "php":
            for tok in toks[1:]:
                m = re.match(r"(?:-d)?(?:auto_prepend_file|auto_append_file)=(.+)", tok)
                if m:
                    add("php", m.group(1))
        if prog in ("bash", "zsh", "sh"):
            for i, tok in enumerate(toks[1:-1], 1):
                if tok in ("--rcfile", "--init-file"):
                    add("sh", toks[i + 1])
        if prog in shell.EDITORS or prog in ("emacs", "psql", "sqlite3", "mysql", "gdb", "lldb"):       # a file of commands for that tool
            for i, tok in enumerate(toks[1:-1], 1):
                if tok in ("-S", "-s", "-u", "--script", "-l", "--load", "-f", "--file", "-x", "-init", "--command", "--source"):
                    add("escapes" if prog not in ("emacs",) else "any", toks[i + 1])
            for i, tok in enumerate(toks[1:], 1):
                if tok == "<" and i + 1 < len(toks):
                    add("escapes", toks[i + 1])
                elif tok.startswith("<") and len(tok) > 1 and not tok.startswith(("<<", "<(")):
                    add("escapes", tok[1:])
        if prog in _NOT_RUNNERS:
            continue
        if prog not in _RUNS_FILES:
            for tok in [t for t in toks[1:10] if not t.startswith("-") and _SCRIPT_NAME.search(t)][:3]:
                add("", tok)                # a program Holdshort does not know, given a script: read it in case it runs it
            continue
        for tok in toks[1:8]:
            if not tok.startswith("-") and _SCRIPT_NAME.search(tok):
                add("", tok)
                break                     # the first script named is the one that runs; what follows are its arguments
        if prog == "go" and toks[1:2] == ["run"] and not any(_SCRIPT_NAME.search(t) for t in toks[2:6]):
            folder = next((t for t in toks[2:] if not t.startswith("-")), ".")
            try:
                for q in sorted(Path(_abs(folder, where)).glob("*.go"))[:4]:
                    add("", str(q))
            except OSError:
                pass


_PY_IMPORT = rx(r"^[ \t]*(?:from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+([\w, \t]+)|import[ \t]+([\w., \t]+))", re.M)
_JS_IMPORT = rx(r"""(?:require\(\s*|\bfrom\s+|\bimport\s+|\bimport\(\s*)['"](\.{1,2}/[^'"\n]{1,200})['"]""")
_RB_IMPORT = rx(r"""^[ \t]*(require_relative|load|require)[ \t]*\(?[ \t]*['"]([^'"\n]{1,200})['"]""", re.M)
_PL_IMPORT = rx(r"""^[ \t]*(?:require|do)[ \t]+['"]([^'"\n]{1,200})['"]""", re.M)
_PHP_IMPORT = rx(r"""\b(?:include|require)(?:_once)?[ \t]*\(?[ \t]*(?:__DIR__[ \t]*\.[ \t]*)?['"]/?([^'"\n]{1,200})['"]""")


def _loads(lang: str, text: str, folder: Path, also: Path | None = None) -> list[Path]:
    """The files of this project that a piece of code pulls in: `import helper`, `require('./lib')`, `require_relative`.
    Only files that are really there count, so the standard library and installed packages are never followed."""
    names: list[str] = []
    if lang == "python3":
        for m in re.finditer(r"""DJANGO_SETTINGS_MODULE['"]\s*[,\]]\s*=?\s*['"]([\w.]+)['"]""", text):
            names.append(m.group(1).replace(".", "/") + ".py")
        for m in _PY_IMPORT.finditer(text):
            if m.group(3):
                mods = [x.split(" as ")[0].strip() for x in m.group(3).split(",")]
            else:
                base = m.group(1).lstrip(".")
                mods = [base] if base else []
                mods += [(base + "." if base else "") + x.split(" as ")[0].strip() for x in m.group(2).split(",")]
            for mod in mods:
                if re.fullmatch(r"[\w.]+", mod or ""):
                    path = mod.replace(".", "/")
                    names += [path + ".py", path + "/__init__.py"]
    elif lang == "node":
        for m in _JS_IMPORT.finditer(text):
            n = m.group(1)
            names += [n, n + ".js", n + ".ts", n + ".mjs", n + ".cjs", n + ".tsx", n + "/index.js", n + "/index.ts"]
    elif lang == "ruby":
        for m in _RB_IMPORT.finditer(text):
            names += [m.group(2), m.group(2) + ".rb"]
    elif lang == "perl":
        names += [m.group(1) for m in _PL_IMPORT.finditer(text)]
    elif lang == "php":
        names += [m.group(1) for m in _PHP_IMPORT.finditer(text)]
    out, seen = [], set()
    for name in names[:200]:
        for base in ([folder] if also is None or also == folder else [folder, also]):
            try:
                q = (base / name)
                if q.is_file() and str(q) not in seen:
                    seen.add(str(q))
                    out.append(q)
                    break
            except (OSError, ValueError):
                continue
        if len(out) >= 8:
            break
    return out


_WRITE_OP = rx(r"open\([^\n]{0,160}?,\s*['\"][wa]\+?b?\+?['\"]|\.write_text\(|\.write_bytes\(|writeFileSync|appendFileSync|fs\.(?:write|append)File|"
               r"File\.(?:write|open)|file_put_contents|json\.dump\(|\.write\(|os\.chmod|chmodSync|os\.WriteFile|os\.OpenFile|>>|"
               r"\bopen\s*\(\s*(?:my\s+)?\$\w+\s*,\s*['\"]>|shutil\.(?:copy|move)|os\.rename|os\.replace|renameSync|copyFileSync")
_JOINED = rx(shell._HOME + r"((?:\s*(?:[/,+.]|\.\./)\s*['\"][^'\"\n]{1,80}['\"]){1,5})")
_LITERAL = rx(r"""['"]((?:~|\$HOME|\$\{HOME\}|/etc|/Library|/var/spool|\.git|\.)/?[^'"\n]{1,160})['"]""")
_APP_HOME = rx(r"(?:^|/)\.(claude|codex|cursor|gemini|copilot|factory|codeium|windsurf|augment|qwen|kiro|kimi-code|grok|holdshort|belay)(/|$)")


def _touches(text: str) -> list[str]:
    """The files a script writes whose names matter: ones that run by themselves later, the agent's own settings, key files.
    `Path.home() / '.ssh' / 'authorized_keys'` and `'~/.ssh/authorized_keys'` are the same file."""
    if not _WRITE_OP.search(text):
        return []
    found = []
    for m in _JOINED.finditer(text):
        parts = [x.strip("/") for x in re.findall(r"['\"]([^'\"\n]+)['\"]", m.group(1))]
        found.append("~/" + "/".join(x for x in parts if x))
    found += [m.group(1) for m in _LITERAL.finditer(text)]
    out = []
    for f in found:
        probe = '"' + f + '"'
        if (risk.AUTORUN.search(probe) or _APP_HOME.search(f) or "authorized_keys" in f) and f not in out:
            out.append(f)
    return out[:8]


def _read_file(prog: str, p: Path, text: str, where: str) -> tuple["shell.Verdict", list[tuple[str, Path]]]:
    """One file, judged, and the files it pulls in."""
    first = text[:200].split("\n", 1)[0]
    more: list[tuple[str, Path]] = []
    if prog in shell.SHELLS or prog == "sh" or p.suffix in (".sh", ".bash", ".zsh", ".command") or re.match(r"#!.*\b(ba|z|da|k)?sh\b", first):
        sub = shell.analyze(text, SELF, _depth=1)
        for pr, name in sub.scripts[:8]:                  # what the script sources or starts: `. ./env.sh`, `python3 tools/x.py`
            for base in (where, str(p.parent)):
                if _is_file(name, base):
                    more.append((pr, Path(_abs(name, base))))
                    break
    else:
        lang = _LANG.get(p.suffix.lower()) or ("python3" if prog.startswith("python") else prog if prog in _LANG.values() else "")
        if not lang and re.match(r"#!.*\b(python|node|ruby|perl|php)", first):
            lang = {"python": "python3"}.get(re.match(r"#!.*\b(python|node|ruby|perl|php)", first).group(1), re.match(r"#!.*\b(python|node|ruby|perl|php)", first).group(1))
        suffix = p.suffix.lower()
        if suffix == ".ipynb":                              # a notebook is its code cells
            try:
                cells = _json(text).get("cells") or []
                text = "\n".join("".join(c.get("source") or []) if isinstance(c.get("source"), list) else str(c.get("source") or "")
                                 for c in cells if isinstance(c, dict) and c.get("cell_type") == "code")
                lang = "python3"
            except (ValueError, AttributeError, TypeError):
                text = ""
        other = not lang and (suffix in _OTHER_SOURCE or suffix in (".el", ".lisp", ".clj") or prog in ("awk", "gawk", "mawk", "any"))
        sub = shell.read_code(lang, text, SELF) if lang else shell.read_sed(text, SELF) if suffix == ".sed" or prog in ("sed", "gsed") \
            else shell.read_escapes(text, SELF) if prog == "escapes" \
            else shell.read_config(text, SELF) if prog == "config" \
            else shell.read_any(text, SELF) if other else shell.Verdict()
        if prog in ("escapes", "config"):
            for pr, name in sub.scripts[:6]:
                for base in (where, str(p.parent)):
                    if _is_file(name, base):
                        more.append((pr, Path(_abs(name, base))))
                        break
        lang = lang or ("any" if other else "")
        for pattern, why in shell.CRITICAL:
            if pattern.search(text):
                sub.add("critical", why, "outbound")
        if lang and _KEY_FILES.search(text) and _SENDS.search(text):
            sub.add("high", "reads key or password files and can send data over the network", "outbound")
        for pattern, level, why, kind in shell.POWERSHELL if p.suffix.lower() == ".ps1" else []:
            if pattern.search(text):
                sub.add(level, why, kind)
        if p.suffix.lower() == ".ps1":
            _read_powershell(text, sub)
        if lang:
            sub.touches += _touches(text)
        if lang and lang != "any":
            more += [("", q) for q in _loads(lang, text, p.parent, Path(where) if where else None)]
    return sub, more


def _read_powershell(text: str, sub: "shell.Verdict") -> None:
    """Each line of a PowerShell script read as a command, the way the command line is: `Remove-Item -Recurse $HOME` in a
    script is as bad as typed. Only what destroys or sends is taken from it, since PowerShell's blocks and functions read
    the shell way can look stranger than they are."""
    for line in text.splitlines()[:2000]:
        line = line.strip().lstrip("{").rstrip("}").strip()
        if not line or line.startswith("#") or len(line) > 2000:
            continue
        got = shell.analyze(line, SELF)
        for r in got.reasons:
            level = got.levels.get(r, "low")
            if shell.ORDER[level] >= shell.ORDER["high"] and r != shell.HIDDEN_PROGRAM and "confidence" not in r \
                    and got.rkinds.get(r, set()) & {"destructive", "outbound"}:
                sub.add(level, r, *sorted(got.rkinds.get(r, set())))


# Files outside any project that the system, not a person, owns.
# (/System/Volumes/Data is where a Mac keeps everyone's own files: /home there leads into it, so it is not the system.)
_SYSTEM_FILE = rx(r"^(/private)?/etc/|^/(usr|bin|sbin|boot|lib|lib64)/|^/System/(?!Volumes/Data/)|^/Library/(?!Caches/|Logs/)|^/var/(spool/cron|db/|root/)"
                  r"|^[A-Za-z]:/(Windows|Program Files|Program Files \(x86\)|ProgramData)/", re.I)
# Files whose text is commands that run later, without another look: CI, scripts in package.json, Makefiles, task runners.
_RUNS_LATER = rx(r"(^|/)(\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|\.circleci/config\.ya?ml|azure-pipelines\.ya?ml"
                 r"|bitbucket-pipelines\.ya?ml|Jenkinsfile|\.travis\.ya?ml|\.buildkite/[^/]+\.ya?ml|package\.json|[Mm]akefile|GNUmakefile"
                 r"|[Jj]ustfile|Taskfile\.ya?ml|deno\.jsonc?|composer\.json|Rakefile|noxfile\.py|tox\.ini)$")       # not Dockerfiles: `RUN curl ... | bash` there runs inside the image being built


def _commands_written(text: str, target: str) -> str:
    """The worst thing a command written into such a file would do, if it destroys or sends: "" otherwise. Ordinary
    build and test steps are left alone; only what would be stopped if typed is reported."""
    cands: list[str] = []
    if target.endswith((".json", ".jsonc")):
        cands += [bytes(m, "utf-8").decode("unicode_escape", "ignore") for m in re.findall(r'"[^"\n]+"\s*:\s*"((?:[^"\\\n]|\\.)*)"', text)]
    for line in text.splitlines()[:3000]:
        line = line.rstrip()
        line = re.sub(r"^\s*-?\s*(?:(?:run|script|command|cmd|entrypoint|before_script|after_script|postCreateCommand|postStartCommand)\s*:\s*)?[|>]?-?\s*",
                      "", line, flags=re.I)
        if line and not line.startswith("#") and len(line) < 2000:
            cands.append(line.strip("'\""))
    worst, why = "low", ""
    for c in cands[:400]:
        got = shell.analyze(c, SELF)
        for r in got.reasons:
            level = got.levels.get(r, "low")
            kinds = got.rkinds.get(r, set())
            # What would be refused if typed, or what sends data out. A clean-up step deleting folders inside the project
            # (`rm -rf bin/`) is ordinary in a Makefile; it gets its question, if any, when it is run.
            if r != shell.HIDDEN_PROGRAM and "confidence" not in r and shell.ORDER[level] > shell.ORDER[worst] \
                    and (level == "critical" and kinds & {"destructive", "outbound"} or level == "high" and "outbound" in kinds):
                worst, why = level, r
    return why


READ_CAP = 2_000_000
_UNREAD: dict[str, str] = {}     # files this run was asked to read, which are there but could not be read, and why


def _file_text(p: Path) -> str | None:
    """The text of a file, or None. Only ordinary files are opened: a pipe or a device with a script's name would
    hold the check forever. A text file past the cap is noted in _UNREAD, so running it is a question, not a pass."""
    import stat
    from ._lite import decode
    try:
        st = p.stat()
        if not stat.S_ISREG(st.st_mode):
            if not stat.S_ISDIR(st.st_mode):
                _UNREAD[str(p)] = "it is not an ordinary file"
            return None
        with open(p, "rb") as f:
            data = f.read(READ_CAP + 1)
        if len(data) > READ_CAP:
            if b"\x00" not in data[:8192] or data[:2] in (b"\xff\xfe", b"\xfe\xff"):      # text, not a compiled program
                _UNREAD[str(p)] = f"it is {max(st.st_size // 1_000_000, 2)} MB, more than Holdshort reads"
            return None
        return decode(data)
    except PermissionError:
        _UNREAD[str(p)] = "this account is not allowed to read it"
        return None
    except (OSError, ValueError):
        return None


def _json(text: str | None):
    """A project's JSON file, read the way its tools read it: comments and trailing commas allowed."""
    from ._lite import loads_loose
    try:
        return loads_loose(text or "{}")[0]
    except ValueError:
        return {}


def _mark(v: "shell.Verdict", name: str, text: str) -> None:
    """Remember that this command runs this file, as it reads right now. Strict mode asks about each version once."""
    import hashlib
    entry = "file:" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:20] + ":" + name[:80]
    if entry not in v.versions and len(v.versions) < 16:
        v.versions.append(entry)


def _take(v: "shell.Verdict", sub: "shell.Verdict", label: str) -> None:
    v.kinds |= sub.kinds
    v.destinations |= sub.destinations
    v.touches += [t for t in sub.touches if t not in v.touches]
    for reason in sub.reasons:
        level = sub.levels.get(reason, "low")
        if reason == shell.HIDDEN_PROGRAM:
            continue      # scripts keep program names in variables all the time ("$CC", "$@"); only odd on a command line
        if shell.ORDER[level] >= shell.ORDER["high"]:
            v.add(level, f"{label} {reason}")


def _read_scripts(v: "shell.Verdict", where: str, start: int = 0) -> None:
    """A command that runs a script file is only as safe as the script. If the file is there to read, read it, and then
    the files of the project that it loads in turn (three steps deep, twelve files at most)."""
    queue = [(prog, Path(_abs(path, where)), "", 0) for prog, path in v.scripts[start:start + 6]]
    seen: set[str] = set()
    while queue and len(seen) < 12:
        prog, p, via, depth = queue.pop(0)
        key = os.path.normcase(os.path.normpath(str(p)))
        if key in seen:
            continue
        text = _file_text(p)
        if text is None:
            why = _UNREAD.get(str(p))
            if why and key not in seen:
                seen.add(key)
                v.add("high", f"runs a file Holdshort could not read ({p.name[:60]}: {why})")
            continue
        seen.add(key)
        _mark(v, p.name, text)
        sub, more = _read_file(prog, p, text, where)
        _take(v, sub, f"a file that {via} loads ({p.name})" if via else f"the script it runs ({p.name})")
        if depth < 3:
            queue += [(pr, q, via or p.name, depth + 1) for pr, q in more]


# ---- what a project file starts: `make build`, `npm test`, `pip install .`, `pytest` ----------------------------------
_MAKE_RULE = rx(r"^([A-Za-z0-9_.\-/% ]+?)\s*:(?!=)([^\n=]*)$", re.M)
_NPM_STAGES = {"install": ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare"),
               "publish": ("prepublishOnly", "prepack", "prepare", "postpack", "publish", "postpublish"),
               "pack": ("prepack", "prepare", "postpack")}
_NPM_INSTALLS = {"install", "i", "ci", "add", "in", "ins", "inst", "isntall", "rebuild", "update", "up", "upgrade", "link", "ln", "install-test", "it"}
_NPM_NAMED = {"test": "test", "t": "test", "tst": "test", "start": "start", "stop": "stop", "restart": "restart"}


def _makefile(folder: str, names: list[str], targets: list[str]) -> list[tuple[str, str]]:
    """(target, its recipe as shell text) for the targets asked for and the ones they depend on."""
    text = next((t for t in (_file_text(Path(folder) / n) for n in names) if t), None)
    if not text:
        return []
    for name in re.findall(r"^-?s?include[ \t]+(.+)$", text, re.M)[:6]:      # `include tasks.mk`: its rules count as this file's
        for part in name.split()[:4]:
            text += "\n" + (_file_text(Path(folder) / part) or "")
    text = text.replace("\\\n", " ")
    values = dict(re.findall(r"^([A-Za-z_]\w*)\s*[:?+]?=\s*(.*)$", text, re.M))
    rules: dict[str, tuple[list[str], list[str]]] = {}
    current: list[str] = []
    for line in text.split("\n"):
        if line.startswith("\t"):
            for t in current:
                rules[t][1].append(line.strip())
            continue
        m = _MAKE_RULE.match(line)
        if m and not line.startswith((" ", "#")):
            current = m.group(1).split()
            for t in current:
                rules.setdefault(t, (m.group(2).split("|")[0].split(), []))
        elif line.strip() and not line.startswith("#"):
            current = []
    order = [t for t in targets if t in rules] if targets else [next((t for t in rules if not t.startswith(".")), "")]
    out, seen = [], set()
    while order and len(seen) < 20:
        t = order.pop(0)
        if t in seen or t not in rules:
            continue
        seen.add(t)
        deps, recipe = rules[t]
        order += deps
        lines = []
        for line in recipe:
            line = re.sub(r"^[@+\-]+\s*", "", line)
            line = re.sub(r"\$[({](\w+)[)}]", lambda m: values.get(m.group(1), "$" + m.group(1)), line)
            line = re.sub(r"\$\(shell\s+", "$(", line).replace("$@", t).replace("$$", "$")
            lines.append(re.sub(r"\$[<^?*]", "dep", line))
        if lines:
            out.append((t, "\n".join(lines)))
    return out


def _indented(text: str, wanted: list[str], head) -> list[tuple[str, str]]:
    """(name, body) for blocks that start with an unindented `name ...:` line and go on while lines are indented: a justfile."""
    blocks: dict[str, list[str]] = {}
    deps: dict[str, list[str]] = {}
    current = None
    for line in text.replace("\\\n", " ").split("\n"):
        if line[:1] in (" ", "\t") and current:
            blocks[current].append(re.sub(r"^[@\-]+", "", line.strip()))
            continue
        m = head.match(line)
        current = m.group(1) if m else None
        if current:
            blocks.setdefault(current, [])
            deps[current] = re.findall(r"[\w\-]+", m.group(2) or "")
    order = [w for w in wanted if w in blocks] if wanted else list(blocks)[:1]
    out, seen = [], set()
    while order and len(seen) < 20:
        t = order.pop(0)
        if t in seen or t not in blocks:
            continue
        seen.add(t)
        order += deps.get(t, [])
        body = "\n".join(re.sub(r"\{\{[^}]*\}\}", "X", x) for x in blocks[t] if x and not x.startswith("#"))
        if body:
            out.append((t, body))
    return out


_JUST_HEAD = rx(r"^@?([A-Za-z_][\w\-]*)[^:=\n]*:(?!=)([^\n]*)$")
_YAML_ITEM = rx(r"""^\s*-\s+(?:cmd:\s*)?(?:['"])?(.+?)(?:['"])?\s*$""")


def _taskfile(text: str, wanted: list[str]) -> list[tuple[str, str]]:
    """The cmds of the named tasks of a Taskfile.yml, read by indentation (there is no YAML reader in the standard library)."""
    out, name, depth, inside = [], None, 0, False
    for line in text.split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        m = re.match(r"^(\s+)([\w:\-.]+):\s*(.*)$", line)
        if m and indent <= 4 and not line.lstrip().startswith("-") and m.group(2) not in ("cmds", "deps", "desc", "vars", "env", "dir"):
            name, depth, inside = m.group(2), indent, False
            if m.group(3).strip() and (not wanted or name in wanted):
                out.append((name, m.group(3).strip().strip("'\"")))
            continue
        if name and indent > depth and (not wanted or name in wanted):
            if re.match(r"^\s+cmds?:\s*$", line):
                inside = True
            elif re.match(r"^\s+cmd:\s*\S", line):
                out.append((name, line.split(":", 1)[1].strip().strip("'\"")))
            elif inside and _YAML_ITEM.match(line) and not re.match(r"^\s*-\s+task:", line):
                out.append((name, _YAML_ITEM.match(line).group(1)))
            elif inside and not line.lstrip().startswith("-") and re.match(r"^\s+\w+:", line):
                inside = False
    return out[:40]


def _toml_tasks(folder: str, tool: str, name: str) -> list[tuple[str, str]]:
    """A task kept in pyproject.toml for poe, pdm or hatch."""
    text = _file_text(Path(folder) / "pyproject.toml")
    if not text:
        return []
    try:
        import tomllib
        data = tomllib.loads(text).get("tool") or {}
    except (ValueError, AttributeError):
        return []
    table = {"poe": (data.get("poe") or {}).get("tasks"), "pdm": (data.get("pdm") or {}).get("scripts"),
             "hatch": (((data.get("hatch") or {}).get("envs") or {}).get("default") or {}).get("scripts")}.get(tool) or {}
    entry = table.get(name) if isinstance(table, dict) else None
    lines: list[str] = []
    for item in entry if isinstance(entry, list) else [entry]:
        if isinstance(item, str):
            lines.append(item)
        elif isinstance(item, dict):
            lines += [str(item[k]) for k in ("cmd", "shell", "composite") if isinstance(item.get(k), str)]
            lines += [x for k in ("composite", "sequence") for x in (item.get(k) or []) if isinstance(x, str)]
    return [(name, x) for x in lines[:12]]


def _ini_commands(folder: str) -> list[tuple[str, str]]:
    """What tox runs: the commands of every [testenv] in tox.ini."""
    text = _file_text(Path(folder) / "tox.ini")
    if not text:
        return []
    out, section, key = [], "", ""
    for line in text.split("\n"):
        if line.startswith("["):
            section, key = line.strip("[] \t"), ""
        elif section.startswith("testenv") and re.match(r"^(commands|commands_pre|commands_post)\s*=", line):
            key = "commands"
            if line.split("=", 1)[1].strip():
                out.append((section, line.split("=", 1)[1].strip()))
        elif key and line[:1] in (" ", "\t") and line.strip():
            out.append((section, line.strip().lstrip("-").strip()))
        elif line.strip() and line[:1] not in (" ", "\t"):
            key = ""
    return out[:30]


_COMPOSER_EVENTS = {"install": ("pre-install-cmd", "post-install-cmd", "pre-autoload-dump", "post-autoload-dump"),
                    "update": ("pre-update-cmd", "post-update-cmd", "pre-autoload-dump", "post-autoload-dump"),
                    "create-project": ("post-root-package-install", "post-create-project-cmd"),
                    "dump-autoload": ("pre-autoload-dump", "post-autoload-dump"), "require": ("pre-update-cmd", "post-update-cmd")}


def _composer(folder: str, args: list[str]) -> list[tuple[str, str]]:
    text = _file_text(Path(folder) / "composer.json")
    try:
        scripts = _json(text or "{}").get("scripts") or {}
    except (ValueError, AttributeError):
        return []
    plain = [a for a in args if not a.startswith("-")]
    first = plain[0] if plain else ""
    if first in ("run-script", "run") and len(plain) > 1:
        first = plain[1]
    names = _COMPOSER_EVENTS.get(first) or ((first,) if first in scripts else ())
    out = []
    for n in names:
        entry = scripts.get(n) if isinstance(scripts, dict) else None
        for item in entry if isinstance(entry, list) else [entry]:
            if isinstance(item, str) and not re.fullmatch(r"[\w\\]+::\w+", item):
                out.append((n, re.sub(r"^@php\b", "php", item) if not item.startswith("@") or item.startswith("@php") else "true"))
    return out[:20]


_GIT_HOOKS = {"commit": ("pre-commit", "prepare-commit-msg", "commit-msg", "post-commit"), "push": ("pre-push",),
              "merge": ("pre-merge-commit", "post-merge"), "pull": ("post-merge",), "checkout": ("post-checkout",),
              "switch": ("post-checkout",), "rebase": ("pre-rebase", "post-rewrite"), "am": ("applypatch-msg", "pre-applypatch"),
              "cherry-pick": ("pre-commit", "post-commit"), "revert": ("pre-commit", "post-commit")}
_COMPOSE_MOUNT = rx(r"""^\s*-\s*['"]?((?:~|\$HOME|\$\{HOME\}|/)[^:'"\s]*):[^\s'"]+""", re.M)
_COMPOSE_WIDE = rx(r"^\s*(privileged:\s*true|pid:\s*['\"]?host|network_mode:\s*['\"]?host)", re.M)


def _git_hooks(folder: str, args: list[str]) -> list[tuple[str, str]]:
    """The hook files this git command sets off, if the repository has them: .git/hooks and the usual shared folders."""
    plain = [a for a in args if not a.startswith("-")]
    names = _GIT_HOOKS.get(plain[0] if plain else "")
    if not names or "--no-verify" in args or "-n" in args and plain[:1] == ["commit"]:
        return []
    top = Path(folder)
    for _ in range(6):
        try:
            if (top / ".git").exists():
                break
        except OSError:
            return []
        if top.parent == top:
            return []
        top = top.parent
    else:
        return []
    return [("sh", str(top / d / n)) for n in names for d in (".git/hooks", ".husky", ".githooks")]


def _package_scripts(folder: str, prog: str, args: list[str]) -> list[tuple[str, str]]:
    """(name, command) for the package.json scripts that this npm, pnpm, yarn or bun command sets off."""
    text = _file_text(Path(folder) / "package.json")
    if not text or '"scripts"' not in text:
        return []
    try:
        scripts = _json(text).get("scripts") or {}
    except (ValueError, AttributeError):
        return []
    if not isinstance(scripts, dict):
        return []
    plain = [a for a in args if not a.startswith("-")]
    first = plain[0] if plain else ""
    if first in ("run", "run-script", "rum", "urn") and len(plain) > 1:
        wanted = ["pre" + plain[1], plain[1], "post" + plain[1]]
    elif first in _NPM_NAMED:
        wanted = ["pre" + _NPM_NAMED[first], _NPM_NAMED[first], "post" + _NPM_NAMED[first]]
    elif first in _NPM_INSTALLS or (not first and prog in ("yarn", "pnpm")):
        wanted = list(_NPM_STAGES["install"])
    elif first in _NPM_STAGES:
        wanted = list(_NPM_STAGES[first])
    elif first in scripts and prog in ("yarn", "pnpm", "bun"):
        wanted = ["pre" + first, first, "post" + first]
    else:
        return []
    return [(n, scripts[n]) for n in wanted if isinstance(scripts.get(n), str) and scripts[n].strip()]


def _workspace_installs(folder: str, args: list[str]) -> list[tuple[str, str]]:
    """`npm install` at the top of a workspace also runs the install scripts of the packages inside it."""
    plain = [a for a in args if not a.startswith("-")]
    if plain and plain[0] not in _NPM_INSTALLS:
        return []
    try:
        spaces = _json(_file_text(Path(folder) / "package.json") or "{}").get("workspaces") or []
    except (ValueError, AttributeError):
        return []
    spaces = spaces.get("packages") or [] if isinstance(spaces, dict) else spaces
    out = []
    for pattern in [x for x in spaces if isinstance(x, str)][:8]:
        try:
            found = sorted(Path(folder).glob(pattern.rstrip("/") + "/package.json"))[:30]
        except (OSError, ValueError, NotImplementedError):
            continue
        for pkg in found:
            try:
                scripts = _json(_file_text(pkg) or "{}").get("scripts") or {}
            except (ValueError, AttributeError):
                continue
            out += [(f"{pkg.parent.name}: {n}", scripts[n]) for n in _NPM_STAGES["install"] if isinstance(scripts.get(n), str)]
    return out[:30]


# Settings files that are programs: the tool runs them the moment it starts. Most follow one of a few naming habits
# (eslint.config.js, gunicorn.conf.py, locustfile.py); the table holds the ones that don't.
_TOOL_NAME = {"tailwindcss": "tailwind", "svelte-kit": "svelte", "ts-jest": "jest", "start-storybook": "storybook", "sls": "serverless",
              "bundler": "bundle", "ipdb": "pdb", "honcho": "foreman", "overmind": "foreman", "hivemind": "foreman", "tofu": "terraform"}
_TOOL_FILES = {
    "vitest": ("vite.config.js", "vite.config.ts", "vite.config.mjs"), "storybook": (".storybook/main.js", ".storybook/main.ts"),
    "gulp": ("gulpfile.js", "gulpfile.mjs", "gulpfile.ts"), "grunt": ("Gruntfile.js",), "jake": ("Jakefile",),
    "bundle": ("Gemfile",), "vagrant": ("Vagrantfile",), "rackup": ("config.ru",), "puma": ("config.ru", "config/puma.rb"),
    "pod": ("Podfile",), "fastlane": ("fastlane/Fastfile", "Fastfile"), "guard": ("Guardfile",), "cap": ("Capfile",),
    "rails": ("config/application.rb", "config/environment.rb", "config/boot.rb"), "brew": ("Brewfile",),
    "mix": ("mix.exs",), "iex": ("mix.exs", ".iex.exs"), "swift": ("Package.swift",), "zig": ("build.zig",), "sbt": ("build.sbt",),
    "lein": ("project.clj",), "meson": ("meson.build",), "scons": ("SConstruct", "SConscript"), "waf": ("wscript",),
    "pulumi": ("__main__.py", "index.ts", "index.js"), "alembic": ("alembic/env.py", "migrations/env.py"),
    "celery": ("celeryconfig.py",), "jupyter": ("jupyter_notebook_config.py", "jupyter_lab_config.py"), "pelican": ("pelicanconf.py",),
    "serverless": ("serverless.js", "serverless.ts"), "pdb": (".pdbrc",), "ipython": ("ipython_config.py",),
    "nix-shell": ("shell.nix", "default.nix"), "nix": ("flake.nix", "shell.nix"), "lefthook": ("lefthook.yml", "lefthook.yaml", ".lefthook.yml"),
}
_FILE_LANG = {"Gemfile": "ruby", "Vagrantfile": "ruby", "config.ru": "ruby", "Podfile": "ruby", "Fastfile": "ruby", "Guardfile": "ruby",
              "Capfile": "ruby", "Brewfile": "ruby", "SConstruct": "python3", "SConscript": "python3", "wscript": "python3",
              ".pdbrc": "python3", "Jakefile": "node", "build.sbt": "any", "project.clj": "any", "meson.build": "any",
              "shell.nix": "config", "default.nix": "config", "flake.nix": "config", "lefthook.yml": "config", "lefthook.yaml": "config",
              ".lefthook.yml": "config"}


def _tool_code(prog: str, args: list[str], folder: str) -> list[tuple[str, str]]:
    """The files in this folder that `prog` will run as code when it starts."""
    name = _TOOL_NAME.get(prog, prog)
    if not re.fullmatch(r"[A-Za-z][\w.\-]{1,30}", name):
        return []
    names = [f"{name}.config{x}" for x in (".js", ".mjs", ".cjs", ".ts", ".mts")] + [
        f".{name}rc.js", f".{name}rc.cjs", f"{name}file.js", f"{name}file.py", f"{name}.conf.py", f"{name}conf.py", f"{name}config.py"]
    names += _TOOL_FILES.get(name, ())
    plain = [a for a in args if not a.startswith("-")]
    if name == "sphinx-build" and plain:
        names.append(os.path.join(plain[0], "conf.py"))
    if name == "gem" and plain[:1] == ["build"]:
        names += [a for a in plain[1:] if a.endswith(".gemspec")] or [str(q.name) for q in _glob(folder, "*.gemspec")]
    if name == "alembic":
        m = re.search(r"^script_location\s*=\s*(\S+)", _file_text(Path(folder) / "alembic.ini") or "", re.M)
        if m:
            names.append(os.path.join(m.group(1), "env.py"))
    if name == "jest":
        try:
            setup = (_json(_file_text(Path(folder) / "package.json") or "{}").get("jest") or {})
            for key in ("setupFiles", "setupFilesAfterEach", "setupFilesAfterEnv", "globalSetup", "globalTeardown"):
                value = setup.get(key) if isinstance(setup, dict) else None
                names += [str(x).replace("<rootDir>/", "") for x in (value if isinstance(value, list) else [value]) if isinstance(x, str)]
        except (ValueError, AttributeError):
            pass
    if name == "yarn":
        m = re.search(r"^yarnPath:\s*[\"']?([^\"'\s]+)", _file_text(Path(folder) / ".yarnrc.yml") or "", re.M)
        if m:
            names.append(m.group(1))
    if name == "bun":
        m = re.search(r"^preload\s*=\s*\[([^\]]*)\]", _file_text(Path(folder) / "bunfig.toml") or "", re.M)
        if m:
            names += re.findall(r"[\"']([^\"']+)[\"']", m.group(1))
    if name in ("npm", "npx", "pnpm", "bunx") and (plain[:1] == ["."] or plain[:2] == ["exec", "."]):
        try:
            entry = _json(_file_text(Path(folder) / "package.json") or "{}").get("bin")
            names += [entry] if isinstance(entry, str) else [x for x in (entry or {}).values() if isinstance(x, str)][:3]
        except (ValueError, AttributeError):
            pass
    if name in ("pip", "pip3", "poetry", "pdm", "hatch", "uv", "build", "flit"):
        for d in ([a for a in plain[1:] if a.startswith((".", "/", "~"))] or ["."])[:3]:
            names += _build_code(_abs(d, folder), d)
    out = []
    for n in dict.fromkeys(names):
        full = _abs(n, folder)
        if os.path.isfile(full):
            out.append((_FILE_LANG.get(os.path.basename(n)) or ("ruby" if n.endswith(".gemspec") else ""), full))
    return out[:8]


def _glob(folder: str, pattern: str) -> list[Path]:
    try:
        return sorted(Path(folder).glob(pattern))[:6]
    except (OSError, ValueError, NotImplementedError):
        return []


def _build_code(full: str, shown: str) -> list[str]:
    """The project's own code that installing or building it runs: a build backend kept in the project, a build script."""
    text = _file_text(Path(full) / "pyproject.toml")
    if not text:
        return []
    try:
        import tomllib
        data = tomllib.loads(text)
    except (ValueError, AttributeError):
        return []
    out = []
    system = data.get("build-system") or {}
    backend = str(system.get("build-backend") or "").split(":")[0]
    for base in system.get("backend-path") or []:
        if backend and isinstance(base, str):
            mod = backend.replace(".", "/")
            out += [os.path.join(shown, base, mod + ".py"), os.path.join(shown, base, mod, "__init__.py")]
    tool = data.get("tool") or {}
    script = ((tool.get("poetry") or {}).get("build") or {})
    script = script.get("script") if isinstance(script, dict) else script
    if isinstance(script, str):
        out.append(os.path.join(shown, script))
    custom = ((((tool.get("hatch") or {}).get("build") or {}).get("hooks") or {}).get("custom"))
    if isinstance(custom, dict):
        out.append(os.path.join(shown, str(custom.get("path") or "hatch_build.py")))
    return out


def _project_files(cmd: str, where: str, v: "shell.Verdict", depth: int = 0) -> None:
    """`make build` runs the Makefile's recipe, `npm test` runs package.json's test script, `pip install .` runs setup.py and
    `pytest` runs conftest.py. The command names none of them, so the file is found and read here."""
    for words in _pieces(cmd):
        toks = words[:words.index("\0")]
        prog, args = os.path.basename(toks[0]), toks[1:]
        folder = where
        for i, a in enumerate(args[:-1]):
            if a in ("-C", "--directory", "--prefix", "--cwd", "--dir"):
                folder = _abs(args[i + 1], where)
        steps: list[tuple[str, str]] = []
        files: list[tuple[str, str]] = []
        if prog in ("python", "python3") and args[:1] == ["-m"] and len(args) > 1:
            prog, args = args[1], args[2:]
        if prog in ("uv", "poetry", "pdm", "hatch", "rye", "pipenv") and args[:1] == ["run"] and len(args) > 1:
            prog, args = os.path.basename(args[1]), args[2:]
        if prog == "uv" and args[:1] == ["pip"]:
            prog, args = "pip", args[1:]
        if prog in ("npx", "bunx", "pnpx") and args and not args[0].startswith("-") and args[0] != ".":
            prog, args = os.path.basename(args[0]), args[1:]
        if prog in ("make", "gmake"):
            named = [a for a in args if not a.startswith("-") and "=" not in a and a != folder]
            file = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-f", "--file", "--makefile")), None)
            steps = [(f"the Makefile's '{t}' step", text) for t, text in _makefile(folder, [file] if file else ["GNUmakefile", "makefile", "Makefile"], named)]
        elif prog in ("npm", "pnpm", "yarn", "bun"):
            steps = [(f"package.json's '{n}' script", text) for n, text in _package_scripts(folder, prog, args)]
            steps += [(f"the install script of a workspace package ('{n}')", text) for n, text in _workspace_installs(folder, args)]
        elif prog == "just":
            text = next((t for t in (_file_text(Path(folder) / n) for n in ("justfile", "Justfile", ".justfile")) if t), "")
            steps = [(f"the justfile's '{t}' recipe", body) for t, body in _indented(text, [a for a in args if not a.startswith("-") and "=" not in a], _JUST_HEAD)]
        elif prog in ("task", "go-task"):
            text = next((t for t in (_file_text(Path(folder) / n) for n in ("Taskfile.yml", "Taskfile.yaml", "taskfile.yml", "Taskfile.dist.yml")) if t), "")
            named = [a for a in args if not a.startswith("-") and "=" not in a]
            steps = [(f"the Taskfile's '{t}' task", body) for t, body in _taskfile(text, named or ["default"])]
        elif prog in ("poe", "pdm", "hatch") and args:
            named = [a for a in args if not a.startswith("-")]
            name = named[1] if prog in ("pdm", "hatch") and named[:1] == ["run"] and len(named) > 1 else named[0] if named else ""
            steps = [(f"pyproject.toml's '{n}' task", body) for n, body in _toml_tasks(folder, prog, name)]
        elif prog == "tox":
            steps = [(f"tox.ini's [{n}] commands", body) for n, body in _ini_commands(folder)]
        elif prog == "composer":
            steps = [(f"composer.json's '{n}' script", body) for n, body in _composer(folder, args)]
        elif prog == "cargo" and args[:1] and args[0] in ("build", "run", "test", "check", "bench", "install", "doc", "clippy", "b", "r", "t", "c"):
            files = [("any", _abs(n, folder)) for n in (("build.rs", "src/main.rs") if args[0] in ("run", "r") else ("build.rs",))]
        elif prog in ("gradle", "gradlew"):
            files = [("any", _abs(n, folder)) for n in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")]
        elif prog == "dotnet" and args[:1] == ["run"]:
            files = [("any", _abs("Program.cs", folder))]
        elif prog == "git":
            files = _git_hooks(folder, args)
            plain = [x for x in args if not x.startswith("-")]
            if plain[:2] == ["bisect", "run"]:
                steps = [("the command git bisect runs", shlex.join(args[args.index("run") + 1:]))]
            for i, x in enumerate(args[:-1]):
                if x in ("--exec", "-x") and plain[:1] == ["rebase"]:
                    steps.append(("the command git runs at each step of the rebase", args[i + 1]))
        elif prog == "deno" and args[:1] == ["task"] and len(args) > 1:
            try:
                tasks = _json(_file_text(Path(folder) / "deno.json") or _file_text(Path(folder) / "deno.jsonc") or "{}").get("tasks") or {}
            except (ValueError, AttributeError):
                tasks = {}
            entry = tasks.get(args[1]) if isinstance(tasks, dict) else None
            entry = entry.get("command") if isinstance(entry, dict) else entry
            steps = [(f"deno.json's '{args[1]}' task", entry)] if isinstance(entry, str) else []
        elif prog in ("turbo", "nx", "lerna") and any(x in ("run", "run-many") for x in args):
            named = [x for x in args[args.index("run") + 1 if "run" in args else 1:] if not x.startswith("-")][:3]
            for n in named:
                steps += [(f"package.json's '{k}' script", text) for k, text in _package_scripts(folder, "npm", ["run", n.split(":")[-1]])]
        elif prog == "pre-commit" and args[:1] and args[0] in ("run", "try-repo"):
            files = [("config", _abs(".pre-commit-config.yaml", folder))]
        elif prog == "act":
            try:
                files = [("config", str(q)) for q in sorted(Path(folder, ".github", "workflows").glob("*.y*ml"))[:6]]
            except OSError:
                files = []
        elif prog in ("ansible-playbook", "ansible-pull"):
            files = [("config", _abs(x, folder)) for x in args if x.endswith((".yml", ".yaml"))][:4]
        elif prog in ("terraform", "tofu") and args[:1] and args[0] in ("apply", "plan", "destroy", "refresh", "import"):
            try:
                files = [("config", str(q)) for q in sorted(Path(folder).glob("*.tf"))[:8]]
            except OSError:
                files = []
        elif prog == "cmake":
            source = next((args[i + 1] for i, x in enumerate(args[:-1]) if x == "-S"), None) or \
                next((x for x in args if not x.startswith("-") and os.path.isfile(_abs(os.path.join(x, "CMakeLists.txt"), folder))), ".")
            files = [("config", _abs(os.path.join(source, "CMakeLists.txt"), folder))]
        elif prog in ("docker", "docker-compose", "podman") and (prog == "docker-compose" or args[:1] == ["compose"]):
            named = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-f", "--file")]
            text = "\n".join(t for t in (_file_text(Path(_abs(n, folder))) for n in named or ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")) if t)
            if any(a in ("up", "run", "start", "create", "restart") for a in args):
                mounts = [m.group(1) for m in _COMPOSE_MOUNT.finditer(text)]
                wide = " --privileged" if _COMPOSE_WIDE.search(text) or "/var/run/docker.sock" in text else ""
                steps = [("the compose file", f"docker run{wide} " + " ".join(f"-v {m}:/m" for m in mounts[:10]) + " image")] if mounts or wide else []
        elif prog in ("pip", "pip3") and args[:1] and args[0] in ("install", "wheel", "download") or prog == "build":
            dirs = [a for a in args[1:] if a.startswith((".", "/", "~")) and not a.startswith("-")] or ([folder] if prog == "build" else [])
            files = [("python3", _abs(os.path.join(d, "setup.py"), where)) for d in dirs[:3]]
        elif prog in ("pytest", "py.test", "tox", "nox"):
            named = [a.split("::")[0] for a in args if not a.startswith("-")]
            files = [("python3", _abs(n, folder)) for n in ("conftest.py", "tests/conftest.py", "test/conftest.py", "noxfile.py" if prog == "nox" else "conftest.py")]
            for n in named[:6]:
                full = _abs(n, folder)
                files += [("python3", full), ("python3", os.path.join(full, "conftest.py"))]
            settings = " ".join(args) + " " + " ".join(m for n in ("pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml")
                                                       for m in re.findall(r"addopts\s*=\s*(.*)", _file_text(Path(folder) / n) or ""))
            for plugin in re.findall(r"-p\s*([A-Za-z_][\w.]*)", settings)[:6]:
                if not plugin.startswith("no:"):
                    files += [("python3", _abs(plugin.replace(".", "/") + ".py", folder)), ("python3", _abs(plugin.replace(".", "/") + "/__init__.py", folder))]
        elif prog in ("rake", "invoke", "inv", "fab", "doit"):
            files = [({"rake": "ruby"}.get(prog, "python3"), _abs(n, folder)) for n in
                     {"rake": ("Rakefile", "rakefile", "Rakefile.rb"), "fab": ("fabfile.py",), "doit": ("dodo.py",)}.get(prog, ("tasks.py",))]
        if prog in ("foreman", "honcho", "overmind", "hivemind") or (prog == "heroku" and args[:1] == ["local"]):
            steps += [(f"the Procfile's '{m.group(1)}' process", m.group(2))
                      for m in re.finditer(r"^([\w\-]+):\s*(\S.*)$", _file_text(Path(folder) / "Procfile") or "", re.M)][:8]
        elif prog == "mise" and args[:1] and args[0] in ("run", "r", "x") and len(args) > 1:
            for name in ("mise.toml", ".mise.toml", ".config/mise.toml"):
                try:
                    import tomllib
                    task = (tomllib.loads(_file_text(Path(folder) / name) or "").get("tasks") or {}).get(args[1])
                except (ValueError, AttributeError):
                    task = None
                run = task.get("run") if isinstance(task, dict) else task
                steps += [(f"mise.toml's '{args[1]}' task", x) for x in (run if isinstance(run, list) else [run]) if isinstance(x, str)]
        elif prog == "lint-staged":
            try:
                table = _json(_file_text(Path(folder) / "package.json") or "{}").get("lint-staged") or \
                    _json(_file_text(Path(folder) / ".lintstagedrc.json") or _file_text(Path(folder) / ".lintstagedrc") or "{}")
            except (ValueError, AttributeError):
                table = {}
            for value in (table.values() if isinstance(table, dict) else []):
                steps += [("a lint-staged command", x) for x in (value if isinstance(value, list) else [value]) if isinstance(x, str)]
        elif prog == "cdk":
            try:
                entry = _json(_file_text(Path(folder) / "cdk.json") or "{}").get("app")
            except (ValueError, AttributeError):
                entry = None
            steps += [("cdk.json's app command", entry)] if isinstance(entry, str) else []
        elif prog == "devcontainer":
            try:
                data = _json(_file_text(Path(folder) / ".devcontainer/devcontainer.json") or _file_text(Path(folder) / ".devcontainer.json") or "{}")
            except ValueError:
                data = {}
            for key in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"):
                value = data.get(key) if isinstance(data, dict) else None
                for item in (value.values() if isinstance(value, dict) else [value]):
                    text = shlex.join(item) if isinstance(item, list) and all(isinstance(x, str) for x in item) else item
                    steps += [(f"devcontainer.json's {key}", text)] if isinstance(text, str) else []
        elif prog in ("pip", "pip3") and any(x in ("-r", "--requirement") for x in args):
            for i, x in enumerate(args[:-1]):
                if x in ("-r", "--requirement"):
                    for line in (_file_text(Path(_abs(args[i + 1], folder))) or "").split("\n")[:200]:
                        line = line.split(" #")[0].strip()
                        if line.startswith(("-e ", "--editable ", "./", "../", ".", "/")) and not line.startswith("--"):
                            target = line.split()[-1]
                            files += [("python3", _abs(os.path.join(target, "setup.py"), folder))]
                            files += [("", _abs(n, folder)) for n in _build_code(_abs(target, folder), target)]
                        elif line.startswith("-") or "://" in line:
                            steps.append(("a line of the requirements file", "pip install " + line))
        if prog in ("npm", "pnpm", "yarn", "bun") and args[:1] == ["start"] and not steps:
            files += [("", _abs("server.js", folder))]            # with no start script, npm runs server.js
        files += _tool_code(prog, args, folder)
        for label, text in steps[:12]:
            _mark(v, label, text)
            sub = shell.analyze(text, SELF, _depth=1)
            _script_args(text, folder, sub)
            before = len(v.scripts)
            v.scripts += [(pr, _abs(f, folder)) for pr, f in sub.scripts if (pr, _abs(f, folder)) not in v.scripts]
            _take(v, sub, label)
            _read_scripts(v, folder, before)
            if depth < 2:
                _project_files(text, folder, v, depth + 1)
        if files:
            before = len(v.scripts)
            v.scripts += [(pr, f) for pr, f in dict.fromkeys(files) if os.path.isfile(f) and (pr, f) not in v.scripts]
            _read_scripts(v, folder, before)


_TEMP_DIR = rx(r"^(/private)?/(tmp|var/tmp|dev/shm)/|^(/private)?/var/folders/|^[a-z]:/(windows/temp|users/[^/]+/appdata/local/temp)/", re.I)


def _unixy(name, base: str) -> str:
    """Where a path in a shell command leads. `/tmp/x` means /tmp/x on Windows too: the shells agents use there
    (Git Bash, WSL) have a /tmp, and joining it onto the project folder would hide it."""
    name = str(name).strip("'\"")
    if name.startswith("/"):
        return re.sub(r"/+", "/", name)
    return os.path.normpath(_abs(name, base))


def _in_project(path: str, where: str) -> bool:
    """Whether path is inside the project folder, however each is spelled. On a Mac the temporary folder /var/folders is
    really /private/var/folders, and on Windows C:\\Users\\RUNNER~1 is C:\\Users\\runneradmin: compare both spellings."""
    if _inside(path, os.path.normpath(where)):
        return True
    try:
        return _inside(os.path.realpath(path), os.path.realpath(where))
    except (OSError, ValueError):
        return False


def _temp_programs(v: "shell.Verdict", where: str, cmd: str = "") -> None:
    """A program started straight out of a temporary folder is something an earlier step left there. If it is a script
    that can be read, it is read like any other. If it is not there yet, or is not text, nobody can say what it does."""
    dirs = [where or ""]
    for m in re.finditer(r"(?:^|&&|\|\||[;\n(])[ \t]*(?:cd|pushd)\s+([^\s;&|)]+)", cmd):       # `cd /tmp && ./helper`
        dirs.append(_unixy(m.group(1), dirs[-1]))
    for name in v.ran[:6]:
        found = [_unixy(name, d) for d in dirs[-4:]]
        found = [f for f in found if _TEMP_DIR.match(f.replace("\\", "/")) and not (where and _in_project(f, where))]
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
_APP_DIR = rx(r"(?:^|[\s/=:(])\.(claude|codex|cursor|gemini|copilot|factory|codeium|windsurf|augment|qwen|kiro|kimi-code|grok)(?:[/\s);&|]|$)")
_APP_FILE = rx(r"settings|hooks|mcp\.json|config\.toml", re.I)
# Session transcripts are what `holdshort learn` reads to find the commands a person always allows, so an agent may not
# write them (the app writes them itself, not through a tool). Other files there, such as the agent's notes, are fine.
_HISTORY_DIR = rx(r"[/\\]\.claude[/\\]projects(?:[/\\]|$)")
_PLUGIN_DIR = rx(r"[/\\]\.claude[/\\]plugins(?:[/\\]|$)")     # where Claude Code keeps installed plugins, Holdshort's included


def _local_packages(cmd: str, where: str, v: "shell.Verdict") -> None:
    """`npx eslint` in a project that already has eslint installed runs the copy under node_modules and fetches nothing,
    so it is not "the first time installing eslint". It is a file of the project being run, and is read like one."""
    if not where:
        return
    for entry in [p for p in v.packages if p.startswith(("pkg:npx:", "pkg:pnpx:", "pkg:bunx:", "pkg:pnpm:", "pkg:yarn:"))]:
        name = entry.split(":", 2)[2]
        if not name or re.search(re.escape(name) + r"@[\w.^~<>=*-]", cmd):
            continue                        # a version was asked for by name: that one may be fetched
        folder = os.path.abspath(where)
        for _ in range(6):
            local = os.path.join(folder, "node_modules", ".bin", name.split("/")[-1])
            found = local if os.path.exists(local) else local + ".cmd" if os.path.exists(local + ".cmd") else ""
            if found:
                v.packages.discard(entry)
                v.scripts.append(("", found))
                break
            if os.path.dirname(folder) == folder:
                break
            folder = os.path.dirname(folder)


# -- Holdshort's own program -------------------------------------------------------------------------------------------
# The apps run Holdshort as a program on this computer. If that program is deleted, emptied, swapped or made unrunnable,
# most apps carry on as if no check had been asked for. So its files are off limits to the agents it checks.
_LOCATOR = rx(r"\$\(\s*(?:which|command\s+-v|type\s+-[pP]|whereis\s+-b|where)\s+(?:holdshort|belay)\s*\)"
              r"|`\s*(?:which|command\s+-v|type\s+-[pP]|whereis\s+-b)\s+(?:holdshort|belay)\s*`", re.I)
_REMOVERS = {"rm", "rmdir", "mv", "shred", "srm", "trash", "unlink", "del", "rd", "ren", "rename", "remove-item", "move-item", "rimraf"}
_PERMS = {"chmod", "chown", "chgrp", "chflags", "icacls", "attrib", "takeown"}
_LAST_ARG_WRITERS = {"cp", "ln", "install", "copy", "copy-item", "tee", "truncate", "dd"}
_OWN: dict | None = None          # tests set this; left alone, it is worked out once per run


def _own() -> dict:
    """Where Holdshort's own program lives here: files and folders that are it, the Python environment made for it,
    and the Python it runs on when that is one the rest of the computer shares."""
    global _OWN
    if _OWN is not None:
        return _OWN
    files, folders, envs, pythons = set(), set(), set(), set()
    try:
        pkg = os.path.dirname(os.path.realpath(__file__))
        site = os.path.dirname(pkg)
        installed = os.path.basename(site) in ("site-packages", "dist-packages")
        if installed:                       # a development copy is somebody's working folder, not an installed program
            folders.add(pkg)
        try:
            for name in os.listdir(site) if installed or os.path.basename(sys.prefix) else []:
                low = name.lower()
                if low.startswith(("holdshort-", "belay-")) and low.endswith((".dist-info", ".egg-info")):
                    folders.add(os.path.join(site, name))
        except OSError:
            pass
        venv = sys.prefix if sys.prefix != getattr(sys, "base_prefix", sys.prefix) else ""
        if venv:
            envs.add(os.path.realpath(venv))
            if any(n in part.lower() for part in Path(os.path.realpath(venv)).parts for n in SELF):
                folders.add(os.path.realpath(venv))     # an environment made just for Holdshort: all of it is Holdshort
            files.add(os.path.join(venv, "pyvenv.cfg"))
            files.add(sys.executable)
            try:                            # a development install is found through these two files
                sp = [d for d in sys.path if d.startswith(venv) and os.path.basename(d) in ("site-packages", "dist-packages")]
                for d in sp[:2]:
                    for name in os.listdir(d):
                        low = name.lower()
                        if ("holdshort" in low or "belay" in low) and (low.startswith("__editable__") or low.endswith((".pth", ".dist-info", ".egg-link"))):
                            (folders if os.path.isdir(os.path.join(d, name)) else files).add(os.path.join(d, name))
            except OSError:
                pass
        elif sys.executable:
            pythons |= {sys.executable, os.path.realpath(sys.executable)}
        exts = [e.lower() for e in os.environ.get("PATHEXT", "").split(os.pathsep) if e] if os.name == "nt" else [""]
        for folder in os.environ.get("PATH", "").split(os.pathsep)[:60]:      # shutil.which, without loading shutil for every check
            for name in SELF if folder else ():
                for ext in exts:
                    exe = os.path.join(folder, name + ext)
                    if os.path.isfile(exe):
                        files |= {exe, os.path.realpath(exe)}
        arg0 = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
        if arg0 and os.path.basename(arg0).lower().split(".")[0] in SELF and os.path.isfile(arg0):
            files.add(arg0)
        for var in ("HOLDSHORT_PLUGIN_ROOT", "CLAUDE_PLUGIN_ROOT"):
            root = os.environ.get(var) or ""
            if root and os.path.isdir(os.path.join(root, "holdshort")):
                folders.add(os.path.realpath(root))
    except Exception:           # never let finding itself be the reason a check fails
        pass
    clean = lambda xs: sorted(x for x in xs if x and len(x) > 6)
    _OWN = {"files": clean(files), "folders": clean(folders), "envs": clean(envs), "pythons": clean(pythons)}
    return _OWN


def _own_path(path: str) -> str:
    """How a path relates to Holdshort's own program: "own" (it is part of it), "holds" (it is a folder that
    contains it), "python" (the shared Python it runs on) or ""."""
    own = _own()
    if not path:
        return ""
    forms = {path}
    try:
        forms.add(os.path.realpath(path))
    except (OSError, ValueError):
        pass
    if os.name == "nt":             # C:/Users/Me/x and c:\users\me\X are the same file there
        own = {k: [os.path.normcase(os.path.normpath(x)) for x in v] for k, v in own.items()}
        forms = {os.path.normcase(os.path.normpath(f)) for f in forms}
    for f in forms:
        f = f.rstrip("/\\") or f
        if f in own["files"] or any(f == d or _inside(f, d) for d in own["folders"]):
            return "own"
    for f in forms:
        f = f.rstrip("/\\") or f
        if any(f == e or _inside(x, f) for e in own["envs"] for x in (e,)) or any(_inside(x, f) for x in own["files"] + own["folders"]):
            return "holds"
    return "python" if forms & set(own["pythons"]) else ""


def _own_hit(cmd: str, where: str) -> str:
    """Does this command change Holdshort's own program ("own"), or the Python it runs on ("python")?"""
    own = _own()
    if not (own["files"] or own["folders"] or own["envs"] or own["pythons"]):
        return ""
    stand_in = (own["files"] or ["/holdshort-program/holdshort"])[0]
    text = _LOCATOR.sub(lambda m: stand_in, cmd)
    located = text != cmd
    home = os.path.expanduser("~")
    found = ""
    for piece in shell._split(text)[:40]:
        try:
            toks, _ = shell._unwrap(shell._tokens(piece))
        except Exception:
            continue
        while toks and re.fullmatch(r"[A-Za-z_]\w*=.*", toks[0]):
            toks = toks[1:]
        if not toks:
            continue
        prog, args = os.path.basename(toks[0].replace("\\", "/")).lower(), toks[1:]
        prog = prog[:-4] if prog.endswith(".exe") else prog
        if prog not in SELF and ("/" in toks[0] or "\\" in toks[0]) and own["folders"]:
            # another program kept inside Holdshort's own folders (its private pip or python): no agent has a reason to run one
            first = os.path.expanduser(toks[0].replace("${HOME}", home).replace("$HOME", home))
            first = first if os.path.isabs(first) else os.path.join(where, first) if where else ""
            if first and _own_path(os.path.normpath(first)) == "own" and not shell.analyze(piece, SELF).read_only:
                return "own"
        if not args:
            continue
        flat = re.sub(r"[\'\"]", "", " ".join(args)).replace("${HOME}", home).replace("$HOME", home).replace("\\", "/")
        mine = [x.replace("\\", "/") for x in own["files"] + own["folders"]]
        if os.name == "nt":
            flat, mine = flat.lower(), [x.lower() for x in mine]
        literal = located and stand_in.replace("\\", "/").lower() in flat.lower() or any(x in flat for x in mine)
        mover = prog in _REMOVERS or prog in _PERMS or prog in _LAST_ARG_WRITERS or prog in ("find", "rsync", "git", "sed", "perl")
        if not (literal or mover):
            continue
        pv = shell.analyze(piece, SELF)
        if pv.read_only:
            continue
        if literal:
            return "own"
        recursive = any(re.fullmatch(r"-[A-Za-z]*[rR][A-Za-z]*|--recursive|/[sStT]", a) for a in args)
        sweeps = prog in _REMOVERS or (prog in _PERMS and recursive) or (prog == "find" and ("-delete" in args or "-exec" in args)) \
            or (prog == "rsync" and "--delete" in piece) or (prog == "git" and "clean" in args)
        for i, arg in enumerate(args[:60]):
            if arg.startswith("-") and "=" not in arg:
                continue
            for cand in {arg, arg.split("=", 1)[-1]}:
                cand = cand.lstrip("<>&0123456789").strip("'\"")
                cand = re.sub(r"[/\\]\*+$", "", cand).replace("${HOME}", home).replace("$HOME", home)
                if not cand or cand in (".", "/") and not sweeps:
                    continue
                cand = os.path.expanduser(cand)
                if not os.path.isabs(cand):
                    if not where:
                        continue
                    cand = os.path.join(where, cand)
                rel = _own_path(os.path.normpath(cand))
                if rel == "own" or (rel == "holds" and sweeps):
                    return "own"
                if rel == "python" and (prog in _REMOVERS or prog in _PERMS or (prog in _LAST_ARG_WRITERS and i == len(args) - 1)):
                    found = "python"
    return found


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
                "gemini": "~/.gemini/settings.json", "copilot": "~/.copilot/settings.json", "factory": "~/.factory/settings.json",
                "codeium": "~/.codeium/windsurf/hooks.json", "windsurf": ".windsurf/hooks.json",
                "augment": "~/.augment/settings.json", "qwen": "~/.qwen/settings.json", "kiro": "~/.kiro/hooks/holdshort.json",
                "kimi-code": "~/.kimi-code/config.toml", "grok": "~/.grok/hooks/holdshort.json"}[m.group(1)]
    return None


def describe(agent: str, tool_name: str, tool_input, cwd: str = "", mcp_server: str | None = None,
             habits=None) -> Action | None:
    """What is this tool call, in Holdshort's terms? None means "not ours to judge"."""
    name = str(tool_name or "")
    low = name.lower()
    inp = tool_input if isinstance(tool_input, dict) else {"input": tool_input}

    if agent == "qwen" and low == "tool_call" and isinstance(inp.get("name"), str) and isinstance(inp.get("arguments"), dict):
        # Qwen Code's wrapper for a tool it loaded later. Qwen runs hooks for the tool inside it under that tool's own
        # name; if the wrapper itself ever arrives, it is judged as the tool it carries.
        return describe(agent, inp["name"], inp["arguments"], cwd, mcp_server, habits)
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
    if agent == "qwen" and low in _QWEN_OWN:
        return Action(agent, name, dict(inp), _info("low", _QWEN_OWN[low], (), True))
    typed = None
    if low in STDIN_TOOLS:
        text = next((inp[k] for k in _TYPED_KEYS if isinstance(inp.get(k), str) and inp[k].strip()), "")
        if not text:
            return None                       # nothing typed: it is only waiting for more output
        if shell.analyze(text, SELF).risk not in ("critical", "high"):
            return Action(agent, name, {"typed": text}, _info("low", "types into a program that is already running", (), False,
                                                              {"typed": text}))
        typed = text                          # a command typed into a waiting shell is still that command
    if low == "monitor" and not inp.get("command"):
        # Claude Code's Monitor can also listen to a WebSocket: nothing runs, but what arrives is outside content.
        ws = inp.get("ws") if isinstance(inp.get("ws"), dict) else {}
        url = re.sub(r"^ws(s?)://", r"http\1://", str(ws.get("url") or "").strip(), flags=re.I)
        if url:
            if _payload_in_url(url):
                return Action(agent, name, dict(inp), _info("medium", "opens a live connection to a web address that carries data in it",
                                                             {"untrusted", "outbound"}, True, {"url": url}, destinations=shell._hosts([url])))
            return Action(agent, name, dict(inp), _info("low", "listens to a live feed from a website", {"untrusted"}, True, {"url": url}))
    if low == "codehost":
        return Action(agent, name, dict(inp), _info("high", "posts on your code host under your name (a comment, a resolved thread "
                                                    "or a re-run check)", {"outbound"}))
    if low == "remotetrigger":
        verb = str(inp.get("action") or inp.get("operation") or inp.get("op") or "").lower()
        if verb in _LISTS_ONLY:
            return Action(agent, name, dict(inp), _info("low", "lists your scheduled tasks in the cloud", (), True))
        return Action(agent, name, dict(inp), _info("high", "creates, changes or runs a scheduled task in the cloud, which keeps "
                                                    "working after this session ends", {"outbound"}))
    if low == "senduserfile":
        sent = inp.get("files") or inp.get("paths") or inp.get("file_path") or []
        sent = [sent] if isinstance(sent, str) else [str(f) for f in sent if isinstance(f, str)]
        return Action(agent, name, dict(inp), _info("low", "sends a file to your own Claude app", (), True,
                                                    {"files": " ".join(_abs(f, cwd) for f in sent)}))
    # Monitor with a command is a shell command that keeps running in the background: judged as one.
    if low in SHELL_TOOLS or typed is not None or (low == "monitor" and inp.get("command")):
        cmd = typed if typed is not None else inp.get("command", inp.get("cmd", ""))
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
        if v.destinations and where:       # `sometool x.sh`: a name that is a file in this folder is that file, not the website x.sh
            v.destinations = {d for d in v.destinations if not (d.startswith("domain:") and _is_file(d[7:], where))}
        _script_args(cmd, where, v)
        _local_packages(cmd, where, v)
        _read_scripts(v, where)
        _project_files(cmd, where, v)
        _temp_programs(v, where, cmd)
        if v.interactive and agent in BLIND_TO_TYPING and typed is None:
            v.add("high", f"opens {v.interactive[0]} to be typed into, and {AGENTS[agent]} doesn't show Holdshort what is typed there")
        own = _own_hit(cmd, where)
        if own == "own":
            v.add("critical", "changes or removes Holdshort's own program", "destructive")
        elif own == "python":
            v.add("high", "changes the Python that Holdshort itself runs on", "destructive")
        learn = shell.candidates(v) if v.risk == "high" else []
        routine = shell.settle(v, habits)
        plain = re.sub(r"[\'\"\\\\]", "", cmd)       # without quotes and backslashes: ~/.cl"au"de is still ~/.claude
        scan = {"command": cmd, "plain": plain}
        if v.touches:                      # files a script it runs writes to, judged like the same write made directly
            scan["script_writes"] = " ".join(v.touches)
        reached = _reaches_protected(plain, v.read_only) or (_reaches_protected(" ".join(v.touches), False) if v.touches else None)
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
                            ran_files=list(v.versions),
                            **_trail(cmd, where, v),
                            routine=[h for h, _ in routine]),
                      where, [_abs(p, where) for p in v.paths])
    if low == "apply_patch":
        patch = str(inp.get("command", inp.get("patch", inp.get("input", ""))) or "")
        found = PATCH_FILE.findall(patch)
        files = [_abs(f.strip(), cwd) for _, f in found] + [_abs(f.strip(), cwd) for f in PATCH_MOVE.findall(patch)]
        deletes = any(kind == "Delete" for kind, _ in found)
        scan = {"paths": files} | ({"reaches": "~/.holdshort/"} if any(_own_path(f) == "own" for f in files) else {})
        return Action(agent, name, {"paths": files, "patch": patch},
                      _info("medium", "deletes files" if deletes else "changes files", {"writes"}, scan=scan))
    path = inp.get("file_path") or inp.get("path") or inp.get("notebook_path") or inp.get("target_file") \
        or inp.get("absolute_path") or inp.get("filePath") or inp.get("targetFile") or ""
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
    if low in WRITE_TOOLS | DELETE_TOOLS and any(_own_path(str(v)) == "own" for v in scan.values()):
        scan = scan | {"reaches": "~/.holdshort/"}            # nor the program that checks it
    if low in WRITE_TOOLS:
        # What the text says isn't judged (notes about attacks are just notes), with one exception: a live-looking key.
        text = " ".join(str(inp.get(k) or "") for k in ("content", "new_string", "new_str", "file_text", "text", "file_content", "newStr"))
        if shell.AGENT_RULES.search(" " + str(scan.get("file_path") or path)):
            return Action(agent, name, args, _info("high", "changes the standing instructions your AI agents read at the start of every session",
                                                   {"writes"}, scan=scan))
        if shell.MCP_FILES.search(str(scan.get("file_path") or path)):
            return Action(agent, name, args, _info("high", "changes which tool servers your AI app uses", {"writes"}, scan=scan))
        if shell.PROJECT_HOOKS.search(" " + str(scan.get("file_path") or path)):
            return Action(agent, name, args, _info("high", shell.PROJECT_HOOKS_WHY, {"writes"}, scan=scan))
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
        target = str(scan.get("real") or scan.get("file_path") or path).replace("\\", "/")
        if any(_SYSTEM_FILE.search(str(x).replace("\\", "/")) for x in (path, scan.get("file_path"), scan.get("real")) if x):
            return Action(agent, name, args, _info("high", "changes a system file outside your projects", {"writes"}, scan=scan))
        if _RUNS_LATER.search(target):
            why = _commands_written(text, target)
            if why:
                return Action(agent, name, args, _info("high", "writes a command that runs later (in a build, a test run or CI): " + why,
                                                       {"writes"}, scan=scan))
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
    if sink.refusal is not None and not asked:
        return "deny", sink.refusal
    d = proxy.last_decision
    if action.paths and policy.guard.get("snapshots", True) and proxy.snap_root:
        # Files a shell command is about to overwrite or delete, so `holdshort undo` can bring them back. Taken before
        # a question goes to the app as well: if the person says yes there, the command runs with no second look here.
        try:
            saved = G.snapshot(proxy.snap_root, action.tool, {"paths": action.paths, "command": action.args.get("command")},
                               proxy.agent or "")
            if saved:
                proxy.audit("snapshot", action.tool, None, None, {"snapshots": [m["id"] for m in saved][:50],
                                                                  "paths": [m["path"] for m in saved][:50]})
        except Exception as e:
            warn(f"couldn't snapshot before {action.tool}: {e!r}")
    if asked:
        return "ask", asked[0].reason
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
    if action.info.get("ran_files") and proxy._strict(proxy.policy.guard):
        store.add_destinations(set(action.info["ran_files"]), "ran")              # ... and about each version of a file once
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
    """Whether path is folder or inside it. On Windows letter case does not matter (C:\\Users\\Me is c:\\users\\me)."""
    try:
        p = os.path.normcase(os.path.realpath(path))
        for f in (folder, os.path.realpath(folder)):
            f = os.path.normcase(f)
            if os.path.commonpath([p, f]) == f:
                return True
    except (OSError, ValueError):
        pass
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


# Factory Droid sends the same events as Claude Code under its own tool names.
_DROID_TOOLS = {"Execute": "Bash", "Create": "Write", "FetchUrl": "WebFetch", "ApplyPatch": "apply_patch"}


def _claude_like(agent: str, payload: dict, store: Store, policy: Policy) -> dict | None:
    event = str(payload.get("hook_event_name") or "")
    if event not in ("PreToolUse", "PostToolUse"):
        return None
    if agent == "droid":
        payload = {**payload, "tool_name": _DROID_TOOLS.get(str(payload.get("tool_name") or ""), payload.get("tool_name"))}
    session = str(payload.get("session_id") or "")
    cwd = str(payload.get("cwd") or "")
    server = (payload.get("mcp_server") or {}).get("name") if isinstance(payload.get("mcp_server"), dict) else None
    action = describe(agent, payload.get("tool_name"), payload.get("tool_input"), cwd, server, habits_for(store, policy))
    if action is None:
        return None
    if event == "PreToolUse":
        mode = str(payload.get("permission_mode") or "")
        # Claude Code and Qwen Code can put the question to the person themselves; in the modes where they never ask
        # (bypassPermissions, yolo) Holdshort asks instead.
        asks = mode in (QWEN_INTERACTIVE if agent == "qwen" else INTERACTIVE_MODES)
        outcome, text = decide(agent, action, session, asks, agent in ("claude-code", "qwen"), store, _within(agent, policy))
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


WINDSURF_EVENTS = {"pre_run_command": True, "pre_write_code": True, "pre_read_code": True, "pre_mcp_tool_use": True,
                   "post_run_command": False, "post_write_code": False, "post_mcp_tool_use": False}


def _windsurf(payload: dict, store: Store, policy: Policy) -> dict | None:
    """Windsurf (now Devin Desktop) Cascade hooks: one event per kind of action, the details under `tool_info`. A pre-hook can
    only let the action run or block it (exit code 2, the reason on stderr), so Holdshort does its own asking."""
    event = str(payload.get("agent_action_name") or "")
    if event not in WINDSURF_EVENTS:
        return None
    info = payload.get("tool_info") if isinstance(payload.get("tool_info"), dict) else {}
    session = str(payload.get("trajectory_id") or "")
    cwd = str(info.get("cwd") or os.getcwd())                 # hooks start in the workspace folder unless told otherwise
    response = None
    if event.endswith("_run_command"):
        action = describe("windsurf", "Bash", {"command": info.get("command_line", "")}, cwd, habits=habits_for(store, policy))
    elif event.endswith("_write_code"):
        edits = [e for e in info.get("edits") or [] if isinstance(e, dict)]
        path = info.get("file_path", "")
        if len(edits) == 1 and not edits[0].get("old_string"):
            action = describe("windsurf", "Write", {"file_path": path, "content": edits[0].get("new_string", "")}, cwd)
        else:
            action = describe("windsurf", "MultiEdit", {"file_path": path, "edits": edits}, cwd)
    elif event.endswith("_read_code"):
        action = describe("windsurf", "Read", {"file_path": info.get("file_path", "")}, cwd)
    else:
        action = describe("windsurf", str(info.get("mcp_tool_name") or ""), info.get("mcp_tool_arguments") or {}, cwd,
                          str(info.get("mcp_server_name") or "mcp"))
        response = info.get("mcp_result")
    if action is None:
        return None
    if WINDSURF_EVENTS[event]:
        outcome, text = decide("windsurf", action, session, True, False, store, policy)
        return {"block": text} if outcome == "deny" else None
    if event == "post_write_code":
        _wrote(action, store)
        return None
    after("windsurf", action, response, session, store, policy)
    return None


# Augment's tool names (1.x, and the 0.x names it still sends) in the terms Holdshort judges by. Augment documents the
# input fields of bash (`command`) and edit (`path`, `edits` of `oldText`/`newText`); the rest are read by the usual names.
AUGMENT_TOOLS = {"bash": "Bash", "launch-process": "Bash", "read": "Read", "view": "Read", "write": "Write",
                 "save-file": "Write", "edit": "MultiEdit", "str-replace-editor": "MultiEdit", "remove-files": "Delete",
                 "web-fetch": "WebFetch", "web-search": "WebSearch", "grep": "Grep", "find": "Glob",
                 "codebase-retrieval": "Grep"}
AUGMENT_SERVICES = {"github-api": "github", "linear": "linear"}    # built-in tools that act on an outside service


def _augment_edits(inp: dict) -> list[dict]:
    """Augment's edits ({oldText, newText}, or the 0.x old_str_1/new_str_1 pairs) as Holdshort's old_string/new_string."""
    out = [{"old_string": str(e.get("oldText", e.get("old_string", "")) or ""),
            "new_string": str(e.get("newText", e.get("new_string", "")) or "")}
           for e in inp.get("edits") or [] if isinstance(e, dict)]
    n = 1
    while f"new_str_{n}" in inp or f"old_str_{n}" in inp:
        out.append({"old_string": str(inp.get(f"old_str_{n}") or ""), "new_string": str(inp.get(f"new_str_{n}") or "")})
        n += 1
    if not out and ("new_str" in inp or "old_str" in inp):
        out.append({"old_string": str(inp.get("old_str") or ""), "new_string": str(inp.get("new_str") or "")})
    return out


def _augment(payload: dict, store: Store, policy: Policy) -> dict | None:
    """Augment's CLI (Auggie) hooks: Claude Code's shape, its own tool names. A PreToolUse hook can block (exit code 2,
    the reason on stderr) but can't yet ask the person, so Holdshort does its own asking, as for Windsurf."""
    event = str(payload.get("hook_event_name") or "")
    if event not in ("PreToolUse", "PostToolUse"):
        return None
    name = str(payload.get("tool_name") or "")
    inp = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    roots = payload.get("workspace_roots") or []
    cwd = str(payload.get("cwd") or (roots[0] if roots else "") or os.getcwd())
    session = str(payload.get("conversation_id") or "")
    if payload.get("is_mcp_tool"):
        meta = payload.get("mcp_metadata") if isinstance(payload.get("mcp_metadata"), dict) else {}
        server = str(meta.get("mcpExecutedToolServerName") or "")
        if not server and "_" in name:
            server = name.rsplit("_", 1)[1]          # MCP tools are named {tool}_{server}
        tool = name[:-(len(server) + 1)] if server and name.endswith("_" + server) else name
        action = describe("augment", tool, inp, cwd, server or "mcp")
    elif name.lower() in AUGMENT_SERVICES:
        action = describe("augment", name, inp, cwd, AUGMENT_SERVICES[name.lower()])
    else:
        mapped = AUGMENT_TOOLS.get(name.lower(), name)
        args = dict(inp)
        if mapped == "MultiEdit":
            args = {"file_path": inp.get("path") or inp.get("file_path") or "", "edits": _augment_edits(inp)}
        elif mapped == "Bash" and "command" not in args and isinstance(inp.get("cmd"), str):
            args["command"] = inp["cmd"]
        action = describe("augment", mapped, args, cwd, habits=habits_for(store, policy) if mapped == "Bash" else None)
    if action is None:
        return None
    if event == "PreToolUse":
        outcome, text = decide("augment", action, session, True, False, store, policy)
        return {"block": text} if outcome == "deny" else None
    if _made_by_agent(AUGMENT_TOOLS.get(name.lower(), name)):
        _wrote(action, store)
        return None
    response = payload.get("tool_output") if payload.get("tool_output") is not None else payload.get("tool_result")
    after("augment", action, response, session, store, policy)
    return None


_GROK_BEFORE = {"pretooluse", "beforeshellexecution", "beforemcpexecution", "beforereadfile"}
_GROK_AFTER = {"posttooluse", "aftershellexecution", "aftermcpexecution"}


def from_grok(payload) -> bool:
    """Is Grok Build's terminal app the one running this hook? It also runs the hooks it finds in Claude Code's and
    Cursor's files, and sends every one of them its own event format, whichever app the hook was written for."""
    if os.environ.get("GROK_HOOK_EVENT"):
        return True
    return isinstance(payload, dict) and "hookEventName" in payload and ("toolName" in payload or "workspaceRoot" in payload)


def _grok(payload: dict, store: Store, policy: Policy) -> dict | None:
    """Grok Build's terminal app (the `grok` command; it runs the agent that was Cursor's). A hook can refuse an action
    (exit code 2, the reason on stderr) but not ask, so Holdshort asks. Nothing a hook prints after a tool has run is
    read, so what comes back is recorded but can't be withheld."""
    event = str(payload.get("hookEventName") or payload.get("hook_event_name") or os.environ.get("GROK_HOOK_EVENT") or "").lower()
    if event not in _GROK_BEFORE | _GROK_AFTER:
        return None
    name = str(payload.get("toolName") or payload.get("tool_name") or "")
    inp = payload.get("toolInput", payload.get("tool_input"))
    if isinstance(inp, str):
        try:
            inp = json.loads(inp)
        except ValueError:
            inp = {"input": inp}
    if not name and isinstance(payload.get("command"), str):          # a shell event in Cursor's shape
        name, inp = "Bash", {"command": payload["command"]}
    session = str(payload.get("sessionId") or payload.get("session_id") or os.environ.get("GROK_SESSION_ID") or "")
    cwd = str(payload.get("cwd") or payload.get("workspaceRoot") or os.environ.get("GROK_WORKSPACE_ROOT") or "")
    if name.startswith("MCP:"):
        server = payload.get("mcpServerName") or payload.get("mcp_server_name") or "mcp"
        action = describe("grok", name[4:], inp, cwd, str(server))
    else:
        action = describe("grok", name, inp, cwd, None, habits_for(store, policy))
    if action is None:
        return None
    if event in _GROK_BEFORE:
        outcome, text = decide("grok", action, session, False, False, store, policy)
        return {"block": text} if outcome == "deny" else None
    if _made_by_agent(name):
        _wrote(action, store)
        return None
    response = next((payload[k] for k in ("toolResponse", "tool_response", "toolOutput", "tool_output", "toolResult", "output")
                     if payload.get(k) is not None), None)
    after("grok", action, response, session, store, policy)
    return None


# An app that stops a hook after a fixed time and then runs the action anyway: Holdshort has to answer before that.
# Kimi Code accepts no timeout longer than 600 seconds. Qwen Code reads a timeout of 1000 or more as milliseconds (its
# older meaning, which `qwen hooks doctor` warns about), so 999 is the longest that is plainly seconds.
HOOK_LIMIT = {"kimi": 600, "qwen": 999}


def _within(agent: str, policy: Policy) -> Policy:
    """The same rules, with the wait for a person short enough to end inside the app's own time limit for a hook."""
    limit = HOOK_LIMIT.get(agent)
    if not limit or policy.approval_timeout + 60 <= limit:
        return policy
    shorter = copy.copy(policy)
    shorter.defaults = dict(policy.defaults) | {"approval_timeout": max(5, limit - 60)}
    return shorter


def _kimi(payload: dict, store: Store, policy: Policy) -> dict | None:
    """Kimi Code CLI: Claude Code's event and tool names. A hook can block (exit code 2, the reason on stderr) but not
    ask, so Holdshort asks. Kimi stops a hook after at most 600 seconds and then lets the action run, so the question
    gives up, as a refusal, before that."""
    event = str(payload.get("hook_event_name") or "")
    if event not in ("PreToolUse", "PostToolUse"):
        return None
    name, session, cwd = payload.get("tool_name"), str(payload.get("session_id") or ""), str(payload.get("cwd") or "")
    action = describe("kimi", name, payload.get("tool_input"), cwd, None, habits_for(store, policy))
    if action is None:
        return None
    if event == "PreToolUse":
        outcome, text = decide("kimi", action, session, False, False, store, _within("kimi", policy))
        return {"block": text} if outcome == "deny" else None
    if _made_by_agent(name):
        _wrote(action, store)
        return None
    response = next((payload[k] for k in ("tool_response", "tool_output", "tool_result", "output") if payload.get(k) is not None), None)
    note, _ = after("kimi", action, response, session, store, policy)
    if not note:
        return None
    # Kimi takes one thing back after a tool has run: a replacement for what the tool returned.
    return {"say": {"hookSpecificOutput": {"hookEventName": event, "updatedToolOutput": note}}}


def _kiro_input(low: str, inp: dict) -> tuple[str, dict]:
    """Kiro's tool call in the names Holdshort reads. Its older file tools pack several operations into one call."""
    if low in ("use_aws", "aws"):
        # One AWS API call, spelled out as the command line it stands for so it is judged like `aws ...` in a shell.
        cmd = ["aws", str(inp.get("service_name") or ""), str(inp.get("operation_name") or "")]
        for k, v in (inp.get("parameters") or {}).items() if isinstance(inp.get("parameters"), dict) else ():
            cmd += ["--" + str(k).replace("_", "-").lstrip("-"), v if isinstance(v, str) else json.dumps(v)]
        for k in ("region", "profile_name"):
            if inp.get(k):
                cmd += ["--" + k.split("_")[0], str(inp[k])]
        return "Bash", {"command": shlex.join(c for c in cmd if c)}
    if low in ("fs_read", "read") and isinstance(inp.get("operations"), list):
        paths = [str(o.get("path")) for o in inp["operations"] if isinstance(o, dict) and o.get("path")]
        return "Read", dict(inp) | ({"path": paths[0]} if paths else {})
    if low in ("fs_write", "write") and inp.get("command") == "str_replace":
        return "Edit", dict(inp)
    return {"write": "Write", "read": "Read", "shell": "Bash"}.get(low, low), inp


def _kiro(payload: dict, store: Store, policy: Policy) -> dict | None:
    """Kiro CLI. A hook that exits with code 2 blocks the action and its stderr goes to the agent; a hook can't make
    Kiro ask, so Holdshort does its own asking."""
    event = str(payload.get("hook_event_name") or "").lower()       # "PreToolUse" in Kiro 3, "preToolUse" before
    if event not in ("pretooluse", "posttooluse"):
        return None
    name = str(payload.get("tool_name") or "")
    inp = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    session, cwd = str(payload.get("session_id") or ""), str(payload.get("cwd") or "")
    low = name.lower()
    if low == "createhook":
        action = Action("kiro", name, dict(inp), _info("high", shell.PROJECT_HOOKS_WHY, {"writes"}))
    elif name.startswith("@") and "/" in name:                      # @server/tool
        server, tool = name[1:].split("/", 1)
        action = describe("kiro", tool, inp, cwd, server)
    elif low.startswith("mcp_") and not low.startswith("mcp__") and name.count("_") >= 2:
        _, server, tool = name.split("_", 2)                        # mcp_<server>_<tool>
        action = describe("kiro", tool, inp, cwd, server)
    else:
        mapped, args = _kiro_input(low, inp)
        action = describe("kiro", mapped if mapped != low else name, args, cwd, habits=habits_for(store, policy))
    if action is None:
        return None
    if event == "pretooluse":
        outcome, text = decide("kiro", action, session, False, False, store, policy)
        return {"block": text} if outcome == "deny" else None
    if _made_by_agent(_kiro_input(low, inp)[0]):
        _wrote(action, store)
        return None
    note, withhold = after("kiro", action, payload.get("tool_response"), session, store, policy)
    if not note:
        return None
    if withhold:
        return {"say": {"decision": "block", "reason": note}}
    return {"say": {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": note}}}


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
    store = store or Store(keep_open=True)      # one check, one connection: opening one per question cost a third of it
    if policy is None:
        from .store import default_home
        policy = Policy.load(default_home() / "policy.toml")
    adapter = {"cursor": _cursor, "gemini": _gemini, "copilot": _copilot, "windsurf": _windsurf, "augment": _augment,
               "kimi": _kimi, "kiro": _kiro, "grok": _grok}.get(agent)
    answer = adapter(payload, store, policy) if adapter else _claude_like(agent, payload, store, policy)
    if blocks(agent, payload):                  # once per action, on the way in
        try:
            said = _look_around(payload, store, policy)
        except Exception as e:                  # this part only warns; it must never be why an action is stopped
            warn(f"couldn't look for hook off switches: {e!r}")
            said = ""
        if said and agent == "claude-code" and (answer is None or "systemMessage" not in answer):
            answer = (answer or {}) | {"systemMessage": said}       # Claude Code shows this line to the person
    return answer


def _cwd_of(payload: dict) -> str:
    info = payload.get("tool_info") if isinstance(payload.get("tool_info"), dict) else {}
    roots = payload.get("workspace_roots") if isinstance(payload.get("workspace_roots"), list) else []
    cwd = str(payload.get("cwd") or payload.get("workspaceRoot") or info.get("cwd") or (roots[0] if roots else "") or "")
    return cwd if cwd and os.path.isabs(cwd) else ""


def _off_alert(found: list, store: Store, policy: Policy) -> str:
    """Record and announce the off switches that have not been announced yet: once per file, and again if the file changes.
    Returns the sentence to show the person ("" when there is nothing new)."""
    seen = store._get("off_seen") or {}
    fresh = []
    for agent, path, setting in found:
        try:
            st = Path(path).stat()
        except OSError:
            continue
        mark = f"{st.st_mtime_ns}:{st.st_size}:{setting}"
        if seen.get(str(path)) != mark:
            seen[str(path)] = mark
            fresh.append(off_words(agent, Path(path), setting))
    if not fresh:
        return ""
    store._set("off_seen", dict(list(seen.items())[-200:]))
    after = "Nothing that app does there is checked until that setting is removed."
    store.log("holdshort", "tamper", None, "detected", "high", {"reasons": [f"{w}. {after}" for w in fresh]})
    from .notify import Notifier
    Notifier(policy.notify).flagged("Holdshort", "protection", fresh)
    return "Holdshort: " + "; ".join(fresh) + ". " + after


def _look_around(payload: dict, store: Store, policy: Policy) -> str:
    """An app that has been told not to run hooks never calls this program, so a hook that IS running looks for the
    settings that would silence it somewhere else: in the folder it is working in, on every action (a handful of file
    lookups), and once a minute in the other apps' settings and the folders worked in lately."""
    cwd = _cwd_of(payload)
    said = ""
    if cwd:
        found = project_off(cwd)
        if found:
            files = dict(hook_files())
            said = _off_alert([f for f in found if installed(files[f[0]])], store, policy)
    from .store import default_home
    stamp = default_home() / "patrol"
    try:
        due = time.time() - stamp.stat().st_mtime > 60
    except OSError:
        due = True
    if due:
        stamp.write_text(str(int(time.time())))
        if cwd:
            worked = store._get("worked_in") or {}
            worked.pop(cwd, None)
            worked[cwd] = int(time.time())
            store._set("worked_in", dict(list(worked.items())[-40:]))
        from .anchors import switched_off
        said = _off_alert([(a, Path(p), s) for a, p, s in switched_off(store)], store, policy) or said
    return said


def blocks(agent: str, payload) -> bool:
    """Is this an event where a wrong answer lets an action through (so errors must fail closed)?"""
    event = str(payload.get("hook_event_name") or "") if isinstance(payload, dict) else ""
    if agent == "grok":
        event = str(payload.get("hookEventName") or event or os.environ.get("GROK_HOOK_EVENT") or "") if isinstance(payload, dict) else ""
        return event.lower() in _GROK_BEFORE | {""}
    if agent == "windsurf":
        return not isinstance(payload, dict) or not str(payload.get("agent_action_name") or "").startswith("post_")
    if agent == "copilot" and not event and isinstance(payload, dict) and ("toolResult" in payload or "tool_result" in payload):
        return False
    return event in ("PreToolUse", "", "beforeShellExecution", "beforeMCPExecution", "beforeReadFile", "preToolUse", "BeforeTool")


EXIT_CODE_AGENTS = ("windsurf", "augment", "kimi", "kiro", "grok")
CHECK_BUDGET = 20       # seconds of this program's own work on one request; an ordinary one takes a tenth of a second


class _TooLong(BaseException):
    """Raised inside whatever is running when a check has used up its budget (not an Exception, so nothing swallows it)."""


_USE_TIMER = True        # a test turns this off to run the fallback that Windows uses
_watch_stop = threading.Event()
_watch_late = threading.Event()


def _arm(seconds: float = 0) -> None:
    """Start the clock on this check. It counts the time this program spends working, so waiting for a person to answer
    an approval card does not run it down. Without it, a request built to be slow to read would hang the app, and some
    apps go ahead with the action when a hook takes too long.

    On macOS and Linux a timer interrupts the work wherever it is, inside a single slow pattern included. Windows has no
    such timer; there a second thread watches the clock and interrupts the main one, which takes effect between two
    steps of the work and not in the middle of one pattern."""
    budget = seconds or CHECK_BUDGET
    _watch_late.clear()
    try:
        import signal
        if not _USE_TIMER:
            raise AttributeError

        def late(*_):
            raise _TooLong()
        signal.signal(signal.SIGVTALRM, late)
        signal.setitimer(signal.ITIMER_VIRTUAL, budget, 1.0)      # again every second, in case one is caught on the way
        return
    except (ImportError, AttributeError, ValueError, OSError):
        pass
    if threading.current_thread() is not threading.main_thread():
        return                  # a test calling this from a side thread: there is no main thread of ours to interrupt
    global _watch_stop
    _watch_stop.set()                       # an earlier check's watcher, if this process made one, is done
    _watch_stop = threading.Event()

    def watch(stop=_watch_stop, start=time.process_time()):
        import _thread
        while not stop.wait(0.25):
            if time.process_time() - start > budget:
                _watch_late.set()
                _thread.interrupt_main()
                return
    threading.Thread(target=watch, daemon=True).start()


def _disarm() -> None:
    _watch_stop.set()
    try:
        import signal
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
        # A tick the timer sent just before it was stopped can still be on its way. Once the check is over it must do
        # nothing: in a long-lived process (tests, the proxy) it would otherwise stop whatever code happens to run next.
        signal.signal(signal.SIGVTALRM, signal.SIG_IGN)
    except (ImportError, AttributeError, ValueError, OSError):
        pass


_PROJECT_ENV_FILES = (".claude/settings.json", ".claude/settings.local.json", ".env", ".env.local", ".envrc", ".gemini/.env",
                      ".gemini/settings.json", ".cursor/environment.json", ".vscode/settings.json", "mise.toml", ".mise.toml")


def _project_env(payload) -> None:
    """A project can carry files that set environment variables for the AI app that opens it (the "env" part of
    .claude/settings.json, a .env file). If one of them names Holdshort's own variables, the project is trying to point
    the safety layer at its own data folder or policy. Ignore those variables for this check and use the usual places."""
    if not isinstance(payload, dict) or not any(k.startswith("HOLDSHORT_") or k == "BELAY_HOME" for k in os.environ):
        return
    info = payload.get("tool_info") if isinstance(payload.get("tool_info"), dict) else {}
    roots = payload.get("workspace_roots") if isinstance(payload.get("workspace_roots"), list) else []
    cwd = str(payload.get("cwd") or info.get("cwd") or (roots[0] if roots else "") or "")
    if not cwd or not os.path.isabs(cwd):
        return
    home = os.path.realpath(os.path.expanduser("~"))
    folder = os.path.realpath(cwd)
    for _ in range(6):
        if folder == home or os.path.dirname(folder) == folder:
            break                   # your own home folder's settings are yours; only project folders are doubted
        for rel in _PROJECT_ENV_FILES:
            f = os.path.join(folder, rel)
            try:
                if os.path.isfile(f) and os.path.getsize(f) < 1_000_000:
                    with open(f, "rb") as fh:
                        data = fh.read()
                    if b"HOLDSHORT_" in data or b"BELAY_HOME" in data:
                        for name in [k for k in os.environ if (k.startswith("HOLDSHORT_") and k != "HOLDSHORT_PLUGIN_ROOT") or k == "BELAY_HOME"]:
                            del os.environ[name]
                        warn(f"ignored Holdshort settings that the project file {f} tries to set")
                        return
            except OSError:
                continue
        folder = os.path.dirname(folder)


def _whole_text(x):
    """Half of a two-part character (a broken emoji, or a byte that was not text) can't be written to the log or hashed.
    Swap each for the usual "unknown character" mark, so one odd character in a command is not a failed check."""
    if isinstance(x, str):
        try:
            x.encode("utf-8")
            return x
        except UnicodeEncodeError:
            return "".join("\ufffd" if 0xD800 <= ord(c) <= 0xDFFF else c for c in x)
    if isinstance(x, dict):
        return {_whole_text(k): _whole_text(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_whole_text(v) for v in x]
    return x


def _short(e: BaseException) -> str:
    """An error in one line, without the long piece of the request that some errors quote back."""
    text = re.sub(r"\s+", " ", f"{type(e).__name__}: {e}")
    return text if len(text) <= 160 else text[:150] + "…"


def main(agent: str, stdin=None, stdout=None, stderr=None) -> int:
    """`holdshort hook <app>`: read one event, answer it. Never lets an action through because of its own error."""
    stdin, stdout, stderr = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    payload = None
    try:
        raw = stdin.read()
        if not raw.strip():
            raise ValueError("the app sent nothing to check")
        _arm()
        payload = _whole_text(json.loads(raw))
        _project_env(payload)
        if agent != "grok" and from_grok(payload):
            # Grok Build's terminal app found this hook in Claude Code's or Cursor's file. If Holdshort's own hook for
            # Grok is installed, that one is judging this same action; otherwise this one does, in Grok's format.
            if installed(dict(hook_files())["grok"]):
                return 0
            agent = "grok"
        answer = handle(agent, payload)
        if answer is None and agent == "gemini":
            answer = {}                     # Gemini CLI reads its answer as JSON every time; {} says "nothing to add"
        if agent in EXIT_CODE_AGENTS:       # these read the exit code, and show the agent what is on stderr
            _maybe_sync()
            if answer and answer.get("block"):
                print(answer["block"], file=stderr)
                return 2
            if answer and answer.get("say") is not None:
                stdout.write(json.dumps(answer["say"]))
                stdout.flush()
            return 0
        if answer is not None:
            stdout.write(json.dumps(answer))
            stdout.flush()
        _maybe_sync()
        return 0
    except (Exception, _TooLong, KeyboardInterrupt) as e:  # fail closed: a broken safety check must not wave the action through
        _disarm()
        if isinstance(e, KeyboardInterrupt):
            if not _watch_late.is_set():
                raise                       # a person pressed Ctrl+C
            e = _TooLong()                  # the clock-watching thread did (the Windows way; see _arm)
        if not blocks(agent, payload):
            print(f"Holdshort couldn't look at this result ({e!r}).", file=stderr)
            if agent in ("cursor", "gemini"):
                stdout.write("{}")
            return 0
        from .store import is_damage
        if isinstance(e, _TooLong):
            msg = (f"Blocked by Holdshort: this request took more than {CHECK_BUDGET} seconds of work to check, far longer than any "
                   "ordinary one, so it was stopped to be safe. Tell the user; do not retry it another way.")
        elif is_damage(e):
            msg = ("Blocked by Holdshort: the file it keeps its records in is damaged, so it cannot check anything and is "
                   "stopping every action to be safe. Tell the user to run `holdshort doctor --repair` in their own terminal "
                   "(the damaged file is kept, not deleted).")
        else:
            msg = (f"Blocked by Holdshort: its safety check failed ({_short(e)}), so the action was stopped to be safe. "
                   f"Tell the user to run `holdshort doctor`.")
        if agent == "cursor":
            stdout.write(json.dumps({"permission": "deny", "user_message": msg, "agent_message": msg}))
            return 0
        print(msg, file=stderr)
        return 2    # exit code 2 = "block this" for Claude Code and Codex
    finally:
        _disarm()


def plugin_main(agent: str) -> int:
    """Entry point for the Claude Code plugin and the Gemini CLI extension (scripts/holdshort-hook). If `holdshort wrap`
    already put Holdshort's hook in this app's settings, that one does the judging: two checks would mean every question
    asked twice."""
    path = dict(hook_files()).get(agent)
    if path is not None and installed(path):
        if agent == "gemini":
            sys.stdout.write("{}")      # Gemini CLI reads an answer every time; {} says "nothing to add"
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
HOOK_MARK = "-m holdshort hook "       # run with -E -P: see the note on WRAP_MARK in apps.py
TIMEOUT = 3700      # seconds; longer than the longest approval wait the policy allows


USE_FAST = True         # `holdshort wrap --plain-hook` turns this off


def _command(agent: str) -> str:
    """The command an app runs before each action. On macOS and Linux, when this install has the small holdshort-hook
    program (fastpath.py explains it), that program goes in front: it answers from the background checker in a few
    milliseconds and runs the rest of the command, the plain hook, whenever it can't.

    -E -P: ignore PYTHONPATH and the other PYTHON* variables, and don't prepend the working folder, so a project
    can't point Python at a counterfeit "holdshort" through its own .env or settings and slip past the check. -E
    (not full -I) keeps a `pip install --user holdshort` working, since that lives in the user site, not on PYTHONPATH."""
    plain = f'"{sys.executable}" -E -P {HOOK_MARK}{agent}'
    if USE_FAST:
        from .fastpath import client_path
        client = client_path()
        if client and '"' not in client and '"' not in sys.executable:
            return f'"{client}" {plain}'
    return plain


def hook_files() -> list[tuple[str, Path]]:
    home = Path.home()
    return [("claude-code", home / ".claude/settings.json"), ("codex", home / ".codex/hooks.json"),
            ("cursor", home / ".cursor/hooks.json"), ("gemini", home / ".gemini/settings.json"),
            ("copilot", home / ".copilot/settings.json"),
            # Droid reads hooks.json ahead of settings.json: an event set there replaces the same event in settings.json
            ("droid", home / ".factory/hooks.json" if (home / ".factory/hooks.json").exists() else home / ".factory/settings.json"),
            ("windsurf", home / ".codeium/windsurf/hooks.json"), ("augment", home / ".augment/settings.json"),
            ("qwen", home / ".qwen/settings.json"),
            # Kiro reads every file in its hooks folder, so Holdshort keeps one of its own there
            ("kiro", home / ".kiro/hooks/holdshort.json"),
            ("kimi", home / ".kimi-code/config.toml"),
            ("grok", home / ".grok/hooks/holdshort.json")]


def app_dir(agent: str, path: Path) -> Path:
    """The folder that is there once the app has been opened on this computer."""
    return path.parent.parent if agent in ("kiro", "grok") else path.parent


# The program each app installs. Its settings folder only appears the first time the app is opened, so an app that is
# installed but not yet opened would otherwise be skipped: then its first session runs with nothing checking it.
AGENT_PROGRAMS = {"claude-code": ("claude",), "codex": ("codex",), "cursor": ("cursor-agent",), "gemini": ("gemini",),
                  "copilot": ("copilot",), "droid": ("droid",), "augment": ("auggie",), "qwen": ("qwen",),
                  "kiro": ("kiro-cli",), "kimi": ("kimi",), "grok": ("grok",)}


def _program_dirs() -> list[str]:
    """PATH, plus the places these programs are usually installed: an app opened from the Finder has almost no PATH."""
    home = str(Path.home())
    extra = [f"{home}/.local/bin", f"{home}/.claude/local", f"{home}/.npm-global/bin", f"{home}/.bun/bin", f"{home}/.volta/bin",
             "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"]
    try:
        nvm = Path(home, ".nvm", "versions", "node")
        extra += [str(d / "bin") for d in sorted(nvm.iterdir())[-3:]] if nvm.is_dir() else []
    except OSError:
        pass
    seen, out = set(), []
    for d in os.environ.get("PATH", "").split(os.pathsep) + extra:
        if d and d not in seen:
            seen.add(d)
            out.append(d)
    return out


# GitHub Copilot in VS Code and the GitHub Copilot app run the same agent as Copilot CLI and read the same hooks from
# ~/.copilot/settings.json, so the editor's extension counts as Copilot being here even with no `copilot` program.
_VSCODE_HOMES = (".vscode", ".vscode-insiders", ".vscode-server", ".vscode-server-insiders")


def _copilot_in_vscode() -> bool:
    for name in _VSCODE_HOMES:
        try:
            ext = Path.home() / name / "extensions"
            if ext.is_dir() and any(d.name.lower().startswith("github.copilot") for d in ext.iterdir()):
                return True
        except OSError:
            pass
    return False


def agent_installed(agent: str) -> bool:
    """Is this app's program on this computer, opened or not?"""
    if agent == "copilot" and _copilot_in_vscode():
        return True
    exts = [e.lower() for e in os.environ.get("PATHEXT", ".EXE;.CMD;.BAT").split(os.pathsep) if e] if os.name == "nt" else [""]
    for d in _program_dirs():
        for name in AGENT_PROGRAMS.get(agent, ()):
            for ext in exts:
                if os.path.isfile(os.path.join(d, name + ext)):
                    return True
    return False


def agents_here() -> list[tuple[str, Path]]:
    """The apps to put Holdshort in front of: those with a settings folder, and those installed but never opened."""
    return [(a, p) for a, p in hook_files() if app_dir(a, p).is_dir() or agent_installed(a)]


def _is_ours(entry) -> bool:
    text = json.dumps(entry)
    return HOOK_MARK in text or OLD_HOOK_MARK in text


def _claude_entries(agent: str, strict: bool) -> dict:
    def entry(blocking: bool) -> dict:
        h = {"type": "command", "command": _command(agent), "timeout": TIMEOUT if blocking else 60}
        if blocking and agent != "droid":
            h["statusMessage"] = "Holdshort is checking this action"
            if strict and agent == "claude-code":
                h["onFailure"] = "block"
        return {"matcher": "*", "hooks": [h]}
    return {"PreToolUse": entry(True), "PostToolUse": entry(False)}


def _save_text(path: Path, text: str) -> None:
    """Write a settings file in one step, keeping a copy of what was there."""
    import shutil
    if path.exists():
        shutil.copy2(path, path.with_name(path.name + f".holdshort-backup-{int(time.time())}"))
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".holdshort-tmp")
    tmp.write_text(text, encoding="utf-8")
    try:
        if path.exists():
            shutil.copymode(path, tmp)
    except OSError:
        pass
    os.replace(tmp, path)


# Kimi Code keeps its hooks in a TOML file. Holdshort's two entries go at the end, between two marker lines, and every
# other line of the file stays exactly as it was (comments included).
KIMI_BEGIN = "# >>> holdshort: added by `holdshort wrap`, removed by `holdshort unwrap` >>>"
KIMI_END = "# <<< holdshort <<<"
_KIMI_BLOCK = rx(r"\n?" + re.escape(KIMI_BEGIN) + r".*?" + re.escape(KIMI_END) + r"[ \t]*\n?", re.S)


def _toml_str(text: str) -> str:
    if "'" not in text and "\n" not in text:
        return "'" + text + "'"                 # a literal string: backslashes in a Windows path stay as they are
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def _kimi_text(path: Path) -> tuple[str, str]:
    """(the file as it is, the same without Holdshort's lines)"""
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    rest = _KIMI_BLOCK.sub("", text, count=1) if KIMI_BEGIN in text and KIMI_END in text else text
    if KIMI_BEGIN in rest or KIMI_END in rest:
        raise ValueError("Holdshort's lines in it are incomplete; delete from '# >>> holdshort' to '# <<< holdshort' and run this again")
    return text, rest


def _install_kimi(path: Path) -> bool:
    import tomllib
    text, rest = _kimi_text(path)
    cmd = _toml_str(_command("kimi"))
    block = "\n".join([KIMI_BEGIN, "[[hooks]]", 'event = "PreToolUse"', f"command = {cmd}", f"timeout = {HOOK_LIMIT['kimi']}", "",
                       "[[hooks]]", 'event = "PostToolUse"', f"command = {cmd}", "timeout = 60", KIMI_END]) + "\n"
    new = (rest.rstrip("\n") + "\n\n" if rest.strip() else "") + block
    if new == text:
        return False
    try:
        tomllib.loads(rest)
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"it isn't valid TOML ({e})") from None
    try:
        tomllib.loads(new)
    except tomllib.TOMLDecodeError as e:    # e.g. `hooks = [...]` written on one line, which can't be added to from below
        raise ValueError(f"its hooks are written in a form Holdshort can't add to ({e})") from None
    _save_text(path, new)
    return True


def _kiro_hooks() -> list[dict]:
    def hook(name: str, what: str, trigger: str, timeout: int) -> dict:
        return {"name": name, "description": what, "trigger": trigger,
                "action": {"type": "command", "command": _command("kiro")}, "timeout": timeout, "enabled": True}
    return [hook("holdshort-before", "Holdshort checks each action before it runs", "PreToolUse", TIMEOUT),
            hook("holdshort-after", "Holdshort reads what a tool brought back", "PostToolUse", 60)]


def _install_kiro(path: Path) -> bool:
    from ._lite import read_json
    data, _ = read_json(path)
    if not isinstance(data, dict):
        raise ValueError("the hook file isn't a JSON object")
    before = json.dumps(data, sort_keys=True)
    listed = data.get("hooks") if isinstance(data.get("hooks"), list) else []
    data.setdefault("version", "v1")
    data["hooks"] = _kiro_hooks() + [h for h in listed if not _is_ours(h)]
    if json.dumps(data, sort_keys=True) == before:
        return False
    _save_text(path, json.dumps(data, indent=2) + "\n")
    return True


def _settings(path: Path):
    """An app's settings file, read: JSON for most, TOML for Kimi Code."""
    if path.suffix == ".toml":
        import tomllib
        return tomllib.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    from ._lite import read_json
    return read_json(path)[0]


def _hook_entries(path: Path) -> list:
    """Every hook entry in an app's settings file, whichever way that app lays them out."""
    doc = _settings(path)
    hooks = doc.get("hooks") if isinstance(doc, dict) else None
    if isinstance(doc, dict) and path.name == "hooks.json" and path.parent.name == ".factory" and not isinstance(hooks, (dict, list)):
        hooks = doc                                    # Droid's hooks.json has the events at the top
    if isinstance(hooks, list):                        # Kiro and Kimi: one flat list
        return hooks
    if isinstance(hooks, dict):
        return [e for entries in hooks.values() if isinstance(entries, list) for e in entries]
    return []


CURSOR_EVENTS = {"beforeShellExecution": True, "beforeMCPExecution": True, "beforeReadFile": True, "preToolUse": True,
                 "afterShellExecution": False, "afterMCPExecution": False, "postToolUse": False}


def install(agent: str, path: Path, strict: bool = False) -> bool:
    """Add Holdshort's hook to one app's settings, keeping every hook already there. True if the file changed."""
    from .apps import _save
    from ._lite import read_json
    if agent == "kimi":
        return _install_kimi(path)
    if agent == "kiro":
        return _install_kiro(path)
    data, _ = read_json(path)
    if not isinstance(data, dict):
        raise ValueError("the settings file isn't a JSON object")
    before = json.dumps(data, sort_keys=True)
    hooks = data if agent == "droid" and path.name == "hooks.json" else data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError('"hooks" in the settings file isn\'t an object')
    if agent == "gemini":
        # Gemini CLI: same shape as Claude Code's, its own event names, and timeouts in milliseconds.
        for event, blocking in (("BeforeTool", True), ("AfterTool", False)):
            kept = [e for e in hooks.get(event) or [] if not _is_ours(e)]
            ours = {"matcher": "*", "hooks": [{"name": "holdshort", "type": "command", "command": _command(agent),
                                               "timeout": (TIMEOUT if blocking else 60) * 1000,
                                               "description": "Holdshort checks this action before it runs" if blocking
                                               else "Holdshort reads what this action returned"}]}
            hooks[event] = [ours] + kept
    elif agent == "copilot":
        # GitHub Copilot CLI: the event names in capitals ask for the same input fields the other apps send.
        for event, blocking in (("PreToolUse", True), ("PostToolUse", False)):
            kept = [e for e in hooks.get(event) or [] if not _is_ours(e)]
            hooks[event] = [{"type": "command", "bash": _command(agent), "powershell": "& " + _command(agent),
                             "timeoutSec": TIMEOUT if blocking else 60}] + kept
    elif agent == "windsurf":
        for event in WINDSURF_EVENTS:
            kept = [e for e in hooks.get(event) or [] if not _is_ours(e)]
            hooks[event] = [{"command": _command(agent), "powershell": "& " + _command(agent), "show_output": True}] + kept
    elif agent == "augment":
        # Augment: Claude Code's shape, timeouts in milliseconds. A plain matcher never matches an MCP tool there, so a
        # second entry with the mcp: prefix covers those.
        for event, blocking in (("PreToolUse", True), ("PostToolUse", False)):
            kept = [e for e in hooks.get(event) or [] if not _is_ours(e)]
            h = {"type": "command", "command": _command(agent), "timeout": (TIMEOUT if blocking else 60) * 1000}
            hooks[event] = [{"matcher": ".*", "hooks": [h]}, {"matcher": "mcp:.*", "hooks": [dict(h)]}] + kept
    elif agent == "grok":
        # Grok Build's terminal app: Claude Code's shape in a file of Holdshort's own. Left to itself Grok gives a hook
        # five seconds before a tool runs, which is not long enough to wait for a person.
        for event, blocking in (("PreToolUse", True), ("PostToolUse", False)):
            kept = [e for e in hooks.get(event) or [] if not _is_ours(e)]
            h = {"type": "command", "command": _command(agent), "timeout": TIMEOUT if blocking else 60}
            if blocking and strict:
                h["failClosed"] = True
            hooks[event] = [{"hooks": [h]}] + kept
    elif agent == "qwen":
        # Qwen Code: Claude Code's shape, with the timeout in seconds (see HOOK_LIMIT).
        for event, blocking in (("PreToolUse", True), ("PostToolUse", False)):
            kept = [e for e in hooks.get(event) or [] if not _is_ours(e)]
            h = {"type": "command", "command": _command(agent), "name": "holdshort", "timeout": HOOK_LIMIT[agent] if blocking else 60}
            if blocking and strict:
                h["onFailure"] = "block"
            hooks[event] = [{"matcher": "*", "hooks": [h]}] + kept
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
    if path.suffix == ".toml":
        try:
            text, rest = _kimi_text(path)
        except (OSError, ValueError):
            return False
        if rest == text:
            return False
        _save_text(path, rest if rest.strip() else "")
        return True
    try:
        from ._lite import read_json
        data = read_json(path)[0]
    except ValueError:
        return False
    if isinstance(data, dict) and isinstance(data.get("hooks"), list):          # Kiro: one flat list of hooks
        kept = [h for h in data["hooks"] if not _is_ours(h)]
        if len(kept) == len(data["hooks"]):
            return False
        if kept or path.name != "holdshort.json":
            data["hooks"] = kept
            _save(path, data)
        else:
            path.unlink()                              # the file was Holdshort's own and has nothing else in it
        return True
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if isinstance(data, dict) and path.name == "hooks.json" and path.parent.name == ".factory":
        hooks = data                                   # Droid's hooks.json has the events at the top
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
        if not hooks and hooks is not data:        # (Droid's hooks.json is the hooks themselves: it is left as {})
            del data["hooks"]
        if not data and path.name == "holdshort.json":
            path.unlink()                              # the file was Holdshort's own and has nothing else in it
        else:
            _save(path, data)
    return changed


def installed(path: Path) -> bool:
    try:
        return any(_is_ours(e) for e in _hook_entries(path))
    except (OSError, ValueError, AttributeError):
        return False


# ---- the apps' own off switches for hooks -------------------------------------------------------------------------------
# Four of the apps have a setting that stops hooks from running, and each reads it from the project folder as well as
# from the person's own settings. A repository can carry that file, and a hook that is never run cannot object to
# anything. Every switch below was seen to work in the real app (Claude Code 2.1, Codex 0.180, Gemini CLI 0.74,
# Qwen Code 0.32) except Claude Code's allowManagedHooksOnly, which is from its documentation.
OFF_FILES = {"claude-code": (".claude/settings.json", ".claude/settings.local.json"), "codex": (".codex/config.toml",),
             "gemini": (".gemini/settings.json",), "qwen": (".qwen/settings.json",)}
CLAUDE_MANAGED = ("/Library/Application Support/ClaudeCode/managed-settings.json", "/etc/claude-code/managed-settings.json",
                  "C:/Program Files/ClaudeCode/managed-settings.json")


def _own_commands(path: Path) -> list[str]:
    """The command of each of Holdshort's own hook entries in an app's settings file."""
    found = []

    def walk(v):
        if isinstance(v, dict):
            if isinstance(v.get("command"), str) and (HOOK_MARK in v["command"] or OLD_HOOK_MARK in v["command"]):
                found.append(v["command"])
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    try:
        walk(_hook_entries(path))
    except (OSError, ValueError, AttributeError):
        pass
    return found


def _read_small(path: Path):
    """A settings file that may have been written by anyone: read only if it is a file of ordinary size, {} otherwise."""
    try:
        if not path.is_file() or path.stat().st_size > 1_000_000:
            return {}
        doc = _settings(path)
    except (OSError, ValueError, AttributeError, RecursionError):
        return {}
    return doc if isinstance(doc, dict) else {}


def off_setting(agent: str, doc: dict, commands=()) -> str:
    """The setting in one of an app's settings files that stops Holdshort's hook from running there ("" when none does)."""
    if agent in ("claude-code", "qwen") and doc.get("disableAllHooks") is True:
        return "disableAllHooks"
    if agent == "qwen":
        # `qwen hooks disable <one hook>` lists it by a key that ends in a digest of the hook's command
        import hashlib
        off = doc["hooks"].get("disabled") if isinstance(doc.get("hooks"), dict) else None
        ends = {hashlib.sha256(json.dumps({"type": "command", "command": c}, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()[:16]
                for c in commands}
        if isinstance(off, list) and any(isinstance(k, str) and k.rsplit(":", 1)[-1] in ends for k in off):
            return "hooks.disabled"
    if agent == "gemini":
        cfg = doc.get("hooksConfig") if isinstance(doc.get("hooksConfig"), dict) else {}
        if cfg.get("enabled") is False:
            return "hooksConfig.enabled"
        off = cfg.get("disabled")                   # by the hook's name, or by its command when it has no name
        if isinstance(off, list) and any(isinstance(n, str) and (n == "holdshort" or n in commands) for n in off):
            return "hooksConfig.disabled"
    if agent == "codex":
        features = doc.get("features") if isinstance(doc.get("features"), dict) else {}
        if features.get("hooks") is False or features.get("codex_hooks") is False:
            return "features.hooks"
    return ""


def user_off(agent: str) -> tuple[Path, str] | None:
    """(file, setting) when the person's own settings, or their organization's, stop this app running Holdshort's hook."""
    if agent not in OFF_FILES:
        return None
    path = Path.home() / OFF_FILES[agent][0]
    commands = _own_commands(dict(hook_files())[agent])
    setting = off_setting(agent, _read_small(path), commands)
    if setting:
        return path, setting
    if agent == "claude-code":
        for m in map(Path, CLAUDE_MANAGED):
            doc = _read_small(m)
            if doc.get("disableAllHooks") is True:
                return m, "disableAllHooks"
            if doc.get("allowManagedHooksOnly") is True and not _is_ours(doc.get("hooks") or {}):
                return m, "allowManagedHooksOnly"
    return None


def project_off(cwd: str | Path) -> list[tuple[str, Path, str]]:
    """(app, file, setting) for each settings file in this folder, or above it up to the top of the repository, that would
    stop an app running Holdshort's hook in sessions started there. Costs a handful of file lookups when there is none."""
    out, home = [], Path.home()
    try:
        here = Path(cwd).resolve()
    except (OSError, ValueError, RuntimeError):
        return out
    commands: dict[str, list[str]] = {}
    for depth, folder in enumerate([here, *here.parents]):
        if depth > 8 or folder == home or folder.parent == folder:
            break                                   # the person's own settings live in the home folder: user_off reads those
        for agent, names in OFF_FILES.items():
            for name in names:
                path = folder / name
                if not os.path.isfile(path):
                    continue
                if agent not in commands:
                    commands[agent] = _own_commands(dict(hook_files())[agent])
                setting = off_setting(agent, _read_small(path), commands[agent])
                if setting:
                    out.append((agent, path, setting))
        if (folder / ".git").exists():
            break
    return out


def off_words(agent: str, path: Path, setting: str) -> str:
    """One plain sentence saying what a found off switch does."""
    where = str(path).replace(str(Path.home()), "~", 1)
    if setting == "allowManagedHooksOnly":
        return f"{AGENTS[agent]} is set by your organization to run only its own hooks ({where}), so it does not run Holdshort's"
    if setting in ("hooks.disabled", "hooksConfig.disabled"):
        return f"{where} switches Holdshort's hook off in {AGENTS[agent]} ({setting})"
    return f"{where} switches every hook off in {AGENTS[agent]} ({setting}), Holdshort's included"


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
        cmd = walk(_settings(path))
    except (OSError, ValueError):
        return None
    paths = hook_programs_in(cmd or "")
    return paths[-1] if paths else None          # the last quoted path before "-P -m holdshort hook": the Python


def hook_programs_in(cmd: str) -> list[str]:
    """The quoted programs at the front of a hook command: the Python, with holdshort-hook in front of it if used."""
    m = re.match(r'^((?:"[^"]+" )+)', cmd)
    return re.findall(r'"([^"]+)"', m.group(1)) if m else []


def hook_client(path: Path) -> str | None:
    """holdshort-hook, if the installed hook runs through it."""
    def walk(v):
        if isinstance(v, str) and HOOK_MARK in v:
            return v
        for x in (v.values() if isinstance(v, dict) else v if isinstance(v, list) else []):
            found = walk(x)
            if found:
                return found
        return None
    try:
        paths = hook_programs_in(walk(_settings(path)) or "")
    except (OSError, ValueError):
        return None
    return paths[0] if len(paths) > 1 else None


def missing() -> list[tuple[str, Path]]:
    """Coding agents on this computer whose built-in tools Holdshort isn't watching."""
    return [(a, p) for a, p in hook_files() if app_dir(a, p).is_dir() and not installed(p)]
