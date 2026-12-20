"""Plain-English risk rating for MCP tools and individual calls."""
from __future__ import annotations

import json
import re
from ._lite import rx

# Word lists are matched against tool names split on _ - . and camelCase,
# plus the tool description.
HIGH = {
    "delete": "can delete things", "remove": "can delete things", "drop": "can delete data",
    "destroy": "can delete things", "purge": "can delete things", "truncate": "can delete data",
    "send": "can send messages for you", "email": "can send email for you", "reply": "can send messages for you",
    "post": "can post publicly for you", "publish": "can publish for you", "tweet": "can post publicly for you",
    "transfer": "can move money or data", "pay": "can spend money", "payment": "can spend money",
    "purchase": "can spend money", "buy": "can spend money", "order": "can place orders", "charge": "can spend money",
    "refund": "can move money", "withdraw": "can move money", "wire": "can move money",
    "execute": "can run code or commands", "exec": "can run code or commands", "run": "can run code or commands",
    "shell": "can run commands on your computer", "bash": "can run commands on your computer",
    "command": "can run commands", "eval": "can run code", "sudo": "can run commands as admin",
    "share": "can share your files with others", "invite": "can give others access",
    "grant": "can change who has access", "permission": "can change who has access",
    "password": "touches passwords", "credential": "touches credentials", "secret": "touches secrets",
    "token": "touches access tokens", "deploy": "can change live systems", "merge": "can change shared code",
    "push": "can change shared code", "force": "can override safety checks",
}
MEDIUM = {
    "write": "can change files", "edit": "can change files", "update": "can change data", "modify": "can change data",
    "create": "can create things", "upload": "can upload files", "move": "can move files", "rename": "can rename files",
    "set": "can change settings", "save": "can change files", "insert": "can change data", "patch": "can change data",
    "commit": "can change code", "schedule": "can create calendar events", "book": "can make bookings",
    "fetch": "can reach the internet", "browse": "can reach the internet", "navigate": "can reach the internet",
    "http": "can reach the internet", "request": "can reach the internet", "download": "can download files",
}

# Argument patterns that make a single call risky no matter which tool it is.
DANGEROUS_ARGS = [
    (rx(r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r", re.I), "deletes files recursively (rm -rf)"),
    (rx(r"(curl|wget)[^|;&]*\|\s*(ba|z)?sh\b", re.I), "downloads and runs a script"),
    (rx(r"\b(drop|truncate)\s+(table|database)\b", re.I), "deletes a database table"),
    (rx(r"\bdelete\s+from\s+\w+\s*(;|$)", re.I), "deletes every row in a table"),
    (rx(r"\bmkfs\b|\bdd\s+if=", re.I), "can wipe a disk"),
    (rx(r"chmod\s+-R\s+777", re.I), "makes files world-writable"),
    # [/\\]+ and not "/": a Windows path arrives with backslashes, doubled once it is inside JSON
    (rx(r"(id_(rsa|ed25519)(?!\.pub)\b|\.aws([/\\]+(credentials|sso|cli)|[/\\]*(?=[\s\"']|\\+[\"']|$))|\.ssh[/\\]+(?![/\\]|known_hosts\b|[\w.\-]*\.pub\b)|\.env\b|\.npmrc|\.pypirc"
                r"|\.config[/\\]+gcloud|\.azure[/\\]+|\.oci[/\\]+|\.terraform\.d[/\\]+credentials|\.cargo[/\\]+credentials|\.gem[/\\]+credentials)", re.I), "touches secret or key files"),
    (rx(r"\b(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})"),
     "contains what looks like a secret key"),
]

_SPLIT = rx(r"[_\-.\s/:]+|(?<=[a-z])(?=[A-Z])")


def _words(text: str) -> list[str]:
    return [w.lower() for w in _SPLIT.split(text or "") if w]


def rate_tool(name: str, description: str = "", annotations: dict | None = None) -> tuple[str, str]:
    """Return (risk, why) for a tool, where risk is low | medium | high."""
    ann = annotations or {}
    words = _words(name)
    desc_words = set(_words(description)[:60])

    reasons: list[str] = []
    level = "low"
    for w in words:
        if w in HIGH:
            level = "high"
            reasons.append(HIGH[w])
    if level != "high":
        for w in words:
            if w in MEDIUM:
                level = "medium"
                reasons.append(MEDIUM[w])
    # Descriptions can raise but never lower the rating.
    if level == "low":
        for w in desc_words:
            if w in HIGH:
                level = "medium"
                reasons.append(HIGH[w] + " (per its description)")
                break
    # MCP tool annotations are hints from the server author.
    if ann.get("destructiveHint") is True and level != "high":
        level = "high"
        reasons.append("its author marks it destructive")
    if ann.get("readOnlyHint") is True and level == "medium" and not reasons_are_internet(reasons):
        level = "low"
        reasons = ["its author marks it read-only"]
    if level == "low" and not reasons:
        reasons.append("looks read-only")
    # de-duplicate, keep order
    seen, why = set(), []
    for r in reasons:
        if r not in seen:
            seen.add(r)
            why.append(r)
    return level, "; ".join(why)


def reasons_are_internet(reasons: list[str]) -> bool:
    return any("internet" in r for r in reasons)


_SEP = r"[/\\\\]+"   # a path separator as it appears in JSON: / or an escaped backslash
_SEP1 = r"[/\\\\]"


def _rxl(pattern: str, flags: int = 0):
    """A pattern that begins an alternative with "one or more separators" re-reads a long run of slashes from every
    position in it. For a search, "one separator" at the front finds exactly the same places in one pass."""
    return rx(pattern.replace("|" + _SEP, "|" + _SEP1).replace("(?:" + _SEP, "(?:" + _SEP1), flags)
# Files that run by themselves later (a new terminal, a login, a git command, a scheduled job). Changing
# one is how a tricked agent gets code running outside Holdshort, so a change always goes to a person.
AUTORUN = _rxl(
    r"(?:^|[/\\\\\"'\s])\.(?:bashrc|bash_profile|bash_login|bash_logout|bash_aliases|zshrc|zshenv|zprofile|zlogin|zlogout|"
    r"profile|cshrc|tcshrc|kshrc|xinitrc|xprofile|xsessionrc|envrc|gitconfig)\b"
    r"|config\.fish\b|" + _SEP + r"fish" + _SEP + r"conf\.d" + _SEP +
    r"|" + _SEP + r"etc" + _SEP + r"(?:profile|zsh|bash\.bashrc|rc\.local|sudoers|crontab|cron\.|init\.d|systemd|ld\.so\.preload|passwd|shadow)"
    r"|" + _SEP + r"var" + _SEP + r"spool" + _SEP + r"cron"
    r"|Library" + _SEP + r"Launch(?:Agents|Daemons)" + _SEP +
    r"|\.config" + _SEP + r"(?:autostart|systemd)" + _SEP +
    r"|\.git" + _SEP + r"(?:hooks" + _SEP + r"|config\b)"
    r"|Start Menu" + _SEP + r"Programs" + _SEP + r"Startup"
    r"|(?:Microsoft\.PowerShell_)?profile\.ps1\b"
    r"|\b(?:site|user)customize\.py\b"
    r"|(?:site-packages|dist-packages|getusersitepackages|getsitepackages|USER_SITE)[^\n]{0,300}\.pth\b"
    r"|\.aws" + _SEP + r"config\b", re.I)
# an editor task that starts by itself when the folder is opened
EDITOR_AUTORUN = rx(r"\.vscode[/\\]+tasks\.json")
AUTORUN_WHY = "changes a file that runs by itself later (at login, in a new terminal, or when git runs)"
SECRET_STORES = _rxl(
    r"(?:^|[/\\\\\"'\s])\.(?:netrc|git-credentials|pgpass|kube" + _SEP + r"config|docker" + _SEP + r"config\.json|gnupg" + _SEP + r")"
    r"|id_(?:ecdsa|dsa)\b|application_default_credentials\.json|" + _SEP + r"gh" + _SEP + r"hosts\.yml"
    r"|\.keychain(?:-db)?\b|" + _SEP + r"(?:Login Data|Cookies(?:\.sqlite)?)(?=\")|wallet\.dat\b"
    r"|rclone\.conf\b|\.m2" + _SEP + r"settings(?:-security)?\.xml|sops" + _SEP + r"age" + _SEP + r"keys\.txt|\.age" + _SEP + r"|\.vault-token\b"
    r"|\.s3cfg\b|\.boto\b|\.my\.cnf\b|\.terraformrc\b|credentials\.tfrc\.json|doctl" + _SEP + r"config\.yaml|\.composer" + _SEP + r"auth\.json"
    r"|\.gradle" + _SEP + r"gradle\.properties|filezilla" + _SEP + r"|\.subversion" + _SEP + r"auth|\.ethereum" + _SEP + r"keystore"
    r"|\.config" + _SEP + r"solana|\.electrum" + _SEP + r"|\.password-store" + _SEP + r"|share" + _SEP + r"keyrings" + _SEP + r"|\.config" + _SEP + r"op" + _SEP +
    r"|\.(?:psql|mysql|sqlite|rediscli)_history\b", re.I)

_READ_WORDS = {"read", "get", "list", "search", "find", "show", "view", "cat", "head", "tail", "stat", "info", "tree"}


def only_reads(tool: str, annotations: dict | None) -> bool:
    """True when we are confident the tool only reads: its author says so, or its name starts with a read word."""
    if (annotations or {}).get("readOnlyHint") is True:
        return True
    words = _words(tool)
    return bool(words) and words[0] in _READ_WORDS and not any(w in HIGH or w in MEDIUM for w in words)


def rate_call(args: dict, writes: bool = True) -> list[str]:
    """Return reasons a specific call's arguments look dangerous (empty if none).
    `writes` is False only for tools we are confident just read; reading a shell profile is harmless."""
    blob = json.dumps(args or {}, default=str)
    found = []
    for pattern, why in DANGEROUS_ARGS:
        if pattern.search(blob):
            found.append(why)
    if SECRET_STORES.search(blob) and "touches secret or key files" not in found:
        found.append("touches secret or key files")
    if writes and (AUTORUN.search(blob) or (EDITOR_AUTORUN.search(blob) and "folderOpen" in blob)):
        found.append(AUTORUN_WHY)
    return found
