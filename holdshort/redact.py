"""Mask secrets before anything is written to disk or sent to a webhook."""
from __future__ import annotations

import re
from ._lite import rx

SECRET_PATTERNS = [
    rx(r"\bAKIA[0-9A-Z]{16}\b"),                                  # AWS access key id
    rx(r"\b(sk|rk|pk)-(live|test|proj|ant)?[-_]?[A-Za-z0-9_\-]{20,}"),  # OpenAI/Stripe/Anthropic-style
    rx(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),                        # GitHub
    rx(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    rx(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),                      # Slack
    rx(r"\bAIza[0-9A-Za-z_\-]{35}\b"),                            # Google API key
    rx(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),  # JWT
    rx(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    rx(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-]{20,}"),
]
SECRET_KEYS = rx(r"(?i)^(password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|access[_-]?token|"
                         r"refresh[_-]?token|auth[_-]?token|token|private[_-]?key|authorization|cookie)$")


# Passwords typed into a command line have no shape of their own; what gives them away is where they sit.
# Each pattern's group 1 is kept, group 2 is the secret.
_VAL = r"""(\"[^\"\n]{1,400}\"|'[^'\n]{1,400}'|[^\s;&|\"'-][^\s;&|\"']{0,400})"""
_PRE = r"(?:^|[\s;&|(])(?:[\w./\\-]*[/\\])?"
_PLACED = [
    rx(r"((?:^|[\s;&|(])(?:export\s+|set\s+|env\s+)?[A-Za-z0-9_]*(?:PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?|_PWD|_PASS)"
       r"[A-Za-z0-9_]*=)(\"[^\"\n]{1,400}\"|'[^'\n]{1,400}'|[^\s;&|\"']{1,400})", re.I),             # PGPASSWORD=... psql, export API_TOKEN=...
    rx(r"(" + _PRE + r"(?:mysql\w*|mariadb\w*|mycli|7z|7za|7zr)\b[^\n;&|]*?\s-p)([^\s;&|\"']{1,200})"),     # mysql -pSECRET, 7z -pSECRET (no space)
    rx(r"(\s--(?:password|passwd|pass|passphrase|secret|token|api[-_]?key|access[-_]?key|auth[-_]?token|client[-_]?secret|pwd)(?:=|\s+))" + _VAL, re.I),
    rx(r"(" + _PRE + r"(?:sshpass|(?:docker|podman|nerdctl)\s+login|mongo(?:sh|dump|restore|export|import)?)\b[^\n;&|]*?\s-p\s+)" + _VAL),
    rx(r"(" + _PRE + r"(?:zip|unzip|rar|unrar)\b[^\n;&|]*?\s-P\s+)" + _VAL),
    rx(r"(" + _PRE + r"redis-cli\b[^\n;&|]*?\s-a\s+)" + _VAL),
    rx(r"(" + _PRE + r"(?:curl|wget|lftp|svn|http|https|xh)\b[^\n;&|]*?\s(?:-u|--user|--proxy-user|-a|--auth)\s*[\"']?[^\s:;&|\"']{1,100}:)([^\s;&|\"']{1,400})"),
    rx(r"(\s-pass(?:in|out)?\s+pass:)([^\s;&|\"']{1,400})"),                                              # openssl -pass pass:X
    rx(r"(\bconfig(?:ure)?\s+(?:--\w+\s+)*(?:set\s+)?\S*(?:secret|token|password|passwd|_auth|authkey|api[_-]?key|access[_-]?key)\S*\s+)" + _VAL, re.I),
    rx(r"((?:^|[\s;&|(])(?:echo|printf)\s+(?:-\w+\s+)*)(\"[^\"\n]{1,400}\"|'[^'\n]{1,400}'|[^\s;&|\"']{1,400})"
       r"(?=\s*\|[^\n;&]*(?:--password-stdin|--with-token|--stdin\b|\bchpasswd\b|\bsudo\s+-\w*S|\bkinit\b|--passphrase-fd|\bsecrets?\s+(?:set|create)|\bvault\s+login))"),
    rx(r"(\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@\"']{1,100}:)([^\s/@\"']{1,300})(?=@)"),                        # https://user:SECRET@host
    rx(r"((?:Authorization|X-Api-Key|X-Auth-Token|Api-Key|X-Access-Token|Private-Token|Cookie)\s*[:=]\s*(?:Basic\s+|Token\s+|Bearer\s+)?)"
       r"([^\s\"';&|]{8,400})", re.I),                                                                  # -H "Authorization: Basic …"
]


# What a line must contain before each pattern above is worth building and running (the check runs once per action, as a
# new process, so a pattern that is never needed should never be compiled).
_NEEDS = [
    lambda t, low: "=" in t and any(w in low for w in ("pass", "secret", "token", "key", "credential", "pwd")),
    lambda t, low: "-p" in t and any(w in low for w in ("mysql", "maria", "mycli", "7z")),
    lambda t, low: " --" in t and any(w in low for w in ("pass", "secret", "token", "key", "pwd")),
    lambda t, low: " -p " in t and any(w in low for w in ("sshpass", "login", "mongo")),
    lambda t, low: " -P " in t and ("zip" in low or "rar" in low),
    lambda t, low: " -a " in t and "redis-cli" in low,
    lambda t, low: ":" in t and any(w in t for w in (" -u", "--user", "--proxy-user", " -a", "--auth")),
    lambda t, low: "pass:" in t,
    lambda t, low: "config" in low,
    lambda t, low: "|" in t and ("echo" in t or "printf" in t),
    lambda t, low: "://" in t and "@" in t,
    lambda t, low: any(w in low for w in ("authorization", "api-key", "-token", "cookie")),
]


def redact_command(text: str) -> tuple[str, bool]:
    """Mask passwords and tokens that sit where a command line puts them (after -p, in NAME_PASSWORD=..., inside a URL)."""
    found = False
    if len(text) > 200_000:
        return text, False
    low = text.lower()
    for pat, needs in zip(_PLACED, _NEEDS):
        if needs(text, low) and pat.search(text):
            def swap(m):
                secret = m.group(2)
                if secret.startswith("[secret redacted") or secret[:1] == "$" or secret in ("''", '""'):     # already masked, or a variable
                    return m.group(0)
                nonlocal found
                found = True
                return m.group(1) + "[secret redacted]"
            text = pat.sub(swap, text)
    return text, found


def _mask(s: str) -> str:
    tail = s[-4:] if len(s) > 12 else ""
    return f"[secret redacted{'…' + tail if tail else ''}]"


def redact_text(text: str) -> tuple[str, bool]:
    found = False
    for pat in SECRET_PATTERNS:
        if pat.search(text):
            found = True
            text = pat.sub(lambda m: _mask(m.group(0)), text)
    return text, found


def redact(obj, _key: str | None = None):
    """Return (copy with secrets masked, whether anything was masked)."""
    if isinstance(obj, str):
        if _key and SECRET_KEYS.match(_key) and obj:
            return _mask(obj), True
        text, found = redact_text(obj)
        if _key in ("command", "cmd", "command_line", "script", "plain", "input"):
            text, placed = redact_command(text)
            found |= placed
        return text, found
    if isinstance(obj, dict):
        out, any_ = {}, False
        for k, v in obj.items():
            out[k], f = redact(v, str(k))
            any_ |= f
        return out, any_
    if isinstance(obj, list):
        out, any_ = [], False
        for v in obj:
            r, f = redact(v, _key)
            out.append(r)
            any_ |= f
        return out, any_
    return obj, False
