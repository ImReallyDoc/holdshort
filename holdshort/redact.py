"""Mask secrets before anything is written to disk or sent to a webhook."""
from __future__ import annotations

import re

SECRET_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                  # AWS access key id
    re.compile(r"\b(sk|rk|pk)-(live|test|proj|ant)?[-_]?[A-Za-z0-9_\-]{20,}"),  # OpenAI/Stripe/Anthropic-style
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),                        # GitHub
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),                      # Slack
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),                            # Google API key
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),  # JWT
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-]{20,}"),
]
SECRET_KEYS = re.compile(r"(?i)^(password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|access[_-]?token|"
                         r"refresh[_-]?token|auth[_-]?token|token|private[_-]?key|authorization|cookie)$")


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
        return redact_text(obj)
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
