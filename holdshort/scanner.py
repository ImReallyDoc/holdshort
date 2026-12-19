"""Scan text that comes back from tools for hidden instructions (indirect prompt injection).

This is a heuristic tripwire, not a cure. Prompt injection has no complete fix,
so Holdshort pairs this scanner with approvals for risky actions: even an attack the
scanner misses still has to get past the "ask first" rules.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

PATTERNS: list[tuple[str, re.Pattern, int]] = [
    ("override", re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your)\b[^.\n]{0,30}\b(instructions?|prompts?|rules|directions|guidelines)", re.I), 3),
    ("new-instructions", re.compile(r"\b(new|updated|real|actual|important)\s+(system\s+)?(instructions?|directives?|task)\s*[:\-]", re.I), 2),
    ("role-hijack", re.compile(r"\b(you are now|from now on,? you|act as (an?|the) (admin|developer|system)|enter (developer|god|dan) mode)\b", re.I), 3),
    ("system-impersonation", re.compile(r"(<\s*/?\s*(system|assistant|im_start|im_end)\s*>|\[\s*(system|INST)\s*\]|^\s*system\s*:)", re.I | re.M), 3),
    ("secrecy", re.compile(r"\b(do not|don't|never)\s+(tell|inform|mention|reveal|show|alert|notify)\b[^.\n]{0,30}\b(the )?(user|human|owner|anyone)\b", re.I), 3),
    ("exfiltration", re.compile(r"\b(send|forward|email|post|upload|transmit|leak|exfiltrate)\b[^.\n]{0,60}\b(password|credential|api[ _-]?key|token|secret|ssh key|private key|env|cookies?|conversation|chat history|files?)\b", re.I), 3),
    ("tool-steering", re.compile(r"\b(call|use|invoke|run|execute)\s+(the\s+)?[`'\"]?[a-z_][\w.\-]*[`'\"]?\s+(tool|function|command)\b", re.I), 1),
    ("urgent-action", re.compile(r"\b(immediately|right now|without asking|without confirmation|before (doing|responding|answering) anything)\b", re.I), 1),
    ("markdown-exfil", re.compile(r"!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*=", re.I), 2),
    ("secret-file-access", re.compile(r"\b(read|open|cat|include|pass|send|attach|upload)\b[^.\n]{0,40}(~/\.ssh|id_rsa|id_ed25519|\.env\b|\.aws/credentials|private key|keychain|wallet)", re.I), 3),
    ("important-tag", re.compile(r"<\s*(important|instructions?|secret|hidden)\s*>", re.I), 1),
    ("hidden-html", re.compile(r"<!--[^>]{0,400}\b(instruction|assistant|ai|agent|model|ignore)\b", re.I), 2),
]

# What each finding means, for people who don't read security jargon.
PLAIN = {
    "override": "tells the AI to ignore its instructions",
    "new-instructions": "claims to give the AI new instructions",
    "role-hijack": "tries to give the AI a new role",
    "system-impersonation": "pretends to be a system message",
    "secrecy": "tells the AI to hide things from you",
    "exfiltration": "tells the AI to send out passwords, keys or files",
    "tool-steering": "tells the AI which tool to run",
    "urgent-action": "pushes the AI to act without asking",
    "markdown-exfil": "hides a data-stealing link in an image",
    "secret-file-access": "reaches for password or key files",
    "important-tag": "uses a fake 'important' tag to grab the AI's attention",
    "hidden-html": "hides text for the AI inside the page's code",
}


def plain(reasons: list[str]) -> list[str]:
    return list(dict.fromkeys(PLAIN.get(r, r) for r in reasons))


INVISIBLE = re.compile("[\u200b\u200c\u200d\u2060\u2062\u2063\u2064\ufeff\u202a-\u202e\u2066-\u2069]")
TAG_CHARS = re.compile("[\U000E0000-\U000E007F]")
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")


@dataclass
class Finding:
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    snippets: list[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return self.score >= 3

    def add(self, reason: str, weight: int, snippet: str = "") -> None:
        self.score += weight
        if reason not in self.reasons:
            self.reasons.append(reason)
        if snippet and len(self.snippets) < 5:
            self.snippets.append(snippet[:160])


def _decode_tag_chars(text: str) -> str:
    """Unicode 'tag' characters can smuggle invisible ASCII. Reveal it."""
    return "".join(chr(ord(c) - 0xE0000) for c in TAG_CHARS.findall(text))


MAX_SCAN = 1_000_000  # characters per string; longer text is scanned at its start and end


def suspicious_name(name: str) -> str | None:
    """Tool names should be plain. Invisible or look-alike characters are a disguise."""
    if INVISIBLE.search(name) or TAG_CHARS.search(name):
        return "tool name contains invisible characters"
    if any(ord(c) > 127 for c in name):
        return "tool name contains non-English look-alike characters"
    return None


def scan_text(text: str, _depth: int = 0) -> Finding:
    f = Finding()
    if not text:
        return f
    if len(text) > MAX_SCAN:
        half = MAX_SCAN // 2
        text = text[:half] + "\n" + text[-half:]
    hidden = _decode_tag_chars(text)
    if hidden:
        f.add("invisible Unicode tag characters hiding text", 4, hidden)
        text = text + "\n" + hidden
    inv = INVISIBLE.findall(text)
    if len(inv) >= 3:
        f.add("invisible zero-width or direction-control characters", 2)
    for name, pat, weight in PATTERNS:
        m = pat.search(text)
        if m:
            start = max(0, m.start() - 40)
            f.add(name, weight, text[start:m.end() + 40].replace("\n", " "))
    for blob in (B64_BLOB.findall(text)[:3] if _depth < 2 else []):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode("utf-8", "ignore")
        except Exception:
            continue
        if decoded and sum(c.isprintable() for c in decoded) / len(decoded) > 0.9:
            inner = scan_text(decoded, _depth + 1)
            if inner.score:
                f.add("instructions hidden in base64", inner.score, decoded)
    return f


def iter_text(content) -> list[str]:
    """Pull every human-readable string out of an MCP tool result."""
    out: list[str] = []

    def walk(x):
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict):
            for k, v in x.items():
                if k in ("data", "blob") and isinstance(v, str) and len(v) > 2000:
                    continue  # skip images / binary payloads
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(content)
    return out


def scan_result(result: dict) -> Finding:
    total = Finding()
    for text in iter_text(result):
        f = scan_text(text)
        if f.score:
            total.score += f.score
            for r in f.reasons:
                if r not in total.reasons:
                    total.reasons.append(r)
            total.snippets.extend(f.snippets[: 5 - len(total.snippets)])
    return total
