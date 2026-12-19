"""Fewer, better questions: learn safe patterns from what you keep approving.

If you've approved send_email to people @yourcompany.com five times and never said no,
Holdshort proposes an automatic rule for exactly that, and nothing broader:
  "Auto-approve send_email when 'to' ends with @yourcompany.com"
Dangerous arguments, poisoned tools and changed tools are still always asked about.
"""
from __future__ import annotations

import json
import posixpath
import re

SKIP_KEYS = {"body", "content", "text", "message", "data", "query", "code", "script", "command", "cmd", "sql",
             "subject", "title", "description", "comment", "note", "prompt"}


def _pattern_for(key: str, values: list[str]) -> tuple[str, str] | None:
    """A regex (over Holdshort's JSON form of the arguments) and a plain-English label, or None."""
    k = re.escape(json.dumps(key))
    if len(set(values)) == 1:
        v = values[0]
        if len(v) > 200:
            return None
        return f'{k}: {re.escape(json.dumps(v))}', f"'{key}' is {v}"
    if all("@" in v for v in values):
        domains = {v.rsplit("@", 1)[1].lower() for v in values}
        if len(domains) == 1:
            d = domains.pop()
            return f'{k}: "[^"@]+@{re.escape(d)}"', f"'{key}' is an address @{d}"
    if all(("/" in v or "\\" in v) for v in values):
        prefix = posixpath.commonpath([v.replace("\\", "/") for v in values]) if len(values) > 1 else ""   # same answer on Windows
        if prefix and prefix not in ("/", "~", ".") and len(prefix) > 3:
            # no ".." allowed, so the rule can't be stretched to escape the folder
            return f'{k}: "{re.escape(prefix)}/(?![^"]*\\.\\.)[^"]*"', f"'{key}' is inside {prefix}/"
    return None


def suggest(rows: list[dict], min_approvals: int = 3) -> list[dict]:
    by_tool: dict[tuple, list[dict]] = {}
    for r in rows:
        by_tool.setdefault((r["server"], r["tool"]), []).append(r)
    out = []
    for (server, tool), items in by_tool.items():
        approved = [json.loads(i["args"] or "{}") for i in items if i["status"] == "approved"]
        denied = [i for i in items if i["status"] == "denied"]
        if len(approved) < min_approvals or denied:
            continue
        keys = set.intersection(*(set(a) for a in approved)) - SKIP_KEYS
        keys = {k for k in keys if not k.startswith("(")}   # "(what will change)" is Holdshort's own preview, never sent
        parts, labels = [], []
        for key in sorted(keys):
            vals = [a[key] for a in approved if isinstance(a.get(key), str)]
            if len(vals) == len(approved):
                p = _pattern_for(key, vals)
                if p:
                    parts.append(p[0])
                    labels.append(p[1])
        if parts:
            args_match = "".join(f"(?=.*{p})" for p in parts)
            label = " and ".join(labels)
        else:
            args_match, label = None, "any arguments"
        out.append({"server": server, "tool": tool, "args_match": args_match, "label": label,
                    "approved": len(approved),
                    "text": f"You approved {tool} {len(approved)} times and never denied it. "
                            f"Auto-approve it when {label}?"})
    return sorted(out, key=lambda s: -s["approved"])
