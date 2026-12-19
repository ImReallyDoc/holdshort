"""Point-and-click fleet policy: industry starting points plus a few plain-English switches.

The result is ordinary Holdshort policy TOML, validated by the agent's own parser
before it's saved, then signed (Ed25519 + ML-DSA-65) when devices fetch it.
"""
from __future__ import annotations

import json
import re

from holdshort.policy import Policy, PolicyError

TEMPLATES = {
    "general": {"name": "Small business (general)",
                "about": "Ask before deleting, sending, paying or running commands. Warn the agent about hidden instructions.",
                "medium": "allow", "high": "ask", "injection": "warn", "rules": []},
    "law": {"name": "Law firm",
            "about": "Client confidentiality first: ask before any change, block flagged content, never send outside the firm without a person.",
            "medium": "ask", "high": "ask", "injection": "block",
            "rules": [{"tool": "*share*", "action": "ask"}, {"tool": "*publish*", "action": "deny"}]},
    "health": {"name": "Healthcare clinic",
               "about": "Built with patient privacy in mind: ask before changes, block flagged content, no public posting, longer log retention.",
               "medium": "ask", "high": "ask", "injection": "block", "retention": 365,
               "rules": [{"tool": "*publish*", "action": "deny"}, {"tool": "*post*", "action": "deny"},
                         {"tool": "*share*", "action": "ask"}]},
    "finance": {"name": "Accounting & finance",
                "about": "Money moves need a person every time: payments and transfers are always held; deletes are blocked.",
                "medium": "ask", "high": "ask", "injection": "block",
                "rules": [{"tool": "*pay*", "action": "ask"}, {"tool": "*transfer*", "action": "ask"},
                          {"tool": "*delete*", "action": "deny"}, {"tool": "*refund*", "action": "ask"}]},
    "retail": {"name": "Retail & e-commerce",
               "about": "Protect orders, refunds and customer data; let everyday lookups run freely.",
               "medium": "allow", "high": "ask", "injection": "warn",
               "rules": [{"tool": "*refund*", "action": "ask"}, {"tool": "*discount*", "action": "ask"},
                         {"tool": "*export*customer*", "action": "ask"}]},
    "software": {"name": "Software team",
                 "about": "Developers move fast on reads and edits; deploys, merges and force-pushes need a person.",
                 "medium": "allow", "high": "ask", "injection": "warn",
                 "rules": [{"tool": "*deploy*", "action": "ask"}, {"tool": "*merge*", "action": "ask"},
                           {"tool": "*force*", "action": "deny"}, {"tool": "*drop*", "action": "deny"}]},
}

DEFAULT_SETTINGS = {"template": "general", "medium": "allow", "high": "ask", "injection": "warn",
                    "timeout": 120, "retention": 90, "email_domain": "", "outside_email": "ask", "rules": []}

_PATTERN = re.compile(r"^[A-Za-z0-9_*?.\-]{1,80}$")


def from_template(key: str, email_domain: str = "") -> dict:
    t = TEMPLATES.get(key, TEMPLATES["general"])
    return DEFAULT_SETTINGS | {"template": key, "medium": t["medium"], "high": t["high"], "injection": t["injection"],
                               "retention": t.get("retention", 90), "email_domain": email_domain,
                               "rules": [dict(r, server="*") for r in t["rules"]]}


def _q(s: str) -> str:
    return json.dumps(s)  # a valid TOML basic string


def to_toml(s: dict) -> str:
    lines = ["# Managed by Holdshort Cloud. Edit it in the web app; local changes can only make it stricter.",
             "[defaults]", f"medium = {_q(s['medium'])}", f"high = {_q(s['high'])}", 'low = "allow"',
             'dangerous_args = "ask"', f"approval_timeout = {int(s['timeout'])}", "",
             "[injection]", f"action = {_q(s['injection'])}", "", "[protect]", "enabled = true", "",
             "[log]", f"retention_days = {int(s['retention'])}", ""]
    domain = (s.get("email_domain") or "").strip().lower()
    lines += ["# Holdshort Guard: behavior checks every device keeps on", "[guard]", "taint_minutes = 10", "dataflow = true",
              'new_destinations = "ask"', f"trusted_destinations = [{_q(domain)}]" if domain else "trusted_destinations = []",
              "breaker = 5", "agent_tools = true", "snapshots = true", ""]
    if domain and s.get("outside_email") in ("ask", "deny"):
        outside = '"to": "[^"]*@(?!' + re.escape(domain) + '")'
        lines += ["# Email leaving the company", "[[rule]]", 'tool = "*send*mail*"', f"args_match = {_q(outside)}",
                  f"action = {_q(s['outside_email'])}", ""]
    for r in s.get("rules", []):
        lines += ["[[rule]]", f"server = {_q(r.get('server') or '*')}", f"tool = {_q(r['tool'])}",
                  f"action = {_q(r['action'])}", ""]
    return "\n".join(lines)


def clean(form: dict) -> tuple[dict | None, str | None]:
    """Validate settings from the policy form. Returns (settings, error)."""
    s = dict(DEFAULT_SETTINGS)
    for k in ("medium", "high"):
        if form.get(k) not in ("allow", "ask", "deny"):
            return None, f"Choose allow, ask or deny for {k}-risk actions."
        s[k] = form[k]
    if form.get("injection") not in ("warn", "block", "log"):
        return None, "Choose what to do with hidden instructions."
    s["injection"] = form["injection"]
    try:
        s["timeout"] = max(15, min(3600, int(form.get("timeout") or 120)))
        s["retention"] = max(1, min(3650, int(form.get("retention") or 90)))
    except ValueError:
        return None, "Timeout and retention must be numbers."
    domain = (form.get("email_domain") or "").strip().lower()
    if domain and not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        return None, "That company email domain doesn't look right (example: yourcompany.com)."
    s["email_domain"] = domain
    s["outside_email"] = form.get("outside_email") if form.get("outside_email") in ("allow", "ask", "deny") else "ask"
    s["template"] = form.get("template") if form.get("template") in TEMPLATES else "general"
    rules = []
    for tool, server, action in zip(form.get("rule_tool", []), form.get("rule_server", []), form.get("rule_action", [])):
        tool, server = tool.strip(), (server.strip() or "*")
        if not tool:
            continue
        if not _PATTERN.match(tool) or not _PATTERN.match(server) or action not in ("allow", "ask", "deny"):
            return None, f"Rule '{tool}' isn't valid. Use letters, numbers, _ - . and * wildcards."
        rules.append({"tool": tool, "server": server, "action": action})
    s["rules"] = rules[:100]
    try:
        p = Policy.from_toml(to_toml(s))
        assert not p.problems
    except (PolicyError, AssertionError) as e:
        return None, f"That policy isn't valid: {e}"
    return s, None
