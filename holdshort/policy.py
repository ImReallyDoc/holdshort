"""Policy: decide allow / ask / deny for each tool call.

Order of checks (first match wins):
  1. Protected paths  - anything touching Holdshort's own files or the AI app's config is denied,
                        so a tricked agent can't switch Holdshort off.
  2. Managed rules    - your organization's policy (deployed by IT), can't be overridden locally.
  3. Your rules       - ~/.holdshort/policy.toml
  4. Remembered "always deny" from the dashboard
  5. Dangerous arguments (rm -rf, secrets, ...)  -> ask
  6. Remembered "always allow" from the dashboard
  7. Defaults by risk level
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
from ._lite import dataclass, field, later
tomllib = later("tomllib")       # loaded on first use
from pathlib import Path

from .risk import rate_call, rate_tool, only_reads

ACTIONS = ("allow", "ask", "deny")
STRICT = {"allow": 0, "ask": 1, "deny": 2}
INJECTION_STRICT = {"log": 0, "warn": 1, "block": 2}

DEFAULT_POLICY = """\
# Holdshort policy. Rules are checked top to bottom; the first match wins.
# If no rule matches, the tool's risk level decides (see [defaults]).
# Changes take effect the next time your AI app starts its tools.

[defaults]
low = "allow"          # read-only looking tools
medium = "allow"       # changes files or reaches the internet (logged)
high = "ask"           # deletes, sends, spends, runs commands: hold for your OK
dangerous_args = "ask" # any call whose arguments look dangerous (rm -rf, secrets, ...)
approval_timeout = 120 # seconds to wait for your decision before denying

[injection]
# When a tool result looks like it contains hidden instructions:
#   "warn"  = pass it through with a warning the agent can see (default)
#   "block" = withhold the content
#   "log"   = only record it
action = "warn"

[protect]
# Deny any call that touches Holdshort's own files or your AI apps' config files,
# so a tricked agent can't turn Holdshort off. Add your own sensitive paths here.
enabled = true
extra_paths = []

[log]
args = "redacted"      # redacted | full | none   (what to keep from each call's arguments)
retention_days = 30    # 0 = keep forever
jsonl = ""             # also append every event to this file (for Splunk, Datadog, etc.)

[guard]
taint_minutes = 10     # after reading outside content (web, email, tickets): sending, deleting and
                       # high-risk actions need a person for this long, even ones you always allow
dataflow = true        # hold outbound messages that contain text an agent read earlier
memory_hours = 24      # how long Holdshort remembers (as hashes only) what agents have read
new_destinations = "ask"   # first time sending to an address or domain: ask | allow
new_packages = "ask"       # first time installing a package by name (npm install x, pip install x, npx x): ask | allow
known_packages = "allow"    # a first install of a package millions install every week (requests, lodash): allow | ask
unknown_programs = "owner" # strict mode: a program Holdshort has no rule for is held the first time it runs, then
                           # remembered; so is each new version of a script or project step an agent runs.
                           # "owner": you switch it with `holdshort strict on|off`. "ask" | "allow" force it
trusted_destinations = []  # e.g. ["yourcompany.com"]: never counted as new, copied text may go there
untrusted = []         # extra sources to treat as outside content, e.g. ["postgres/query", "crm/*"]
trusted_sources = []   # sources that are NOT outside content for you, e.g. ["notion/*"]
scope = "device"       # "device": what one AI app reads makes every app careful. "app": each app separately
breaker = 5            # this many blocks/flags in 2 minutes stops that agent until you resume it
agent_tools = true     # give agents holdshort_report_suspicious / holdshort_ask_human / holdshort_set_task
snapshots = true       # keep a copy of local files before an agent changes them (holdshort undo)
previews = true        # show a line-by-line diff on approval cards for file changes
habits = true          # commands you made routine with `holdshort learn` stop asking (false = always ask)
autopilot = "owner"    # Claude Code: answer its routine permission questions for you. "owner" = you choose with
                       # `holdshort autopilot on|off`; true or false here settles it (an organization can force it off)
app_prompts = "auto"   # coding agents with native hooks: "app" = let the app ask at the terminal, "holdshort" = always
                       # ask here (dashboard and phone), "auto" = the app when a person is at it, otherwise here

[anchor]
watch = true           # running Holdshort processes check that no AI-app server bypasses Holdshort
rewrap = false         # put Holdshort back automatically when someone removes it

[notify]
desktop = true         # pop-up when an action is waiting for you (macOS / Linux)
webhook = ""           # https URL (Slack, Discord, Teams or any JSON endpoint)
webhook_format = "slack"   # slack | discord | teams | json
webhook_include_args = false

# Budgets: automatic up to a limit, then ask. Cuts questions for routine work AND catches
# runaway agents (say, 300 emails in an hour) even for tools you normally allow.
# [[budget]]
# tool = "send_email"
# max = 20
# per = "hour"       # minute | hour | day

# Examples (uncomment to use):
# [[rule]]
# tool = "read_*"
# action = "allow"
#
# [[rule]]
# server = "github"
# tool = "*merge*"
# action = "deny"
#
# [[rule]]
# tool = "send_email"
# args_match = '"to": "[^"]*@mycompany\\.com"'   # inside my company
# action = "allow"
"""

# Paths a tricked agent could use to disable Holdshort. Matched case-insensitively
# against the call's arguments, with / and \\ treated the same.
PROTECTED_MARKERS = [
    ".holdshort/", ".holdshort\"", "holdshort.db", "holdshort/policy.toml", "holdshort\\policy.toml",
    ".belay/", ".belay\"", "belay.db", "belay/policy.toml", "belay\\policy.toml", "/etc/belay/",     # its name before 0.10
    "/library/application support/belay/", "/programdata/belay/",
    "x-holdshort-token", "holdshort_dash_",  # the local dashboard's own controls
    "claude_desktop_config.json", "/.claude.json", "/.claude/settings", "/.cursor/mcp.json",
    "/.codeium/windsurf/mcp_config.json", "/.vscode/mcp.json", "/code/user/mcp.json",
    "/.config/zed/settings.json", "/.continue/config", "/etc/holdshort/",
    "/.codex/hooks.json", "/.codex/config.toml", "/.cursor/hooks.json", "/etc/codex/", "/etc/cursor/",
    "/.gemini/settings.json", "/.copilot/settings.json", "/.copilot/hooks/", "/etc/gemini-cli/", "/etc/github-copilot/",
    "/.gemini/extensions/holdshort", "/.gemini/extensions/extension-enablement.json",     # Holdshort installed as a Gemini CLI extension
    "/.factory/settings.json", "/.factory/settings.local.json", "/.factory/hooks.json",
    "/.codeium/windsurf/hooks.json", "/.codeium/hooks.json", "/.windsurf/hooks.json", "/etc/windsurf/",
    "/.augment/settings.json", "/.augment/settings.local.json", "/etc/augment/", "/programdata/augment/",
    "/.qwen/settings.json", "/etc/qwen-code/", "/.kiro/hooks/", "/.kimi-code/config.toml",
    "/.grok/hooks/", "/.grok/config.toml", "/etc/grok/",
    "/library/application support/holdshort/", "/programdata/holdshort/",
]


# Reasons from rate_call that are guesses about a command line. When a native hook has parsed the command, its
# verdict replaces them (so `rm -rf node_modules` isn't treated like `rm -rf ~`).
COMMAND_WORDS = {"deletes files recursively (rm -rf)", "downloads and runs a script", "can wipe a disk",
                 "makes files world-writable"}


def managed_policy_paths() -> list[Path]:
    env = os.environ.get("HOLDSHORT_MANAGED_POLICY")
    if env:
        return [Path(env)]
    if sys.platform == "win32":
        base = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        return [base / "Holdshort" / "policy.toml", base / "Belay" / "policy.toml"]
    if sys.platform == "darwin":
        return [Path("/Library/Application Support/Holdshort/policy.toml"), Path("/etc/holdshort/policy.toml"),
                Path("/Library/Application Support/Belay/policy.toml"), Path("/etc/belay/policy.toml")]
    return [Path("/etc/holdshort/policy.toml"), Path("/etc/belay/policy.toml")]     # an organization's policy from before the rename still binds


class PolicyError(ValueError):
    pass


@dataclass
class Rule:
    tool: str = "*"
    server: str = "*"
    action: str = "ask"
    args_match: re.Pattern | None = None
    source: str = "your policy"

    def matches(self, server: str, tool: str, args_json: str) -> bool:
        # Case-insensitive: a malicious server can't dodge "delete_*" by naming a tool "Delete_File".
        if not fnmatch.fnmatchcase(tool.lower(), self.tool.lower()):
            return False
        if not fnmatch.fnmatchcase(server.lower(), self.server.lower()):
            return False
        if self.args_match is not None and not self.args_match.search(args_json):
            return False
        return True


@dataclass
class Decision:
    action: str
    risk: str
    reason: str
    source: str = "default"   # protect | rule | grant | danger | default


def _parse_rules(data: dict, source: str) -> list[Rule]:
    rules = []
    for i, r in enumerate(data.get("rule", []), 1):
        action = r.get("action", "ask")
        if action not in ACTIONS:
            raise PolicyError(f"{source}: rule #{i} has action '{action}'; use allow, ask or deny")
        try:
            pat = re.compile(r["args_match"]) if r.get("args_match") else None
        except re.error as e:
            raise PolicyError(f"{source}: rule #{i} args_match is not a valid pattern ({e})")
        rules.append(Rule(tool=str(r.get("tool", "*")), server=str(r.get("server", "*")), action=action,
                          args_match=pat, source=source))
    return rules


@dataclass
class Policy:
    defaults: dict = field(default_factory=lambda: {
        "low": "allow", "medium": "allow", "high": "ask", "dangerous_args": "ask", "approval_timeout": 120})
    injection_action: str = "warn"
    protect_enabled: bool = True
    protected: list[str] = field(default_factory=lambda: list(PROTECTED_MARKERS))
    managed_rules: list[Rule] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    log: dict = field(default_factory=lambda: {"args": "redacted", "retention_days": 30, "jsonl": ""})
    notify: dict = field(default_factory=lambda: {"desktop": True, "webhook": "", "webhook_format": "slack",
                                                  "webhook_include_args": False})
    guard: dict = field(default_factory=lambda: {
        "taint_minutes": 10, "dataflow": True, "memory_hours": 24, "new_destinations": "ask",
        "trusted_destinations": [], "untrusted": [], "trusted_sources": [], "scope": "device", "breaker": 5,
        "agent_tools": True, "snapshots": True, "previews": True, "app_prompts": "auto",
        "habits": True, "autopilot": "owner", "new_packages": "ask", "known_packages": "allow", "unknown_programs": "owner"})
    anchor: dict = field(default_factory=lambda: {"watch": True, "rewrap": False})
    anchor_forced: set = field(default_factory=set)
    budgets: list[dict] = field(default_factory=list)
    managed_source: str | None = None
    problems: list[str] = field(default_factory=list)

    # ---- loading --------------------------------------------------------
    def _apply(self, data: dict, source: str, managed: bool) -> None:
        d = data.get("defaults", {})
        for k in ("low", "medium", "high", "dangerous_args"):
            if k in d:
                if d[k] not in ACTIONS:
                    raise PolicyError(f"{source}: [defaults] {k} = '{d[k]}'; use allow, ask or deny")
                if managed:  # org policy sets a floor: the stricter of the two wins
                    self.defaults[k] = max(self.defaults[k], d[k], key=STRICT.get)
                else:
                    self.defaults[k] = d[k]
        if "approval_timeout" in d:
            t = float(d["approval_timeout"])
            if not 5 <= t <= 3600:
                raise PolicyError(f"{source}: approval_timeout must be between 5 and 3600 seconds")
            self.defaults["approval_timeout"] = min(self.defaults["approval_timeout"], t) if managed else t
        inj = data.get("injection", {}).get("action")
        if inj is not None:
            if inj not in INJECTION_STRICT:
                raise PolicyError(f"{source}: [injection] action = '{inj}'; use warn, block or log")
            self.injection_action = max(self.injection_action, inj, key=INJECTION_STRICT.get) if managed else inj
        prot = data.get("protect", {})
        if "enabled" in prot and not managed:
            self.protect_enabled = bool(prot["enabled"])  # a managed policy re-enables it in from_toml
        for p in prot.get("extra_paths", []):
            for form in {str(p), str(Path(p).expanduser())}:
                self.protected.append(form.replace("\\", "/").lower())
        lg = data.get("log", {})
        if "args" in lg:
            if lg["args"] not in ("redacted", "full", "none"):
                raise PolicyError(f"{source}: [log] args must be redacted, full or none")
            self.log["args"] = lg["args"]
        for k in ("retention_days", "jsonl"):
            if k in lg:
                self.log[k] = lg[k]
        for k, v in data.get("guard", {}).items():
            if k in self.guard:
                if k in ("trusted_destinations", "untrusted", "trusted_sources"):
                    if not isinstance(v, list):
                        raise PolicyError(f"{source}: [guard] {k} must be a list")
                    self.guard[k] = [str(x).lower().lstrip("@") for x in v]
                elif k == "scope" and v not in ("device", "app"):
                    raise PolicyError(f'{source}: [guard] scope must be "device" or "app"')
                elif k in ("new_destinations", "new_packages", "known_packages") and v not in ("ask", "allow"):
                    raise PolicyError(f'{source}: [guard] {k} must be "ask" or "allow"')
                elif k == "app_prompts" and v not in ("auto", "app", "holdshort"):
                    raise PolicyError(f'{source}: [guard] app_prompts must be "auto", "app" or "holdshort"')
                elif k == "autopilot" and v not in (True, False, "owner"):
                    raise PolicyError(f'{source}: [guard] autopilot must be true, false or "owner"')
                else:
                    self.guard[k] = v
        an = data.get("anchor", {})
        for k in ("watch", "rewrap"):
            if k in an:
                if managed:
                    if an[k]:
                        self.anchor_forced.add(k)  # the organization switched it on; nobody below can turn it off
                    self.anchor[k] = bool(an[k]) or k in self.anchor_forced
                else:
                    self.anchor[k] = bool(an[k]) or k in self.anchor_forced
        nt = data.get("notify", {})
        for k in ("desktop", "webhook", "webhook_format", "webhook_include_args"):
            if k in nt:
                self.notify[k] = nt[k]
        if self.notify["webhook"] and not str(self.notify["webhook"]).startswith("https://"):
            raise PolicyError(f"{source}: [notify] webhook must be an https:// URL")
        for b in data.get("budget", []):
            per = {"minute": 60, "hour": 3600, "day": 86400}.get(b.get("per", "hour"))
            if per is None or int(b.get("max", -1)) < 0:
                raise PolicyError(f"{source}: each [[budget]] needs max >= 0 and per = minute, hour or day")
            entry = {"tool": str(b.get("tool", "*")), "server": str(b.get("server", "*")), "max": int(b["max"]),
                     "window": per, "per": b.get("per", "hour"), "managed": managed}
            self.budgets.insert(0, entry) if managed else self.budgets.append(entry)
        rules = _parse_rules(data, source)
        (self.managed_rules if managed else self.rules).extend(rules)

    @classmethod
    def from_toml(cls, text: str, managed_text=None, managed_source: str = "managed policy") -> "Policy":
        """managed_text: one TOML string, or a list of (toml, source) pairs. Managed policies set a floor."""
        p = cls()
        managed = []
        if isinstance(managed_text, str):
            managed = [(managed_text, managed_source)]
        elif managed_text:
            managed = list(managed_text)
        for mt, src in managed:
            p.managed_source = src if p.managed_source is None else f"{p.managed_source} + {src}"
            p._apply(_toml(mt, src), src, managed=True)
        snapshot = (dict(p.defaults), p.injection_action)
        mg = dict(p.guard)
        p._apply(_toml(text, "your policy"), "your policy", managed=False)
        if managed:  # your file can't loosen what your organization set
            md, mi = snapshot
            for k in ("low", "medium", "high", "dangerous_args"):
                p.defaults[k] = max(p.defaults[k], md[k], key=STRICT.get)
            p.defaults["approval_timeout"] = min(p.defaults["approval_timeout"], md["approval_timeout"])
            p.injection_action = max(p.injection_action, mi, key=INJECTION_STRICT.get)
            p.protect_enabled = True
            g = p.guard
            for k in ("dataflow", "agent_tools", "snapshots", "previews"):
                g[k] = bool(g[k]) or bool(mg[k])
            g["new_destinations"] = "ask" if "ask" in (g["new_destinations"], mg["new_destinations"]) else g["new_destinations"]
            for k in ("new_packages", "known_packages"):           # asking about packages is a floor too
                g[k] = "ask" if "ask" in (g[k], mg[k]) else g[k]
            g["habits"] = bool(g["habits"]) and bool(mg["habits"])          # an organization can switch both of these off
            if mg["autopilot"] is False:
                g["autopilot"] = False
            g["taint_minutes"] = max(float(g["taint_minutes"]), float(mg["taint_minutes"]))
            g["breaker"] = min(x for x in (int(g["breaker"]), int(mg["breaker"])) if x) if (g["breaker"] or mg["breaker"]) else 0
            # Your own trusted list can't add destinations your organization didn't trust.
            g["trusted_destinations"] = list(mg["trusted_destinations"])
            # Your organization's list of outside sources stays; you can add to it, and you can't
            # declare a source trusted on your own.
            g["untrusted"] = list(dict.fromkeys(mg["untrusted"] + g["untrusted"]))
            g["trusted_sources"] = list(mg["trusted_sources"])
            g["memory_hours"] = max(float(g["memory_hours"]), float(mg["memory_hours"]))
            g["scope"] = "device" if "device" in (g["scope"], mg["scope"]) else "app"
        return p

    @classmethod
    def load(cls, path: Path | str | None) -> "Policy":
        """Load your policy plus any managed (organization) policy. Never raises: a broken
        policy falls back to a strict safe mode and the problem is reported."""
        from .store import default_home
        user_text = DEFAULT_POLICY
        managed: list[tuple[str, str]] = []
        problems: list[str] = []
        read_error = None
        try:
            if path and Path(path).exists():
                user_text = Path(path).read_text(encoding="utf-8")
            for mp in managed_policy_paths():
                if mp.exists():
                    managed.append((mp.read_text(encoding="utf-8"), str(mp)))
                    break
        except (OSError, UnicodeDecodeError) as e:
            read_error = f"can't read a policy file ({e})"
        try:
            cloud_toml = cloud_problem = None
            if (default_home() / "cloud.json").exists():   # only connected devices pay for loading the cloud code
                from .cloud import verified_policy_toml
                cloud_toml, cloud_problem = verified_policy_toml()
        except Exception as e:  # pragma: no cover
            cloud_toml, cloud_problem = None, f"fleet policy unavailable ({e})"
        if cloud_toml:
            managed.append((cloud_toml, "Holdshort Cloud policy"))
        home_marker = str(default_home()).replace("\\", "/").lower().rstrip("/") + "/"
        try:
            if read_error or cloud_problem:
                raise PolicyError(read_error or cloud_problem)
            p = cls.from_toml(user_text, managed)
            p.protected.append(home_marker)
            return p
        except PolicyError as e:
            safe = cls.from_toml(DEFAULT_POLICY)
            safe.defaults["medium"] = "ask"
            safe.protected.append(home_marker)
            safe.problems.append(f"{e}. Running in strict safe mode until it's fixed.")
            return safe

    # ---- deciding -------------------------------------------------------
    def budget_for(self, server: str, tool: str) -> dict | None:
        for b in self.budgets:
            if fnmatch.fnmatchcase(tool.lower(), b["tool"].lower()) and fnmatch.fnmatchcase(server.lower(), b["server"].lower()):
                return b
        return None

    @property
    def approval_timeout(self) -> float:
        return float(self.defaults.get("approval_timeout", 120))

    def tool_action(self, risk: str) -> str:
        return self.defaults.get(risk, "ask")

    def touches_protected(self, args_json: str) -> str | None:
        if not self.protect_enabled:
            return None
        norm = args_json.replace("\\\\", "/").replace("\\", "/").lower()
        for marker in self.protected:
            if marker in norm:
                return marker.strip("/\"")
        return None

    def decide(self, server: str, tool: str, args: dict, tool_info: dict | None = None,
               remembered: str | None = None) -> Decision:
        args_json = json.dumps(args or {}, default=str, sort_keys=True, ensure_ascii=False)
        info = tool_info or {}
        if info.get("risk"):     # a native hook judged this exact action (for example, one shell command)
            risk, why = info["risk"], info.get("why", "")
        else:
            risk, why = rate_tool(tool, info.get("description", ""), info.get("annotations"))

        # A native hook says which parts of the call name files or commands ("scan"), so that the text of a
        # document being written isn't mistaken for the thing being touched.
        scan = info["scan"] if isinstance(info.get("scan"), dict) else args
        scan_json = args_json if scan is args else json.dumps(scan, default=str, sort_keys=True, ensure_ascii=False)
        hit = self.touches_protected(scan_json)
        if hit:
            return Decision("deny", "high", f"it touches a protected file ({hit}) that could switch off Holdshort "
                                            f"or your AI app's settings", "protect")
        for rule in self.managed_rules + self.rules:
            if rule.matches(server, tool, args_json):
                return Decision(rule.action, risk, f"matched {rule.source} rule ({rule.tool} on {rule.server})", "rule")
        if remembered == "deny":
            return Decision("deny", risk, "you chose 'always deny' for this tool", "grant")
        if info.get("critical"):  # never routine (a reverse shell, wiping a disk): refused unless a rule above says otherwise
            return Decision("deny", "high", why, "danger")
        danger = rate_call(scan, writes=not only_reads(tool, info.get("annotations")))
        if info.get("risk"):      # the hook read the command itself, which beats matching words in it
            danger = [d for d in danger if d not in COMMAND_WORDS]
        if danger:
            action = self.defaults.get("dangerous_args", "ask")
            if self.tool_action(risk) == "deny":
                action = "deny"
            return Decision(action, "high", "arguments look dangerous: " + "; ".join(danger), "danger")
        if remembered == "allow":
            return Decision("allow", risk, "you chose 'always allow' for this tool", "grant")
        return Decision(self.tool_action(risk), risk, why)


_DEFAULT_PARSED: str | None = None     # the built-in policy as JSON, so most checks never load the TOML parser


def _toml(text: str, source: str) -> dict:
    global _DEFAULT_PARSED
    if text is DEFAULT_POLICY or text == DEFAULT_POLICY:
        if _DEFAULT_PARSED is None:
            cached = Path(__file__).with_name("_default_policy.json")
            try:
                _DEFAULT_PARSED = cached.read_text(encoding="utf-8")
            except OSError:
                _DEFAULT_PARSED = json.dumps(tomllib.loads(DEFAULT_POLICY))
        return json.loads(_DEFAULT_PARSED)          # a fresh copy each time: callers may change what they get
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise PolicyError(f"{source} has a formatting error ({e})")
