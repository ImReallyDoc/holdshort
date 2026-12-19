"""Replay: what would Holdshort have done with the work your agent already did?

Claude Code keeps a transcript of every session on your computer. `holdshort replay` reads those transcripts
and puts each past action (and what came back from it) through the same checks a live action gets, with
your current rules, in a scratch copy of Holdshort's memory. Nothing is run, nothing on disk is changed, your
real audit log is not touched, and nothing leaves the computer.

It answers the question people have before they install a tool like this: how often would it have
interrupted me, about what, and would it have stopped anything?
"""
from __future__ import annotations

import copy
import json
import re
import sqlite3
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import hooks, shell
from .policy import Policy
from .redact import redact_text
from .store import Store

AGENT = "claude-code"


class _Keep(sqlite3.Connection):
    def close(self) -> None:      # the store closes its connection after every step; the scratch copy keeps one open
        pass


class _Scratch(Store):
    """Holdshort's memory for one replay: a throwaway file, one connection, no waiting for the disk."""
    _one = None

    def _con(self) -> sqlite3.Connection:
        if self._one is None:
            con = sqlite3.connect(self.path, timeout=15, isolation_level=None, factory=_Keep, check_same_thread=False)
            con.execute("PRAGMA journal_mode=MEMORY")
            con.execute("PRAGMA synchronous=OFF")
            con.row_factory = sqlite3.Row
            self._one = con
        return self._one

    def done(self) -> None:
        if self._one is not None:
            sqlite3.Connection.close(self._one)
            self._one = None


def default_root() -> Path:
    return Path.home() / ".claude" / "projects"


def _when(value) -> float | None:
    """A transcript timestamp (ISO text, or a number in seconds or milliseconds) as seconds since 1970."""
    if isinstance(value, (int, float)):
        return value / 1000 if value > 1e11 else float(value)
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def transcripts(root: Path, since: float) -> list[Path]:
    """Session files (and sub-agent files) changed since `since`, oldest first."""
    found = []
    try:
        for p in root.rglob("*.jsonl"):
            try:
                if p.is_file() and p.stat().st_mtime >= since:
                    found.append((p.stat().st_mtime, p))
            except OSError:
                continue
    except OSError:
        return []
    return [p for _, p in sorted(found)]


def steps(path: Path):
    """Yields ("use", when, cwd, session, id, tool name, input) and ("result", when, id, what came back),
    in the order they happened. The format isn't formally documented and changes between versions, so this
    takes what it recognizes and skips the rest."""
    cwd, session, when = "", path.stem, None
    try:
        handle = open(path, encoding="utf-8", errors="replace")
    except OSError:
        return
    with handle:
        for line in handle:
            if '"tool_' not in line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            cwd = rec.get("cwd") if isinstance(rec.get("cwd"), str) else cwd
            session = rec.get("sessionId") if isinstance(rec.get("sessionId"), str) else session
            when = _when(rec.get("timestamp")) or when
            message = rec.get("message") if isinstance(rec.get("message"), dict) else {}
            content = message.get("content") if isinstance(message.get("content"), list) else []
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_use" and isinstance(block.get("name"), str):
                    yield ("use", when, cwd, session, str(block.get("id") or ""), block["name"],
                           block.get("input") if isinstance(block.get("input"), dict) else {})
                elif block.get("type") == "tool_result":
                    yield ("result", when, str(block.get("tool_use_id") or ""), block.get("content"))


@dataclass
class Report:
    sessions: int = 0
    actions: int = 0            # everything the agent did with a tool
    judged: int = 0             # ... of which Holdshort checks (housekeeping tools are skipped)
    passed: int = 0
    asked: int = 0
    refused: int = 0
    first: float | None = None
    last: float | None = None
    days: set = field(default_factory=set)              # calendar days with activity
    by_tool: Counter = field(default_factory=Counter)
    ask_reasons: Counter = field(default_factory=Counter)
    ask_examples: dict = field(default_factory=dict)    # reason -> one example
    refusals: list = field(default_factory=list)        # (when, what, why)
    files: int = 0
    said_yes: Counter = field(default_factory=Counter)  # (command, reason) -> times it would have asked and you let it run
    said_no: Counter = field(default_factory=Counter)   # ... and times you stopped it
    learn_examples: dict = field(default_factory=dict)
    routine: int = 0                                    # ran without asking because you'd made it routine

    @property
    def per_day(self) -> float:
        return self.asked / len(self.days) if self.days else 0.0

    def as_dict(self) -> dict:
        return {"sessions": self.sessions, "actions": self.actions, "checked": self.judged, "ran_silently": self.passed,
                "would_ask": self.asked, "would_refuse": self.refused, "days_with_activity": len(self.days),
                "questions_per_active_day": round(self.per_day, 2), "from": self.first, "to": self.last,
                "by_tool": dict(self.by_tool.most_common()),
                "asked_about": [{"reason": r, "times": n, "example": self.ask_examples.get(r, "")}
                                for r, n in self.ask_reasons.most_common()],
                "refused": [{"when": w, "what": what, "why": why} for w, what, why in self.refusals]}


def _what(action: hooks.Action) -> str:
    """One line a person recognizes: the command, the file, or the tool."""
    a = action.args
    text = a.get("command") or a.get("file_path") or a.get("url") or ", ".join(map(str, a.get("paths") or [])) or action.tool
    text = redact_text(" ".join(str(text).split()))[0]
    return text if len(text) <= 96 else text[:93] + "..."


def _reason(text: str) -> str:
    text = text.removeprefix("Blocked by Holdshort: ").split(". Tell the user")[0]
    inner = re.search(r"is not allowed \((.+)\)\s*$", text)       # "the 'Bash' action is not allowed (why)"
    text = inner.group(1) if inner else text
    return text.split("; ")[0].strip().rstrip(".") or "needs a person"


def _topic(action: hooks.Action, text: str) -> str:
    """What to file a question under. For an action that is risky in itself ("publishes commits"), that is the
    topic, even the first time, when the stated reason is "first time sending there". For an ordinary action that
    was only held because of what happened around it, the reason given is the topic."""
    why = action.info.get("why")
    if action.info.get("risk") == "high" and why:
        return str(why).split("; ")[0]
    return _reason(text)


_SAID_NO = re.compile(r"user doesn't want to (proceed|take this action)|tool use was rejected|interrupted by user|"
                      r"user (denied|rejected|declined)", re.I)


def _stopped(result) -> bool:
    """Did the person say no to this one (or cut it off)? Then it isn't something they 'always allow'."""
    try:
        text = result if isinstance(result, str) else json.dumps(result, default=str)
    except (TypeError, ValueError):
        return False
    return bool(_SAID_NO.search(text[:4000]))


def proposals(report: Report, have=(), min_times: int = 3) -> list[dict]:
    """Commands this person runs again and again, that Holdshort would ask about every time, and that they never stopped."""
    return [{"head": pair[0], "reason": pair[1], "times": n, "example": report.learn_examples.get(pair, "")}
            for pair, n in report.said_yes.most_common()
            if n >= min_times and not report.said_no.get(pair) and pair not in have and shell.learnable(*pair)]


def replay(root: Path | None = None, days: int = 30, policy: Policy | None = None, progress=None, habits=()) -> Report:
    """Put the last `days` of Claude Code history through Holdshort's checks. Changes nothing outside a temp folder."""
    root = Path(root) if root else default_root()
    base = policy or Policy.load(None)
    policy = copy.deepcopy(base)
    policy.guard |= {"breaker": 0,          # one bad afternoon shouldn't mark the rest of the month "frozen"
                     "snapshots": False,    # nothing is about to change, so nothing to copy
                     "app_prompts": "app"}  # count questions; never wait for an answer
    policy.log = {}
    policy.notify = dict(policy.notify) | {"desktop": False, "webhook": ""}
    report = Report()
    seen: set[str] = set()
    pending: dict[str, tuple] = {}
    real_clock, real_wrapped = time.time, hooks.wrapped_servers
    clock = [real_clock()]
    wrapped: dict = {}

    def cached_wrapped(agent, cwd):
        if (agent, cwd) not in wrapped:
            wrapped[agent, cwd] = real_wrapped(agent, cwd)
        return wrapped[agent, cwd]

    with tempfile.TemporaryDirectory(prefix="holdshort-replay-") as scratch:
        store = _Scratch(Path(scratch) / "replay.db")
        sessions = set()
        try:
            # Holdshort's memory is about time: "for the next ten minutes", "sent there before". Replaying a month in
            # a few seconds only makes sense if its clock reads what it read when each action happened.
            time.time = lambda: clock[0]
            hooks.wrapped_servers = cached_wrapped
            since = real_clock() - days * 86400
            for path in transcripts(root, since):
                report.files += 1
                for step in steps(path):
                    when = step[1]
                    if when and when < since:
                        continue                       # an old part of a session that was still in use recently
                    if when:
                        clock[0] = when
                    if step[0] == "result":
                        held = pending.pop(step[2], None)
                        if held:
                            for pair in held[2]:
                                (report.said_no if _stopped(step[3]) else report.said_yes)[pair] += 1
                            try:
                                hooks.after(AGENT, held[0], step[3], held[1], store, policy)
                            except Exception:
                                pass
                        continue
                    _, _, cwd, session, use_id, name, inp = step
                    if use_id and use_id in seen:
                        continue                       # a resumed session repeats its earlier lines
                    seen.add(use_id)
                    report.actions += 1
                    sessions.add(session)
                    if when:
                        report.first = when if report.first is None else min(report.first, when)
                        report.last = when if report.last is None else max(report.last, when)
                        report.days.add(time.strftime("%Y-%m-%d", time.localtime(when)))
                    try:
                        action = hooks.describe(AGENT, name, inp, cwd, habits=habits)
                    except Exception:
                        action = None
                    if action is None:
                        continue
                    report.judged += 1
                    report.by_tool[name] += 1
                    try:
                        outcome, text = hooks.decide(AGENT, action, session, True, True, store, policy)
                    except Exception as e:
                        outcome, text = "ask", f"couldn't be judged ({e.__class__.__name__})"
                    if outcome == "deny":
                        report.refused += 1
                        report.refusals.append((when, _what(action), _reason(text)))
                    elif outcome == "ask":
                        report.asked += 1
                        reason = _topic(action, text)
                        report.ask_reasons[reason] += 1
                        report.ask_examples.setdefault(reason, _what(action))
                    else:
                        report.passed += 1
                        report.routine += bool(action.info.get("routine"))
                    learn = [tuple(p) for p in action.info.get("learn") or ()] if outcome == "ask" else []
                    for pair in learn:
                        report.learn_examples.setdefault(pair, _what(action))
                    if outcome != "deny" and use_id:
                        pending[use_id] = (action, session, learn)    # it did run back then; its result comes next
                    if progress and report.actions % 250 == 0:
                        progress(report.actions)
        finally:
            time.time = real_clock
            hooks.wrapped_servers = real_wrapped
            store.done()
        report.sessions = len(sessions)
    return report


def _date(when: float | None) -> str:
    return time.strftime("%b %d", time.localtime(when)) if when else "?"


def render(r: Report, days: int, root: Path, rules: str) -> str:
    if not r.files:
        return (f"No Claude Code history from the last {days} days was found in {root}.\n"
                f"Use Claude Code for a while, or point at another folder:  holdshort replay --path <folder>")
    if not r.actions:
        return f"Found {r.files} session file(s) from the last {days} days, but the agent didn't use any tools in them."
    pct = lambda n: f"{100 * n / r.judged:.1f}%" if r.judged else "0%"   # noqa: E731
    width = len(f"{r.judged:,}")
    out = [f"Replayed {r.sessions} Claude Code session{'s' if r.sessions != 1 else ''} from {_date(r.first)} to {_date(r.last)}: "
           f"{r.actions:,} actions, {r.judged:,} of them the kind Holdshort checks.", "",
           f"  {r.passed:>{width},}  would have run without a word        {pct(r.passed)}",
           f"  {r.asked:>{width},}  would have asked you first           "
           + (f"about {r.per_day:.1f} a day on the {len(r.days)} days you used it" if r.asked else "never"),
           f"  {r.refused:>{width},}  would have been refused"]
    if r.ask_reasons:
        out += ["", "What it would have asked about:"]
        for reason, n in r.ask_reasons.most_common(8):
            out += [f"  {n:>4} x  {reason}", f"          e.g. {r.ask_examples.get(reason, '')}"]
        more = len(r.ask_reasons) - 8
        if more > 0:
            out.append(f"  ... and {more} other reason{'s' if more != 1 else ''} (holdshort replay --json lists them all)")
        top, n = r.ask_reasons.most_common(1)[0]
        if proposals(r):
            out += ["", "Some of these are things you do all the time and never stopped. `holdshort learn` can make them routine, "
                        "so Holdshort only asks when something about them is different."]
    if r.refusals:
        out += ["", "What it would have refused:"]
        for when, what, why in r.refusals[:8]:
            out += [f"  {_date(when)}  {what}", f"          {why}"]
        if len(r.refusals) > 8:
            out.append(f"  ... and {len(r.refusals) - 8} more")
    out += ["", f"This used {rules}. Nothing was run or changed, and your history never left this computer."]
    return "\n".join(out)
