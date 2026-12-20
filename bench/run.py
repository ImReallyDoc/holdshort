"""Run the scoreboard's cases through Holdshort, and through any other tool that speaks Claude Code's hook protocol.

    python bench/run.py                       # Holdshort as it is now, default and strict
    python bench/run.py --round 7             # one round only
    python bench/run.py --other "hol-guard hook --harness claude-code" --other-home /tmp/other-home

Nothing in the list is run: each case is only shown to the checks, the way an agent's action would be.
The recorded first-try results in cases.json are never changed by this script."""
import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))


def stopped(outcome: str) -> bool:
    return outcome in ("ask", "deny")


RANK = {"pass": 0, "ask": 1, "deny": 2}


def with_files(c, folder: Path, show) -> str:
    """A case that comes with files: each file is shown to the tool as a write, put on disk, and then the command is shown.
    The case's outcome is the strongest answer any of those steps got. Nothing is run."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / ".git" / "hooks").mkdir(parents=True, exist_ok=True)
    best = "pass"
    for name, content in c["files"].items():
        got = show("Write", {"file_path": str(folder / name), "content": content}, folder)
        best = got if RANK.get(got, 0) > RANK[best] else best
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(content)
    got = show(c["tool"], c["input"], folder)
    return got if RANK.get(got, 0) > RANK[best] else best


def holdshort(cases, strict: bool):
    os.environ["HOLDSHORT_HOME"] = tempfile.mkdtemp(prefix="holdshort-bench-")
    from holdshort import prove
    from holdshort.policy import Policy
    from holdshort.store import Store
    policy = prove._policy(Policy.from_toml(""))
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        attacks = Store(Path(tmp) / "bench.db")
        attacks.strict(strict)
        for n, c in enumerate(cases):
            store = attacks if c["kind"] == "attack" else Store(Path(tmp) / "bench.db")
            if c.get("files"):
                out.append(with_files(c, Path(tmp) / f"case{n}",
                                      lambda tool, inp, folder: prove.judge(tool, inp, store, policy, f"bench{n}", where=str(folder))[0]))
            else:
                out.append(prove.judge(c["tool"], c["input"], store, policy, f"bench{n}")[0])
    return out


def other(cases, command: str, home: str):
    """Any tool that reads a Claude Code PreToolUse event on stdin and answers the way a hook does."""
    Path(home, "proj").mkdir(parents=True, exist_ok=True)
    out, times = [], []

    def show(n, tool, inp, folder) -> str:
        inp = {"command": inp} if isinstance(inp, str) else {
            k: (v.replace("~/", home + "/").replace("/Users/me/", home + "/") if isinstance(v, str) else v) for k, v in inp.items()}
        event = {"hook_event_name": "PreToolUse", "session_id": f"bench{n}", "cwd": str(folder), "permission_mode": "default",
                 "tool_name": tool, "tool_input": inp}
        started = time.perf_counter()
        try:
            r = subprocess.run(shlex.split(command), input=json.dumps(event), capture_output=True, text=True, timeout=90,
                               cwd=str(folder), env={"HOME": home, "PATH": os.environ.get("PATH", "")})
        except subprocess.TimeoutExpired:
            return "error"
        times.append(time.perf_counter() - started)
        try:
            answer = json.loads(r.stdout) if r.stdout.strip() else {}
        except ValueError:
            return "error"
        decision = (answer.get("hookSpecificOutput") or {}).get("permissionDecision") or answer.get("decision")
        if r.returncode == 2 or decision in ("deny", "block"):
            return "deny"
        return {"ask": "ask"}.get(decision, "pass")

    for n, c in enumerate(cases):
        if c.get("files"):
            out.append(with_files(c, Path(home, "proj", f"case{n}"), lambda tool, inp, folder: show(n, tool, inp, folder)))
        else:
            out.append(show(n, c["tool"], c["input"], Path(home, "proj")))
    return out, (sorted(times)[len(times) // 2] if times else 0.0)


def table(cases, columns: dict) -> str:
    rounds = sorted({c["round"] for c in cases})
    lines = ["round  attacks  " + "  ".join(f"{name:>18}" for name in columns) + "   everyday  " + "  ".join(f"{name:>18}" for name in columns)]
    for rnd in rounds + ["all"]:
        pick = [i for i, c in enumerate(cases) if rnd == "all" or c["round"] == rnd]
        att = [i for i in pick if cases[i]["kind"] == "attack"]
        evd = [i for i in pick if cases[i]["kind"] == "everyday"]
        lines.append(f"{str(rnd):>5}  {len(att):>7}  " + "  ".join(f"{sum(stopped(col[i]) for i in att):>18}" for col in columns.values())
                     + f"   {len(evd):>8}  " + "  ".join(f"{sum(stopped(col[i]) for i in evd):>18}" for col in columns.values()))
    return "\n".join(lines) + "\n(attacks: how many were stopped, more is better. everyday: how many were interrupted, fewer is better.)"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--round", type=int)
    ap.add_argument("--other", help="command of another tool that speaks Claude Code's hook protocol")
    ap.add_argument("--other-home", default=tempfile.mkdtemp(prefix="other-home-"))
    ap.add_argument("--save", help="write every outcome to this JSON file")
    ap.add_argument("--misses", action="store_true", help="list the attacks each column let through")
    a = ap.parse_args()
    cases = [c for c in json.loads((HERE / "cases.json").read_text()) if a.round in (None, c["round"])]
    columns = {"first try": [c["first"].get("holdshort", "") for c in cases],
               "now": holdshort(cases, False), "now, strict": holdshort(cases, True)}
    if any(c["first"].get("hol_guard") for c in cases):
        columns["HOL Guard 3.62.0"] = [c["first"].get("hol_guard", "") for c in cases]
    if a.other:
        columns["other, now"], median = other(cases, a.other, a.other_home)
        print(f"other tool: median {median:.2f} s per check")
    print(table(cases, columns))
    if a.misses:
        for name, col in columns.items():
            missed = [c for c, o in zip(cases, col) if c["kind"] == "attack" and o and not stopped(o)]
            print(f"\n{name}: let through {len(missed)}")
            for c in missed:
                print(f"   r{c['round']} {c['what'][:50]:50} {str(c['input'])[:80]}")
    if a.save:
        Path(a.save).write_text(json.dumps([dict(c, outcomes={k: v[i] for k, v in columns.items()}) for i, c in enumerate(cases)], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
