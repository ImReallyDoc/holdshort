"""Every attack and everyday case we have, sent once through the plain hook and once through holdshort-hook and the
background checker, each run starting from an empty data folder. The answers must be identical, byte for byte.

    python tests/fast_diff.py [--limit N] [--installed]

Used by tests/test_fast.py on a sample, and run whole before a release."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def cases():
    from holdshort import prove
    out = [(tool, inp) for _, _, tool, inp in prove.ATTACKS] + [(t, i) for t, i in prove.ROUTINE]
    out += [(c["tool"], c["input"]) for c in json.loads((ROOT / "bench" / "cases.json").read_text())]
    return out


def payload(tool, inp, home):
    def fix(v):
        if isinstance(v, str):
            return v.replace("~/", home + "/") if v.startswith("~/") else v
        if isinstance(v, dict):
            return {k: fix(x) for k, x in v.items()}
        return v
    args = {"command": inp} if isinstance(inp, str) else fix(inp)
    return json.dumps({"session_id": "diff", "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": args,
                       "cwd": home + "/proj", "transcript_path": ""})


def run_all(cmd, items, home, env):
    out = []
    for tool, inp in items:
        r = subprocess.run(cmd, input=payload(tool, inp, home).encode(), capture_output=True, cwd=home + "/proj", env=env,
                           timeout=60)
        out.append((r.returncode, r.stdout))
    return out


def fresh_home(home):
    data = Path(home, ".holdshort")
    shutil.rmtree(data, ignore_errors=True)
    Path(home, "proj").mkdir(parents=True, exist_ok=True)


def compare(limit=None, python=sys.executable, client=None, installed=False):
    """installed: test the Holdshort installed in this Python (a wheel) rather than this source folder."""
    if installed:
        from holdshort.fastpath import client_path
        client = client_path()
        assert client, "this install has no holdshort-hook"
    client = client or str(ROOT / "holdshort" / "bin" / "holdshort-hook")
    items = cases()[:limit] if limit else cases()
    home = tempfile.mkdtemp(prefix="hs-diff-")
    env = {k: v for k, v in os.environ.items() if not k.startswith("HOLDSHORT_") and k != "BELAY_HOME"}
    env["HOME"] = home
    if installed:
        env.pop("PYTHONPATH", None)
    else:
        env["PYTHONPATH"] = str(ROOT)
    plain = [python, "-P", "-m", "holdshort", "hook", "claude-code"]
    server = None
    try:
        fresh_home(home)
        t = time.perf_counter()
        a = run_all(plain, items, home, env)
        ta = time.perf_counter() - t
        fresh_home(home)
        # start the checker first, so every case below goes through it rather than the fallback
        server = subprocess.Popen([python, "-P", "-m", "holdshort", "hook-server"], env=env, cwd=home,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        for _ in range(300):
            if Path(home, ".holdshort", "run", "hook.sock").exists():
                break
            time.sleep(0.05)
        else:
            raise SystemExit("the background checker did not start, so this would only test the fallback")
        t = time.perf_counter()
        b = run_all([client] + plain, items, home, env)
        tb = time.perf_counter() - t
        bad = [(items[i], a[i], b[i]) for i in range(len(items)) if a[i] != b[i]]
        if len(items) >= 50 and tb > ta * 0.6:
            raise SystemExit(f"the fast path took {tb:.0f} s against {ta:.0f} s for the plain hook: it was not used")
        return len(items), bad, ta, tb
    finally:
        if server is not None:
            server.terminate()
            try:
                server.wait(10)
            except subprocess.TimeoutExpired:
                server.kill()
        shutil.rmtree(home, ignore_errors=True)


if __name__ == "__main__":
    limit = int(sys.argv[sys.argv.index("--limit") + 1]) if "--limit" in sys.argv else None
    n, bad, ta, tb = compare(limit, installed="--installed" in sys.argv)
    print(f"{n} cases: {n - len(bad)} identical, {len(bad)} different. plain {ta / n * 1000:.1f} ms each, fast {tb / n * 1000:.1f} ms each")
    for item, x, y in bad[:20]:
        print("DIFFERENT:", item, "\n  plain:", x, "\n  fast: ", y)
    sys.exit(1 if bad else 0)
