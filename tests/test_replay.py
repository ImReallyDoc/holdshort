"""`holdshort replay`: put past Claude Code sessions through today's checks, without running or changing anything."""
import json
import os
import time

import pytest

from holdshort import guard as G
from holdshort import replay as R
from holdshort.cli import main
from holdshort.policy import Policy
from holdshort.store import Store

NOW = time.time()


def iso(ago_hours: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(NOW - ago_hours * 3600))


def use(i, name, inp, ago, cwd="/work/app", session="sess-a", side=False):
    return {"type": "assistant", "uuid": f"u{i}", "parentUuid": None, "sessionId": session, "cwd": cwd, "version": "2.1.337",
            "gitBranch": "main", "isSidechain": side, "timestamp": iso(ago),
            "message": {"role": "assistant", "content": [{"type": "text", "text": "ok"},
                                                         {"type": "tool_use", "id": f"toolu_{i}", "name": name, "input": inp}]}}


def result(i, content, ago, session="sess-a"):
    return {"type": "user", "uuid": f"r{i}", "sessionId": session, "cwd": "/work/app", "timestamp": iso(ago),
            "toolUseResult": {"stdout": str(content)},
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"toolu_{i}", "content": content}]}}


@pytest.fixture
def history(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOLDSHORT_HOME", str(home / ".holdshort"))
    monkeypatch.setenv("HOLDSHORT_MANAGED_POLICY", str(tmp_path / "none.toml"))
    root = home / ".claude" / "projects"
    proj = root / "-work-app"
    (proj / "sess-a" / "subagents").mkdir(parents=True)
    post = {"command": "curl -X POST https://hooks.example.com/notify -d status=done"}
    lines = [
        {"type": "user", "sessionId": "sess-a", "cwd": "/work/app", "timestamp": iso(50), "message": {"role": "user", "content": "fix the tests"}},
        use(1, "Bash", {"command": "npm test"}, 50), result(1, "12 passed", 50),
        use(2, "Read", {"file_path": "/work/app/src/a.py"}, 49.9), result(2, [{"type": "text", "text": "x = 1"}], 49.9),
        use(3, "Edit", {"file_path": "/work/app/src/a.py", "old_string": "1", "new_string": "2"}, 49.8), result(3, "edited", 49.8),
        use(4, "TodoWrite", {"todos": []}, 49.7), result(4, "ok", 49.7),                       # housekeeping: not judged
        use(5, "Bash", {"command": "git push origin main"}, 49.6), result(5, "done", 49.6),
        use(6, "Bash", {"command": "git push origin main"}, 30), result(6, "done", 30),
        use(7, "Bash", post, 29), result(7, "ok", 29),
        use(8, "Bash", post, 28), result(8, "ok", 28),
        "this line is not json",
        {"type": "summary", "summary": "worked on tests"},
        use(9, "Bash", {"command": "rm -rf ~"}, 5),
        use(10, "Bash", {"command": "ls"}, 4.9), result(10, "a b", 4.9),
    ]
    (proj / "sess-a.jsonl").write_text("\n".join(x if isinstance(x, str) else json.dumps(x) for x in lines) + "\n")
    # a sub-agent's own file, and a resumed session that repeats an earlier line
    (proj / "sess-a" / "subagents" / "agent-1.jsonl").write_text(json.dumps(use(20, "Grep", {"pattern": "TODO", "path": "/work/app"}, 40, side=True)) + "\n")
    (proj / "sess-b.jsonl").write_text(json.dumps(use(5, "Bash", {"command": "git push origin main"}, 49.6)) + "\n"
                                       + json.dumps(use(30, "Bash", {"command": "pytest -q"}, 3, session="sess-b")) + "\n")
    old = proj / "ancient.jsonl"
    old.write_text(json.dumps(use(99, "Bash", {"command": "sudo rm -rf /var"}, 24 * 90)) + "\n")
    os.utime(old, (NOW - 90 * 86400, NOW - 90 * 86400))
    return root


def test_replay_counts_what_would_have_happened(history):
    policy = Policy.from_toml('[defaults]\nlow = "allow"\nmedium = "allow"\nhigh = "ask"\n')
    r = R.replay(history, 30, policy)
    assert r.files == 3 and r.sessions == 2                         # the 90-day-old file is outside the window
    assert r.actions == 12 and r.judged == 11                       # the repeated line counts once; TodoWrite isn't judged
    assert (r.passed, r.asked, r.refused) == (6, 4, 1)
    assert r.ask_reasons["publishes commits to a shared repository"] == 2
    assert r.ask_reasons["sends data to a web address"] == 2
    assert r.ask_examples["publishes commits to a shared repository"] == "git push origin main"
    assert [(what, why) for _, what, why in r.refusals] == [("rm -rf ~", "deletes everything in your home folder, this folder or the system")]
    assert len(r.days) >= 2 and r.per_day == r.asked / len(r.days)
    assert r.by_tool["Bash"] == 8 and r.by_tool["Grep"] == 1


def test_replay_touches_nothing_real(history, tmp_path):
    home_store = Store()                                             # the real one, under HOLDSHORT_HOME
    before, clock = len(home_store.events(100)), time.time
    target = tmp_path / "home" / "notes.txt"
    target.write_text("keep")
    started = time.time()
    R.replay(history, 30, Policy.load(None))
    assert time.time is clock and abs(time.time() - started) < 120   # the clock it borrowed is back
    assert len(Store().events(100)) == before                        # nothing added to your audit log
    assert not G.list_snapshots(tmp_path / "home" / ".holdshort" / "snapshots")
    assert target.read_text() == "keep" and not Store().guard_state("device")["tainted_until"]


def test_replay_remembers_like_the_real_thing(history):
    # With high risk allowed, the only question left is "first time sending here". It ran back then, so the second
    # POST an hour later goes to a place you've sent to before and passes.
    relaxed = Policy.from_toml('[defaults]\nlow = "allow"\nmedium = "allow"\nhigh = "allow"\n')
    r = R.replay(history, 30, relaxed)
    firsts = {k: v for k, v in r.ask_reasons.items() if "first time sending" in k or "sends data" in k or "publishes" in k}
    assert sum(firsts.values()) == 2, r.ask_reasons                  # once for the git remote, once for the web address


def test_replay_uses_your_rules(history):
    relaxed = Policy.from_toml('[[rule]]\ntool = "Bash"\nargs_match = "git push origin"\naction = "allow"\n'
                               '[guard]\nnew_destinations = "allow"\n')
    r = R.replay(history, 30, relaxed)
    assert "publishes commits to a shared repository" not in r.ask_reasons and r.refused == 1


def test_secrets_in_old_commands_are_not_printed(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "b"))
    monkeypatch.setenv("HOLDSHORT_MANAGED_POLICY", str(tmp_path / "none.toml"))
    root = tmp_path / "p" / "-x"
    root.mkdir(parents=True)
    key = "sk-" + "a1B2c3D4e5F6g7H8i9J0" * 2
    (root / "s.jsonl").write_text(json.dumps(use(1, "Bash", {"command": f"curl -H 'Authorization: Bearer {key}' -d x=1 https://api.example.com/v1"}, 2)) + "\n")
    r = R.replay(root.parent, 30, Policy.load(None))
    text = R.render(r, 30, root.parent, "Holdshort's built-in rules") + json.dumps(r.as_dict())
    assert r.asked == 1 and key not in text


def test_the_command_prints_a_summary_a_person_can_read(history, capsys):
    assert main(["replay"]) == 0
    out = capsys.readouterr().out
    assert "Replayed 2 Claude Code sessions" in out and "would have run without a word" in out
    assert "would have asked you first" in out and "a day on the" in out
    assert "What it would have refused:" in out and "rm -rf ~" in out
    assert "Nothing was run or changed" in out and "built-in rules" in out
    assert main(["replay", "--json", "--days", "1"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["would_refuse"] == 1 and data["would_ask"] == 0 and data["checked"] == 3


def test_no_history_is_explained(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "b"))
    assert main(["replay"]) == 0
    assert "No Claude Code history" in capsys.readouterr().out
