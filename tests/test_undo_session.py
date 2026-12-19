"""Undo a whole agent session: every file goes back to how it was before that session first touched it."""
from pathlib import Path

from holdshort import guard as G
from holdshort import hooks as H
from holdshort.cli import main
from holdshort.policy import Policy
from holdshort.store import Store, default_home


def act(st, pol, session, tool, inp, cwd):
    out = H.handle("claude-code", {"hook_event_name": "PreToolUse", "session_id": session, "cwd": str(cwd), "permission_mode": "bypassPermissions",
                                   "tool_name": tool, "tool_input": inp}, st, pol)
    return ((out or {}).get("hookSpecificOutput") or {}).get("permissionDecision", "silent")


def test_a_session_is_undone_as_one(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "home"))
    proj = tmp_path / "proj"
    proj.mkdir()
    a, b, c, new = proj / "a.py", proj / "b.py", proj / "c.txt", proj / "new.py"
    a.write_text("a v1")
    b.write_text("b v1")
    c.write_text("c v1")
    st, pol = Store(), Policy.load(None)
    pol.notify["desktop"] = False

    # session one: edits a twice and b once, creates a file, overwrites c from the shell
    for text in ("a v2", "a v3"):
        assert act(st, pol, "one", "Write", {"file_path": str(a), "content": text}, proj) == "silent"
        a.write_text(text)
    assert act(st, pol, "one", "Edit", {"file_path": str(b), "old_string": "v1", "new_string": "v2"}, proj) == "silent"
    b.write_text("b v2")
    assert act(st, pol, "one", "Write", {"file_path": str(new), "content": "brand new"}, proj) == "silent"
    new.write_text("brand new")
    assert act(st, pol, "one", "Bash", {"command": "cp a.py c.txt"}, proj) == "silent"
    c.write_text("a v3")
    # session two: one more edit to b
    assert act(st, pol, "two", "Write", {"file_path": str(b), "content": "b v3"}, proj) == "silent"
    b.write_text("b v3")

    root = default_home() / "snapshots"
    groups = {g["session"].split(":")[1]: g for g in G.sessions(root)}
    assert set(groups) == {"one", "two"}
    assert set(groups["one"]["files"]) == {str(a.resolve()), str(b.resolve()), str(c.resolve())}
    assert list(groups["one"]["new"]) == [str(new.resolve())]

    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert main(["undo", "--session"]) == 0
    listing = capsys.readouterr().out
    assert "claude-code:one" in listing and "3 files changed, 1 new" in listing and "claude-code:two" in listing
    number = next(ln.split(".")[0].strip() for ln in listing.splitlines() if "claude-code:one" in ln)
    assert main(["undo", "--session", number]) == 1 and a.read_text() == "a v3"       # no one there to say yes: nothing changes
    capsys.readouterr()

    assert main(["undo", "--session", number, "--yes"]) == 0
    out = capsys.readouterr().out
    assert (a.read_text(), b.read_text(), c.read_text()) == ("a v1", "b v1", "c v1")  # the first copy of each, not the latest
    assert new.read_text() == "brand new" and "left alone" in out and str(new.resolve()) in out   # never deletes
    assert Path(str(a) + ".before-undo").read_text() == "a v3"                         # and what was there is kept
    assert any(e["decision"] == "undone" for e in Store().events(5))

    assert main(["undo", "--session", number, "--yes"]) == 0
    assert "already the way it was" in capsys.readouterr().out
    assert main(["undo", "--session", "nope"]) == 1
    assert main(["undo"]) == 0 and "holdshort undo --session" in capsys.readouterr().out   # single-file undo still lists copies only


def test_a_tampered_copy_is_not_restored(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "home"))
    f = tmp_path / "f.txt"
    f.write_text("original")
    st, pol = Store(), Policy.load(None)
    pol.notify["desktop"] = False
    act(st, pol, "s", "Write", {"file_path": str(f), "content": "changed"}, tmp_path)
    f.write_text("changed")
    root = default_home() / "snapshots"
    group = G.sessions(root)[0]
    snap = next(iter(group["files"].values()))
    (root / snap["id"] / "file").write_text("something an attacker put here")
    done = G.restore_session(root, group)
    assert done["restored"] == [] and done["failed"] and f.read_text() == "changed"
