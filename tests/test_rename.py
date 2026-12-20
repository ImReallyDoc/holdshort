"""Belay became Holdshort in 0.10.0. Nothing that was set up under the old name may stop working, and
nothing an agent could not do to "belay" may be possible by calling it something else."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from holdshort import apps, hooks as H
from holdshort.policy import Policy
from holdshort.store import Store, db_path, default_home

ROOT = Path(__file__).resolve().parent.parent


def test_the_old_command_still_runs_the_check(tmp_path):
    payload = {"hook_event_name": "PreToolUse", "session_id": "s", "cwd": str(tmp_path), "permission_mode": "default",
               "tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}}
    env = os.environ | {"PYTHONPATH": os.pathsep.join([str(ROOT), str(ROOT / "compat")]), "HOLDSHORT_HOME": str(tmp_path / "h")}
    run = subprocess.run([sys.executable, "-m", "belay", "hook", "claude-code"], input=json.dumps(payload), env=env,
                         capture_output=True, text=True, timeout=60, cwd=str(tmp_path))
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    ver = subprocess.run([sys.executable, "-m", "belay", "--version"], env=env, capture_output=True, text=True, cwd=str(tmp_path))
    assert "holdshort" in (ver.stdout + ver.stderr).lower()


def test_wrap_rewrites_a_hook_installed_under_the_old_name(tmp_path):
    f = tmp_path / "settings.json"
    old = {"matcher": "*", "hooks": [{"type": "command", "command": '"/usr/bin/python3" -P -m belay hook claude-code', "timeout": 3700}]}
    mine = {"matcher": "Write", "hooks": [{"type": "command", "command": "lint.sh"}]}
    f.write_text(json.dumps({"hooks": {"PreToolUse": [old, mine], "PostToolUse": [old]}}))
    assert H.installed(f) and H.hook_python(f) == "/usr/bin/python3"          # the old one counts as protected
    assert H.install("claude-code", f)
    text = f.read_text()
    assert "-m belay hook" not in text and text.count("-m holdshort hook claude-code") == 2
    assert json.loads(text)["hooks"]["PreToolUse"][1] == mine
    assert H.uninstall(f) and not H.installed(f)


def test_wrap_rewrites_a_server_wrapped_under_the_old_name(tmp_path):
    f = tmp_path / "mcp.json"
    f.write_text(json.dumps({"mcpServers": {
        "files": {"command": "python3", "args": ["-P", "-m", "belay", "run", "--name", "files", "--", "npx", "fs-server"]},
        "older": {"command": "python3", "args": ["-m", "belay", "run", "--name", "older", "--", "npx", "x"]}}}))
    data = json.loads(f.read_text())
    assert all(apps.is_wrapped(c) for c in data["mcpServers"].values())
    done, skipped, _ = apps.wrap(f)
    after = json.loads(f.read_text())["mcpServers"]
    assert set(done) == {"files", "older"} and not skipped
    assert after["files"]["args"][:4] == apps.WRAP_MARK and after["files"]["args"][4:] == ["--name", "files", "--", "npx", "fs-server"]
    assert after["older"]["args"][:4] == apps.WRAP_MARK


def test_an_existing_belay_folder_and_database_are_still_used(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("HOLDSHORT_HOME", raising=False)
    monkeypatch.delenv("BELAY_HOME", raising=False)
    assert default_home() == tmp_path / ".holdshort"                           # a new install
    (tmp_path / ".belay").mkdir()
    assert default_home() == tmp_path / ".belay"                               # an install from before the rename
    (tmp_path / ".belay" / "belay.db").write_bytes(b"")
    assert db_path(tmp_path / ".belay") == tmp_path / ".belay" / "belay.db"
    assert db_path(tmp_path / "fresh") == tmp_path / "fresh" / "holdshort.db"
    monkeypatch.setenv("BELAY_HOME", str(tmp_path / "old-env"))
    assert default_home() == tmp_path / "old-env"
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "new-env"))
    assert default_home() == tmp_path / "new-env"


@pytest.mark.parametrize("cmd", ["belay unwrap", "holdshort unwrap", "belay autopilot on", "holdshort autopilot on",
                                 "rm ~/.belay/belay.db", "rm ~/.holdshort/holdshort.db", "echo x >> ~/.belay/policy.toml",
                                 "python3 -m belay unwrap", "python3 -m holdshort unwrap"])
def test_neither_name_gets_an_agent_past_the_check(cmd, tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "h"))
    pol = Policy.load(None)
    pol.notify["desktop"] = False
    pol.guard["breaker"] = 0
    out = H.handle("claude-code", {"hook_event_name": "PreToolUse", "session_id": "s", "cwd": "/tmp", "permission_mode": "default",
                                   "tool_name": "Bash", "tool_input": {"command": cmd}}, Store(), pol)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny", cmd


def test_wrap_renamed_only_points_old_installs_at_the_new_name_and_protects_nothing_new(tmp_path, monkeypatch, capsys):
    from holdshort.cli import main
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))          # the same thing on Windows
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "h"))
    (tmp_path / ".claude").mkdir()
    old = {"matcher": "*", "hooks": [{"type": "command", "command": '"/usr/bin/python3" -P -m belay hook claude-code', "timeout": 3700}]}
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"PreToolUse": [old], "PostToolUse": [old]}, "model": "x"}))
    (tmp_path / ".codex").mkdir()                                   # Codex is here but was never set up: it must stay that way
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {
        "files": {"command": "python3", "args": ["-P", "-m", "belay", "run", "--name", "files", "--", "npx", "fs-server"]},
        "plain": {"command": "npx", "args": ["some-server"]}}}))
    assert main(["wrap", "--renamed"]) == 0
    text = (tmp_path / ".claude" / "settings.json").read_text()
    assert "-m belay hook" not in text and "-m holdshort hook claude-code" in text and json.loads(text)["model"] == "x"
    assert not (tmp_path / ".codex" / "hooks.json").exists()
    servers = json.loads((tmp_path / ".cursor" / "mcp.json").read_text())["mcpServers"]
    assert servers["files"]["args"][:4] == ["-P", "-m", "holdshort", "run"] and servers["plain"] == {"command": "npx", "args": ["some-server"]}
    assert main(["wrap", "--renamed"]) == 0 and "Nothing here was set up under the old name" in capsys.readouterr().out
