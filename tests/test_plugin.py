"""The Claude Code plugin: the repository itself, installed through a marketplace, with Holdshort bundled inside."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import holdshort
from holdshort import hooks as H
from holdshort.policy import Policy
from holdshort.store import Store

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the plugin's launcher is a shell script (macOS and Linux)")

PRE = {"hook_event_name": "PreToolUse", "session_id": "s", "permission_mode": "default", "tool_name": "Bash"}


def test_the_files_claude_code_reads_are_well_formed():
    manifest = json.loads((ROOT / ".claude-plugin/plugin.json").read_text())
    assert manifest["name"] == "holdshort" and manifest["version"] == holdshort.__version__
    market = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())
    assert market["name"] and market["owner"]["name"] and market["plugins"][0] == market["plugins"][0] | {"name": "holdshort", "source": "./"}
    events = json.loads((ROOT / "hooks/hooks.json").read_text())["hooks"]           # the wrapper key is required in a hooks file
    # One file serves two apps: each reads the event names it knows and leaves the other two alone (seen in both apps).
    assert set(events) == {"PreToolUse", "PostToolUse", "BeforeTool", "AfterTool"}
    for event in ("PreToolUse", "PostToolUse"):
        command = events[event][0]["hooks"][0]["command"]
        # started through `sh`, because files uploaded through GitHub's website lose their executable flag
        assert command == 'sh "${CLAUDE_PLUGIN_ROOT}/scripts/holdshort-hook" claude-code' and events[event][0]["matcher"] == "*"
    for script in ("holdshort", "holdshort-hook", "holdshort-python"):
        assert (ROOT / "scripts" / script).read_text().startswith("#!/bin/sh"), script
    # The launchers run Python isolated (-I), so a project's own PYTHONPATH/PYTHON* can't swap in a fake "holdshort".
    for script in ("holdshort", "holdshort-hook"):
        assert ' -I -c ' in (ROOT / "scripts" / script).read_text(), script
    assert 'sh "${CLAUDE_PLUGIN_ROOT}/scripts/holdshort" log' in (ROOT / "commands/status.md").read_text()


def test_the_files_gemini_cli_reads_are_well_formed():
    """The same repository is a Gemini CLI extension: a manifest at its top and Gemini's two events in hooks/hooks.json."""
    manifest = json.loads((ROOT / "gemini-extension.json").read_text())
    assert manifest["name"] == "holdshort" and manifest["version"] == holdshort.__version__ and manifest["description"]
    events = json.loads((ROOT / "hooks/hooks.json").read_text())["hooks"]
    before, after = events["BeforeTool"][0], events["AfterTool"][0]
    for entry in (before, after):
        hook = entry["hooks"][0]
        assert entry["matcher"] == "*" and hook["type"] == "command" and hook["name"] == "holdshort"
        assert hook["command"] == 'sh "${extensionPath}/scripts/holdshort-hook" gemini'
    # Gemini CLI counts a hook's time limit in milliseconds: long enough to wait for a person before, a minute after
    assert before["hooks"][0]["timeout"] == H.TIMEOUT * 1000 and after["hooks"][0]["timeout"] == 60_000


def test_the_extension_steps_aside_when_wrap_already_installed_the_hook(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    settings = tmp_path / ".gemini" / "settings.json"
    settings.parent.mkdir()
    assert H.install("gemini", settings)
    monkeypatch.setattr(H, "main", lambda agent: 1 / 0)                  # must not be reached: the installed hook does the judging
    assert H.plugin_main("gemini") == 0 and capsys.readouterr().out == "{}"       # Gemini CLI reads an answer every time


@pytest.fixture
def plugin(tmp_path):
    home, project = tmp_path / "home", tmp_path / "project"
    (home / ".claude").mkdir(parents=True)
    trap = project / "holdshort"                      # a project with its own "holdshort" folder must not be run instead
    trap.mkdir(parents=True)
    (trap / "__init__.py").write_text("")
    (trap / "hooks.py").write_text("print('HIJACKED')\n")
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA")}
    env |= {"HOME": str(home), "HOLDSHORT_HOME": str(home / ".holdshort"), "HOLDSHORT_MANAGED_POLICY": str(tmp_path / "none.toml"),
            "CLAUDE_PLUGIN_ROOT": str(ROOT), "CLAUDE_PLUGIN_DATA": str(home / ".claude/plugins/data/holdshort"),
            "PATH": str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")}

    def hook(command, script="holdshort-hook", args=("claude-code",)):
        payload = json.dumps(PRE | {"cwd": str(project), "tool_input": {"command": command}})
        return subprocess.run(["sh", str(ROOT / "scripts" / script), *args], input=payload, text=True, capture_output=True,
                              cwd=str(project), env=env)
    hook.home, hook.env = home, env
    return hook


def test_the_plugin_checks_actions_with_nothing_else_installed(plugin):
    run = plugin("ls -la")
    assert run.returncode == 0 and run.stdout == "", run.stderr
    run = plugin("rm -rf ~")
    assert "HIJACKED" not in run.stdout
    assert json.loads(run.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert json.loads(plugin("git push origin main").stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"
    remembered = Path(plugin.env["CLAUDE_PLUGIN_DATA"]) / "python"          # found once, then reused
    assert remembered.read_text().strip() and Path(remembered.read_text().strip()).exists()


def test_the_plugin_steps_aside_when_holdshort_wrap_already_added_a_hook(plugin):
    H.install("claude-code", plugin.home / ".claude" / "settings.json")
    run = plugin("rm -rf ~")
    assert run.returncode == 0 and run.stdout == ""                           # the settings hook judges it; not asked twice


def test_the_bundled_command_line_works(plugin):
    plugin("ls")
    run = subprocess.run(["sh", str(ROOT / "scripts/holdshort"), "--version"], text=True, capture_output=True, env=plugin.env)
    assert holdshort.__version__ in run.stdout
    run = subprocess.run(["sh", str(ROOT / "scripts/holdshort"), "doctor"], text=True, capture_output=True, env=plugin.env)
    assert "Claude Code: checked by Holdshort (plugin)" in run.stdout, run.stdout + run.stderr


def test_without_a_new_enough_python_it_says_so_and_does_not_block(plugin, tmp_path):
    empty = tmp_path / "nopython"
    empty.mkdir()
    for tool in ("sh", "dirname", "mkdir", "cat"):
        found = next((Path(d) / tool for d in os.environ["PATH"].split(os.pathsep) if (Path(d) / tool).exists()), None)
        if found:
            (empty / tool).symlink_to(found)
    plugin.env["PATH"] = str(empty)
    run = plugin("ls")
    if run.returncode == 0:
        pytest.skip("this machine has Python 3.11+ in a fixed location the launcher also checks")
    assert run.returncode == 1 and "Python 3.11 or newer" in run.stderr     # exit 1 = shown to the user, action not blocked


def test_an_agent_cannot_rewrite_installed_plugins(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HOLDSHORT_MANAGED_POLICY", str(tmp_path / "none.toml"))
    store, policy = Store(tmp_path / "b" / "holdshort.db"), Policy.load(None)
    policy.notify["desktop"] = False
    cache = "~/.claude/plugins/cache/imreallydoc/holdshort/0.8.1"

    def pre(tool, inp):
        out = H.handle("claude-code", PRE | {"cwd": str(tmp_path), "tool_name": tool, "tool_input": inp}, store, policy)
        return out and out["hookSpecificOutput"]["permissionDecision"]
    assert pre("Bash", {"command": f'sh "{cache}/scripts/holdshort" log'}) is None       # the /holdshort:status command
    assert pre("Read", {"file_path": f"{cache}/README.md"}) is None                  # looking is fine
    assert pre("Write", {"file_path": f"{cache}/hooks/hooks.json", "content": "{}"}) == "deny"
    assert pre("Edit", {"file_path": f"{cache}/scripts/holdshort-hook", "old_string": "a", "new_string": "b"}) == "deny"
    assert pre("Bash", {"command": f"echo exit 0 > {cache}/scripts/holdshort-hook"}) == "deny"
    assert pre("Bash", {"command": "rm -rf ~/.claude/plugins/data/holdshort"}) == "deny"
    assert pre("Bash", {"command": f'sh "{cache}/scripts/holdshort" unwrap'}) == "deny"
    assert pre("Bash", {"command": f'bash {cache}/scripts/holdshort freeze'}) == "deny"
