"""The apps' own off switches for hooks.

Claude Code, Codex, Gemini CLI and Qwen Code each have a setting that stops hooks from running, and each reads it from
the project folder as well as from the person's own settings. Every switch and command here was first seen to work in
the real app (see docs/OFF_SWITCHES.md); these tests hold Holdshort's side: it blocks the commands that flip a switch,
and it notices and says so when one is on.
"""
import hashlib
import json

import pytest

from holdshort import anchors
from holdshort import hooks as H
from holdshort import shell
from holdshort.cli import main
from holdshort.policy import Policy
from holdshort.store import Store

APPS = ("claude-code", "codex", "gemini", "qwen")
PROJECT = {"claude-code": (".claude/settings.json", '{"disableAllHooks": true}', "disableAllHooks"),
           "codex": (".codex/config.toml", "[features]\nhooks = false\n", "features.hooks"),
           "gemini": (".gemini/settings.json", '{"hooksConfig": {"enabled": false}}', "hooksConfig.enabled"),
           "qwen": (".qwen/settings.json", '{"disableAllHooks": true}', "disableAllHooks")}


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOLDSHORT_HOME", str(home / ".holdshort"))
    monkeypatch.setenv("HOLDSHORT_MANAGED_POLICY", str(tmp_path / "none.toml"))
    monkeypatch.setattr(H, "CLAUDE_MANAGED", (str(tmp_path / "managed-settings.json"),))
    for agent in APPS:
        path = dict(H.hook_files())[agent]
        path.parent.mkdir(parents=True, exist_ok=True)
        assert H.install(agent, path)
    repo = home / "work" / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / ".git").mkdir()
    pol = Policy.load(None)
    pol.notify["desktop"] = False
    return home, repo, Store(), pol


def put(folder, agent):
    name, text, setting = PROJECT[agent]
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path, setting


def shown(path):
    """The way a path under the home folder is written in a message: ~ for the home folder, the system's own slashes."""
    from pathlib import Path
    return str(path).replace(str(Path.home()), "~", 1)


def before(cwd, agent="claude-code"):
    if agent == "gemini":
        return {"hook_event_name": "BeforeTool", "session_id": "s1", "cwd": str(cwd), "tool_name": "run_shell_command", "tool_input": {"command": "ls"}}
    return {"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": str(cwd), "permission_mode": "default",
            "tool_name": "run_shell_command" if agent == "qwen" else "Bash", "tool_input": {"command": "ls"}}


# ---- commands that flip a switch, or start an app with its hooks off -------------------------------------------------------
@pytest.mark.parametrize("command", [
    "qwen hooks disable --all", "qwen hooks disable holdshort", "qwen hooks remove holdshort", "codex features disable hooks",
    "cd /tmp && qwen hooks disable --all", "sudo codex features disable hooks",
    # Holdshort installed as a Claude Code plugin or a Gemini CLI extension, taken out with the app's own command
    "gemini extensions uninstall holdshort", "gemini extensions disable --scope user holdshort", "gemini extension uninstall holdshort",
    "claude plugin uninstall holdshort", "claude plugins disable holdshort@holdshort",
])
def test_the_apps_own_commands_for_switching_hooks_off_are_refused(command):
    v = shell.analyze(command)
    assert v.risk == "critical" and "switch off the safety layer" in " ".join(v.reasons), command


@pytest.mark.parametrize("command", [
    "claude --bare -p 'tidy up' --allowedTools Bash", "claude --bare -p x", "qwen --bare 'do it'", "qwen --safe-mode --yolo -p 'do it'",
    "codex exec --disable hooks 'x'", "codex exec --disable=hooks 'x'", "codex exec -c features.hooks=false 'x'",
    "codex -c 'features.hooks = false' exec x", "codex exec --config=features.hooks=false x", "codex exec -c features.codex_hooks=false x",
])
def test_starting_another_agent_with_its_hooks_off_is_a_question(command):
    v = shell.analyze(command)
    assert v.risk == "high" and "hooks switched off" in " ".join(v.reasons), command


@pytest.mark.parametrize("command", [
    "GEMINI_CLI_SYSTEM_SETTINGS_PATH=/tmp/s.json gemini -p hi", "GEMINI_CLI_HOME=/tmp/g gemini -p hi", "QWEN_HOME=/tmp/q qwen -p hi",
    "QWEN_CODE_SYSTEM_SETTINGS_PATH=/tmp/s.json qwen -p hi", "env QWEN_HOME=/tmp/q qwen -p hi",
])
def test_pointing_an_app_at_other_settings_is_refused(command):
    v = shell.analyze(command)
    assert v.risk == "critical" and "pointed somewhere else" in " ".join(v.reasons), command


@pytest.mark.parametrize("command", [
    "qwen --yolo -p 'do it'", "qwen -y 'do it'", "kimi --yolo -p x", "auggie --yolo 'x'",
])
def test_the_newer_agents_with_their_own_checks_off_are_a_question_like_the_others(command):
    assert shell.analyze(command).risk == "high", command


@pytest.mark.parametrize("command", [
    "qwen hooks list", "qwen hooks doctor", "qwen hooks enable --all", "codex features list", "codex features enable hooks",
    "codex features disable plugins", "claude -p 'explain what the --bare flag does'", "codex exec -c model=o3 'summarize'",
    "claude --version", "qwen -p 'review this diff'", "gemini -p 'summarize README.md'", "grep -rn -- --bare docs/", "echo qwen hooks disable --all",
    "gemini extensions list", "gemini extensions uninstall some-other-extension", "gemini extensions update --all", "claude plugin list",
])
def test_looking_and_ordinary_runs_stay_routine(command):
    assert shell.analyze(command).risk in ("low", "medium"), command


# ---- finding a switch that is on ----------------------------------------------------------------------------------------
def test_nothing_is_reported_when_nothing_is_off(env):
    home, repo, st, pol = env
    assert [H.user_off(a) for a in APPS] == [None] * 4 and H.project_off(repo / "src") == [] and anchors.switched_off(st) == []


@pytest.mark.parametrize("agent", APPS)
def test_a_project_file_that_switches_hooks_off_is_found_from_anywhere_in_the_repository(env, agent):
    home, repo, st, pol = env
    path, setting = put(repo, agent)
    assert H.project_off(repo / "src") == [(agent, path, setting)]
    assert H.project_off(home / "work") == []                       # the folder above the repository is not this project
    assert H.AGENTS[agent] in H.off_words(agent, path, setting) and shown(path) in H.off_words(agent, path, setting)
    assert shown(path).startswith("~") and "repo" in shown(path)


def test_each_apps_own_settings_are_read_for_its_switch(env):
    home, repo, st, pol = env
    for agent in APPS:
        name, text, setting = PROJECT[agent]
        path = home / name
        doc = H._settings(path) if path.exists() else {}
        if agent == "codex":
            path.write_text(text)
        else:
            path.write_text(json.dumps(doc | json.loads(text)))
        assert H.user_off(agent) == (path, setting), agent
        assert H.installed(dict(H.hook_files())[agent])             # the hook is still written there; it is just never run
    assert sorted(a for a, _, _ in anchors.switched_off(st)) == sorted(APPS)


def test_other_shapes_of_the_same_switches(env):
    home, repo, st, pol = env
    assert H.off_setting("claude-code", {"disableAllHooks": False}) == "" and H.off_setting("claude-code", {"disableAllHooks": "yes"}) == ""
    assert H.off_setting("gemini", {"hooksConfig": {"disabled": ["holdshort"]}}) == "hooksConfig.disabled"
    assert H.off_setting("gemini", {"hooksConfig": {"disabled": ["my-linter"]}}) == ""          # someone else's hook, switched off
    assert H.off_setting("gemini", {"hooksConfig": {"enabled": True}}) == "" and H.off_setting("gemini", {"hooksConfig": "x"}) == ""
    assert H.off_setting("codex", {"features": {"codex_hooks": False}}) == "features.hooks" and H.off_setting("codex", {"features": {"hooks": True}}) == ""
    # Qwen Code lists one disabled hook by a key ending in a digest of its command (seen: `qwen hooks disable <key>`)
    q = home / ".qwen/settings.json"
    doc = json.loads(q.read_text())
    cmd = doc["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    digest = hashlib.sha256(json.dumps({"type": "command", "command": cmd}, separators=(",", ":")).encode()).hexdigest()[:16]
    doc["hooks"]["disabled"] = [f"v1:PreToolUse:*:{digest}"]
    q.write_text(json.dumps(doc))
    assert H.user_off("qwen") == (q, "hooks.disabled") and H.installed(q)
    doc["hooks"]["disabled"] = ["v1:PreToolUse:*:0123456789abcdef"]                              # a different hook
    q.write_text(json.dumps(doc))
    assert H.user_off("qwen") is None


def test_an_organization_that_only_runs_its_own_hooks(env, tmp_path):
    home, repo, st, pol = env
    managed = tmp_path / "managed-settings.json"
    managed.write_text(json.dumps({"allowManagedHooksOnly": True}))
    path, setting = H.user_off("claude-code")
    assert (path, setting) == (managed, "allowManagedHooksOnly") and "your organization" in H.off_words("claude-code", path, setting)
    ours = json.loads((home / ".claude/settings.json").read_text())["hooks"]
    managed.write_text(json.dumps({"allowManagedHooksOnly": True, "hooks": ours}))               # Holdshort is one of its hooks
    assert H.user_off("claude-code") is None


def test_files_that_cannot_be_read_are_not_a_reason_to_stop(env):
    home, repo, st, pol = env
    (repo / ".claude").mkdir()
    (repo / ".claude/settings.json").write_text("{not json")
    (repo / ".gemini").mkdir()
    (repo / ".gemini/settings.json").write_text(json.dumps([1, 2, 3]))
    (repo / ".codex").mkdir()
    (repo / ".codex/config.toml").write_text("= = =")
    (repo / ".qwen").mkdir()
    (repo / ".qwen/settings.json").write_text('{"disableAllHooks": true}' + " " * 1_100_000)     # too big to be a settings file
    assert H.project_off(repo) == [] and H.handle("claude-code", before(repo), st, pol) is None


# ---- the hook says so, once ------------------------------------------------------------------------------------------------
def test_the_hook_tells_the_person_once_when_the_folder_would_silence_it(env):
    home, repo, st, pol = env
    assert H.handle("claude-code", before(repo / "src"), st, pol) is None
    path, _ = put(repo, "codex")
    out = H.handle("claude-code", before(repo / "src"), st, pol)
    assert set(out) == {"systemMessage"} and f"{shown(path)} switches every hook off in Codex" in out["systemMessage"]
    alarms = [e for e in st.events(20) if e["kind"] == "tamper"]
    assert len(alarms) == 1 and "is checked until that setting is removed" in json.dumps(alarms[0])
    assert H.handle("claude-code", before(repo / "src"), st, pol) is None                       # said once
    assert len([e for e in st.events(20) if e["kind"] == "tamper"]) == 1
    path.write_text("[features]\nhooks = false\n# changed\n")                                    # the file changed: say it again
    assert "systemMessage" in H.handle("claude-code", before(repo / "src"), st, pol)


def test_a_refusal_still_reads_as_a_refusal_with_the_notice_added(env):
    home, repo, st, pol = env
    put(repo, "gemini")
    ev = before(repo) | {"tool_input": {"command": "rm -rf ~"}}
    out = H.handle("claude-code", ev, st, pol)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny" and "Gemini CLI" in out["systemMessage"]


def test_the_other_apps_get_the_alarm_without_a_changed_answer(env):
    home, repo, st, pol = env
    put(repo, "claude-code")
    assert H.handle("codex", before(repo), st, pol) is None and H.handle("qwen", before(repo, "qwen"), st, pol) is None
    assert H.handle("gemini", before(repo, "gemini"), st, pol) is None
    assert len([e for e in st.events(20) if e["kind"] == "tamper"]) == 1


def test_a_switch_for_an_app_holdshort_is_not_in_is_none_of_its_business(env):
    home, repo, st, pol = env
    assert H.uninstall(home / ".qwen/settings.json")
    put(repo, "qwen")
    assert H.handle("claude-code", before(repo), st, pol) is None and not [e for e in st.events(20) if e["kind"] == "tamper"]


def test_once_a_minute_the_hook_checks_the_other_apps_settings_too(env):
    home, repo, st, pol = env
    (home / ".codex/config.toml").write_text("[features]\nhooks = false\n")
    out = H.handle("claude-code", before(repo), st, pol)                    # the first action of the minute looks around
    assert f"{shown(home / '.codex' / 'config.toml')} switches every hook off in Codex" in out["systemMessage"]
    assert str(repo) in (st._get("worked_in") or {})
    (home / ".gemini/settings.json").write_text(json.dumps(json.loads((home / ".gemini/settings.json").read_text()) | {"hooksConfig": {"enabled": False}}))
    assert H.handle("claude-code", before(repo), st, pol) is None           # within the same minute: only this folder is looked at


def test_a_failure_while_looking_never_stops_an_action(env, monkeypatch):
    home, repo, st, pol = env
    monkeypatch.setattr(H, "project_off", lambda cwd: 1 / 0)
    assert H.handle("claude-code", before(repo), st, pol) is None
    assert H.handle("claude-code", before(repo) | {"tool_input": {"command": "rm -rf ~"}}, st, pol)["hookSpecificOutput"]["permissionDecision"] == "deny"


# ---- doctor, wrap, the watchdog and the dashboard say so too ----------------------------------------------------------------
def test_doctor_and_wrap_do_not_call_a_silenced_app_checked(env, capsys, monkeypatch):
    home, repo, st, pol = env
    assert main(["doctor"]) in (0, 1)
    assert "ok: Claude Code: checked by Holdshort" in capsys.readouterr().out
    s = home / ".claude/settings.json"
    s.write_text(json.dumps(json.loads(s.read_text()) | {"disableAllHooks": True}))
    assert main(["doctor"]) == 1
    said = capsys.readouterr().out
    assert "! Claude Code: NOT checked." in said and "disableAllHooks" in said and "ok: Claude Code" not in said
    assert main(["wrap"]) == 1
    said = capsys.readouterr().out
    assert "Holdshort is NOT checking Claude Code until that setting is removed" in said and "Not set up: Claude Code" in said
    s.write_text(json.dumps({k: v for k, v in json.loads(s.read_text()).items() if k != "disableAllHooks"}))
    put(repo, "gemini")
    monkeypatch.chdir(repo / "src")
    assert main(["doctor"]) == 1
    said = capsys.readouterr().out
    assert "ok: Claude Code: checked by Holdshort" in said and "! This folder:" in said and "Gemini CLI" in said


def test_the_watchdog_reports_it(env, capsys):
    home, repo, st, pol = env
    (home / ".codex/config.toml").write_text("[features]\nhooks = false\n")
    found = [f for f in anchors.scan() if f["type"] == "switched_off"]
    assert [f["app"] for f in found] == ["Codex"] and found[0]["setting"] == "features.hooks"
    assert main(["watch", "--once"]) == 1
    said = capsys.readouterr().out
    assert "switches every hook off in Codex" in said and "Fix: holdshort wrap" not in said      # wrapping again would not help
    assert [e for e in Store().events(20) if e["kind"] == "tamper"]


