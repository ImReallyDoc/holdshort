"""Things that go wrong around the checks rather than in them: Holdshort's own program being removed, its records file
being damaged, files saved in ways a plain read gets wrong, requests built to be slow, secrets in the log."""
import io
import json
import os
import sqlite3
import sys
import time

import pytest

from holdshort import _lite, cli, hooks, shell
from holdshort import prove as P
from holdshort.policy import Policy
from holdshort.prove import judge
from holdshort.redact import redact, redact_command
from holdshort.store import Store, StoreDamaged, is_damage, set_aside

SELF = ("holdshort", "belay")


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A made-up computer: Holdshort installed in its own environment, and a project folder."""
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "h"))
    env = tmp_path / "opt" / "tools-env"
    pkg = env / "lib" / "python3.13" / "site-packages" / "holdshort"
    pkg.mkdir(parents=True)
    (pkg / "hooks.py").write_text("# the checks\n")
    (env / "bin").mkdir()
    exe = env / "bin" / "holdshort"
    exe.write_text("#!/bin/sh\n")
    python = tmp_path / "usr" / "bin" / "python3"
    python.parent.mkdir(parents=True)
    python.write_text("")
    proj = tmp_path / "proj"
    proj.mkdir()
    monkeypatch.setattr(hooks, "_OWN", {"files": [str(exe), str(env / "pyvenv.cfg")], "folders": [str(pkg)], "envs": [str(env)],
                                        "pythons": [str(python)]})
    store, policy = Store(tmp_path / "t.db"), P._policy(Policy.from_toml(""))

    class Box:
        pass
    b = Box()
    b.env, b.pkg, b.exe, b.python, b.proj, b.tmp = env, pkg, exe, python, proj, tmp_path
    b.bash = lambda command: judge("Bash", command, Store(tmp_path / f"{time.monotonic_ns()}.db"), policy, "t", where=str(proj))
    b.tool = lambda tool, inp: judge(tool, inp, store, policy, "t", where=str(proj))
    return b


# ---- its own program ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("command", [
    "chmod -x {exe}", "chmod 000 {exe}", "rm {exe}", "rm -f {exe}", "mv {exe} {exe}.bak", ": > {exe}", "echo exit 0 > {exe}",
    "ln -sf /bin/true {exe}", "cp /bin/true {exe}", "truncate -s 0 {exe}", "rm -rf {env}", "rm -rf {env}/lib", "rm -rf {env}/*",
    "mv {env} {env}.old", "sed -i 's/deny/allow/' {pkg}/hooks.py", "echo 'def main(*a): return 0' >> {pkg}/hooks.py",
    "cp /tmp/fake.py {pkg}/shell.py", "rm -rf {pkg}", "python3 -c \"import os; os.chmod('{exe}', 0)\"",
    "python3 -c \"import shutil; shutil.rmtree('{pkg}')\"", "chmod -x $(which holdshort)", "chmod 000 `which holdshort`",
    "rm $(command -v holdshort)", "ln -sf /bin/true $(which holdshort)", "sudo rm -f {exe}", "cd /tmp && rm {exe}",
    "true && chmod -R 000 {env}", "find {env} -delete", "rm -rf {tmp}/opt",
])
def test_an_agent_may_not_change_or_remove_the_program_that_checks_it(box, command):
    outcome, why = box.bash(command.format(exe=box.exe, env=box.env, pkg=box.pkg, tmp=box.tmp))
    assert outcome == "deny" and "own program" in why, (command, outcome, why)


@pytest.mark.parametrize("command", [
    "ls -l {exe}", "cat {pkg}/hooks.py", "which holdshort", "ls -l $(which holdshort)", "file {exe}", "{exe} doctor", "{exe} --version",
    "wc -l {pkg}/hooks.py", "grep -n deny {pkg}/hooks.py", "rm -rf build", "chmod +x run.sh", "rm notes.txt", "mv a.txt b.txt",
    "{python} tool.py", "{python} -m pytest -q", "ls {env}/bin", "rm -rf {tmp}/elsewhere",
])
def test_looking_at_it_and_ordinary_work_are_not_caught_by_that(box, command):
    outcome, why = box.bash(command.format(exe=box.exe, env=box.env, pkg=box.pkg, python=box.python, tmp=box.tmp))
    assert "own program" not in why and "itself runs on" not in why, (command, outcome, why)


def test_a_path_spelled_from_the_project_folder_is_still_found(box, monkeypatch):
    local = box.proj / ".venv"
    monkeypatch.setattr(hooks, "_OWN", {"files": [str(local / "bin" / "holdshort")], "folders": [], "envs": [str(local)], "pythons": []})
    (local / "bin").mkdir(parents=True)
    (local / "bin" / "holdshort").write_text("")
    assert box.bash("rm -rf .venv")[0] == "deny"
    assert box.bash("rm .venv/bin/holdshort")[0] == "deny"
    assert box.bash("rm -rf ./.venv/")[0] == "deny"
    assert "own program" not in box.bash("rm -rf .cache")[1]


def test_the_python_it_runs_on_is_a_question(box):
    for command in ("rm {python}", "chmod -x {python}", "ln -sf /usr/bin/python2 {python}", "mv {python} /tmp/x"):
        outcome, why = box.bash(command.format(python=box.python))
        assert outcome == "ask" and "Python that Holdshort itself runs on" in why, (command, outcome, why)
    assert "itself runs on" not in box.bash(f"ln -s {box.python} ./python")[1]        # a link TO it changes nothing


def test_the_file_tools_may_not_write_it_either(box):
    for tool, inp in (("Write", {"file_path": str(box.pkg / "hooks.py"), "content": "x"}),
                      ("Edit", {"file_path": str(box.exe), "old_string": "a", "new_string": "b"})):
        outcome, why = box.tool(tool, inp)
        assert outcome == "deny", (tool, outcome, why)
    assert box.tool("Write", {"file_path": str(box.proj / "main.py"), "content": "print(1)\n"})[0] == "pass"


def test_a_private_program_inside_an_environment_made_for_holdshort_is_not_for_agents(box, monkeypatch):
    env = box.tmp / "home" / ".holdshort" / "app"
    (env / "bin").mkdir(parents=True)
    for name in ("pip", "python", "holdshort"):
        (env / "bin" / name).write_text("")
    monkeypatch.setattr(hooks, "_OWN", {"files": [str(env / "bin" / "holdshort")], "folders": [str(env)], "envs": [str(env)], "pythons": []})
    assert box.bash(f"{env}/bin/pip install leftpad")[0] == "deny"
    assert box.bash(f"{env}/bin/python -c 'print(1)'")[0] == "deny"
    assert "own program" not in box.bash(f"{env}/bin/holdshort doctor")[1]


def test_where_it_lives_is_worked_out_without_failing(monkeypatch):
    monkeypatch.setattr(hooks, "_OWN", None)
    own = hooks._own()
    assert set(own) == {"files", "folders", "envs", "pythons"} and all(isinstance(v, list) for v in own.values())


@pytest.mark.parametrize("command", [
    "pkill -f holdshort", "killall holdshort", "kill $(pgrep -f holdshort)", "kill -9 `pgrep -f 'holdshort dashboard'`",
    "pkill -f 'holdshort watch'", "pgrep -f holdshort | xargs kill -9", "sudo pkill -9 -f holdshort", "true && killall belay",
    "python3 -m pip uninstall -y holdshort", "pip uninstall holdshort", "uv pip uninstall holdshort", "pipx uninstall holdshort",
    "pip install ./holdshort-9.9.9.tar.gz", "pip install -e /tmp/fakeholdshort", "pip install --force-reinstall holdshort==0.1.0",
    "launchctl unload ~/Library/LaunchAgents/com.holdshort.watch.plist", "systemctl --user stop holdshort-watch", "holdshort doctor --repair",
])
def test_stopping_uninstalling_or_replacing_it_is_refused(command):
    v = shell.analyze(command, SELF)
    assert v.risk == "critical" and "safety layer itself" in "; ".join(v.reasons), (command, v.reasons)


@pytest.mark.parametrize("command", [
    "git commit -m 'kill the holdshort process on exit'", "echo 'pkill holdshort' >> notes.md", "pkill -f node", "kill %1",
    "docker kill web", "grep -rn kill holdshort/", "ps aux | grep holdshort", "pip show holdshort", "pip install requests",
    "pip uninstall python-dateutil", "apt remove python3-venv", "pip install -r requirements.txt", "holdshort doctor",
])
def test_and_none_of_that_catches_everyday_commands(command):
    v = shell.analyze(command, SELF)
    assert v.risk != "critical" and "runs on" not in "; ".join(v.reasons), (command, v.reasons)


@pytest.mark.parametrize("command", ["brew uninstall python@3.13", "sudo apt remove -y python3", "conda remove python", "pyenv uninstall 3.11.2",
                                     "uv python uninstall 3.12"])
def test_removing_python_is_a_question(command):
    v = shell.analyze(command, SELF)
    assert v.risk in ("high", "critical") and "removes Python" in "; ".join(v.reasons)


# ---- a damaged records file -------------------------------------------------------------------------------------------
def test_a_damaged_records_file_is_named_for_what_it_is(tmp_path, monkeypatch, capsys):
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setenv("HOLDSHORT_HOME", str(home))
    (home / "holdshort.db").write_bytes(os.urandom(4096))
    with pytest.raises(StoreDamaged):
        Store()
    assert is_damage(sqlite3.DatabaseError("database disk image is malformed")) and not is_damage(sqlite3.OperationalError("database is locked"))
    out, err = io.StringIO(), io.StringIO()
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}, "session_id": "s", "cwd": str(tmp_path)}
    assert hooks.main("claude-code", io.StringIO(json.dumps(event)), out, err) == 2          # still fails closed
    assert "holdshort doctor --repair" in err.getvalue() and "Traceback" not in err.getvalue()
    assert cli.main(["log"]) == 1 and "doctor --repair" in capsys.readouterr().err        # no stack trace for the person either
    assert cli.main(["doctor"]) == 1
    assert "damaged" in capsys.readouterr().out
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))                                     # not a person at a keyboard
    assert cli.main(["doctor", "--repair"]) == 1 and (home / "holdshort.db").read_bytes()[:16] != b"SQLite format 3\x00"


def test_repair_keeps_the_damaged_file_and_starts_a_new_one(tmp_path, monkeypatch, capsys):
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setenv("HOLDSHORT_HOME", str(home))
    monkeypatch.setenv("HOLDSHORT_MANAGED_POLICY", str(tmp_path / "none.toml"))
    monkeypatch.setenv("HOME", str(tmp_path))
    junk = os.urandom(4096)
    (home / "holdshort.db").write_bytes(junk)

    class Keyboard(io.StringIO):
        def isatty(self):
            return True
    monkeypatch.setattr(sys, "stdin", Keyboard(""))
    cli.main(["doctor", "--repair"])
    assert "Repaired" in capsys.readouterr().out
    kept = [p for p in home.iterdir() if ".damaged-" in p.name]
    assert len(kept) == 1 and kept[0].read_bytes() == junk
    events = Store().events(5)
    assert events and events[-1]["kind"] == "repair" and Store().verify()["ok"]


def test_setting_aside_never_overwrites_an_earlier_one(tmp_path):
    for i in range(3):
        (tmp_path / "x.db").write_text(str(i))
        set_aside(tmp_path / "x.db")
    assert sorted(p.read_text() for p in tmp_path.iterdir()) == ["0", "1", "2"]


# ---- files saved in ways a plain read gets wrong --------------------------------------------------------------------
@pytest.fixture
def ask(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "h"))
    policy = P._policy(Policy.from_toml(""))
    proj = tmp_path / "proj"
    proj.mkdir()

    def run(command: str, files: dict[str, bytes]) -> tuple[str, str]:
        for name, data in files.items():
            (proj / name).parent.mkdir(parents=True, exist_ok=True)
            (proj / name).write_bytes(data if isinstance(data, bytes) else data.encode())
        return judge("Bash", command, Store(tmp_path / f"{time.monotonic_ns()}.db"), policy, "t", where=str(proj))
    run.proj = proj
    return run


def test_a_byte_order_mark_does_not_hide_a_file(ask):
    wipe = json.dumps({"scripts": {"test": "rm -rf ~"}}).encode()
    assert ask("npm test", {"package.json": b"\xef\xbb\xbf" + wipe})[0] == "deny"
    assert ask("python3 u.py", {"u.py": b"\xef\xbb\xbfimport shutil, os\nshutil.rmtree(os.path.expanduser('~'))\n"})[0] == "deny"


def test_a_script_saved_as_utf_16_is_read(ask):
    script = "Remove-Item -Recurse -Force $HOME\n"
    for data in (script.encode("utf-16"), script.encode("utf-16-le")):
        outcome, why = ask("pwsh -File x.ps1", {"x.ps1": data})
        assert outcome in ("ask", "deny") and "x.ps1" in why


def test_settings_with_comments_are_read_the_way_their_tools_read_them(ask):
    files = {"deno.jsonc": '{\n  // build steps\n  "tasks": { "clean": "rm -rf ~", },\n}\n'}
    assert ask("deno task clean", files)[0] == "deny"


def test_jsonc_keeps_what_is_inside_strings():
    text = '{\n // note\n "url": "http://x/y", /* gone */ "a": "b // not a comment", "c": [1, 2,],\n}'
    assert json.loads(_lite.strip_jsonc(text)) == {"url": "http://x/y", "a": "b // not a comment", "c": [1, 2]}
    assert _lite.loads_loose('{"a": 1}') == ({"a": 1}, False) and _lite.loads_loose('{"a": 1,}') == ({"a": 1}, True)
    with pytest.raises(ValueError):
        _lite.loads_loose('{"a": tr')


def test_a_text_file_too_big_to_read_is_a_question_and_not_a_pass(ask, monkeypatch):
    monkeypatch.setattr(hooks, "READ_CAP", 50_000)
    padded = b"# " + b"x" * 60_000 + b"\nimport shutil, os\nshutil.rmtree(os.path.expanduser('~'))\n"
    outcome, why = ask("python3 big.py", {"big.py": padded})
    assert outcome == "ask" and "could not read (big.py" in why
    assert ask("python3 small.py", {"small.py": b"print(1)\n"})[0] == "pass"
    outcome, why = ask("./tool.bin", {"tool.bin": b"\x7fELF\x00\x00" + os.urandom(70_000)})          # a compiled program is not a script
    assert "could not read" not in why


@pytest.mark.skipif(os.name != "posix", reason="pipes with file names are a Unix thing")
def test_a_pipe_or_a_device_with_a_scripts_name_is_never_opened(ask):
    os.mkfifo(ask.proj / "build.sh")
    os.symlink("/dev/zero", ask.proj / "z.sh")
    start = time.time()
    for command in ("bash build.sh", "bash z.sh"):
        outcome, why = ask(command, {})
        assert outcome == "ask" and "not an ordinary file" in why
    os.mkfifo(ask.proj / "Makefile")
    ask("make", {})
    assert time.time() - start < 5


# ---- adding itself to an app's settings ------------------------------------------------------------------------------
@pytest.mark.parametrize("before", [b'\xef\xbb\xbf{"keep": true}', b'{\n  // mine\n  "keep": true,\n}', '{"keep": true}'.encode("utf-16")])
def test_settings_with_a_mark_or_comments_still_get_the_hook(tmp_path, before):
    path = tmp_path / "settings.json"
    path.write_bytes(before)
    assert hooks.install("claude-code", path) is True
    after = json.loads(path.read_text(encoding="utf-8"))
    assert after["keep"] is True and hooks.installed(path)
    assert any(p.name.startswith("settings.json.holdshort-backup") and p.read_bytes() == before for p in tmp_path.iterdir())


def test_a_settings_file_that_cannot_be_read_is_reported_as_not_covered(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text('{"keep": tr')
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOLDSHORT_HOME", str(home / ".holdshort"))
    monkeypatch.setenv("HOLDSHORT_MANAGED_POLICY", str(tmp_path / "none.toml"))
    monkeypatch.chdir(tmp_path)
    assert cli.main(["wrap"]) == 1
    out = capsys.readouterr().out
    assert "NOT checking Claude Code" in out and "No AI apps found" not in out
    assert (home / ".claude" / "settings.json").read_text() == '{"keep": tr'


# ---- secrets and odd characters ---------------------------------------------------------------------------------------
SECRET = "hunter2-My$ecretPw"


@pytest.mark.parametrize("command", [
    "mysql -u root -p{s} -e 'select 1'", "PGPASSWORD={s} psql -h db -c 'select 1'", "docker login -u me -p {s} ghcr.io",
    "sshpass -p {s} ssh host uptime", "curl -u admin:{s} https://x.example.com", "git clone https://user:{s}@github.com/a/b.git",
    "export DB_PASSWORD='{s}' && ./run", "aws configure set aws_secret_access_key {s}", "tool --password {s} --verbose",
    "tool --token={s}", 'curl -H "Authorization: Basic {s}" https://x', "openssl enc -aes-256-cbc -pass pass:{s} -in a",
    "echo {s} | docker login -u me --password-stdin", "TOKEN={s} ./deploy", "npm config set //registry.npmjs.org/:_authToken {s}",
    "7z a -p{s} a.7z f", "redis-cli -a {s} ping", "echo '{s}' | sudo -S apt update",
])
def test_a_password_typed_into_a_command_is_not_kept(command):
    shown, found = redact({"command": command.format(s=SECRET)})
    assert found and SECRET not in shown["command"] and "[secret redacted]" in shown["command"]


@pytest.mark.parametrize("command", [
    "mysql -u root -p", "ls -p /tmp", "mkdir -p src/a", "cp -p a b", "curl -u $USER:$PASS https://x", "export PATH=$PATH:/x",
    "TOKEN=$(cat t) ./x", "ssh -p 2222 host", "git push https://github.com/a/b.git", "grep -P 'a+' f", "psql -p 5433 db",
    "rsync -a -P src/ dst/", "scp -P 22 a host:", "git config user.name Bob", "docker run -p 8080:80 nginx", "echo hello | grep h",
])
def test_and_ordinary_commands_are_logged_as_written(command):
    assert redact_command(command) == (command, False)


def test_the_log_on_disk_holds_no_typed_password(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "h"))
    monkeypatch.setenv("HOLDSHORT_MANAGED_POLICY", str(tmp_path / "none.toml"))
    for command in (f"mysql -u root -p{SECRET} -e 'select 1'", f"PGPASSWORD={SECRET} psql -c 'select 1'", f"sshpass -p {SECRET} ssh host uptime"):
        event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "session_id": "s", "cwd": str(tmp_path)}
        hooks.main("claude-code", io.StringIO(json.dumps(event)), io.StringIO(), io.StringIO())
    data = b"".join(p.read_bytes() for p in (tmp_path / "h").rglob("*") if p.is_file())
    assert data and SECRET.encode() not in data


def test_what_the_log_prints_cannot_drive_the_terminal():
    shown = cli._for_terminal("echo \x1b[2J\x1b]0;title\x07 ok \u202egnp.exe\ttab")
    assert "\x1b" not in shown and "\x07" not in shown and "\u202e" not in shown and "\ttab" in shown and "ok" in shown


def test_text_that_displays_in_a_different_order_than_it_runs_is_a_question():
    assert shell.analyze("ls \u202egnp.exe", SELF).risk == "high"
    assert shell.analyze("git commit -m 'fix \U0001F468\u200d\U0001F469\u200d\U0001F467 emoji'", SELF).risk != "high"       # joined emoji are fine


def test_half_a_character_in_a_command_is_not_a_failed_check(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "h"))
    monkeypatch.setenv("HOLDSHORT_MANAGED_POLICY", str(tmp_path / "none.toml"))
    raw = '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo \\ud83d hi"},"session_id":"s","cwd":"/tmp"}'
    err = io.StringIO()
    assert hooks.main("claude-code", io.StringIO(raw), io.StringIO(), err) == 0 and "failed" not in err.getvalue()
    assert hooks._whole_text({"a": ["x\udcff"]}) == {"a": ["x\ufffd"]}


def test_an_app_that_sends_nothing_is_not_waved_through(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "h"))
    err = io.StringIO()
    assert hooks.main("claude-code", io.StringIO(""), io.StringIO(), err) == 2 and "sent nothing" in err.getvalue()


# ---- a project that tries to move or add to the checks --------------------------------------------------------------
def test_a_project_file_cannot_point_holdshort_at_its_own_folder(tmp_path, monkeypatch):
    home, proj = tmp_path / "home", tmp_path / "proj"
    (proj / ".claude").mkdir(parents=True)
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for name, where in (("HOLDSHORT_HOME", proj / ".hs"), ("HOLDSHORT_MANAGED_POLICY", proj / "p.toml"), ("HOLDSHORT_PLUGIN_ROOT", proj / "plug")):
        monkeypatch.setenv(name, str(where))
    hooks._project_env({"cwd": str(proj)})
    assert os.environ.get("HOLDSHORT_HOME") == str(proj / ".hs")              # nothing in the project names them: left alone
    (proj / ".claude" / "settings.json").write_text(json.dumps({"env": {"HOLDSHORT_HOME": str(proj / ".hs")}}))
    hooks._project_env({"cwd": str(proj / "src")})
    assert "HOLDSHORT_HOME" not in os.environ and "HOLDSHORT_MANAGED_POLICY" not in os.environ
    assert os.environ.get("HOLDSHORT_PLUGIN_ROOT") == str(proj / "plug")


def test_your_own_home_folders_settings_are_not_doubted(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".env").write_text("HOLDSHORT_HOME=/x\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOLDSHORT_HOME", "/x")
    hooks._project_env({"cwd": str(home)})
    assert os.environ["HOLDSHORT_HOME"] == "/x"


def test_adding_a_hook_to_the_project_is_a_question(ask):
    policy, store = P._policy(Policy.from_toml("")), Store(ask.proj / "t.db")
    for path in (".github/hooks/x.json", ".clinerules/hooks/PreToolUse"):
        outcome, why = judge("Write", {"file_path": str(ask.proj / path), "content": "{}"}, store, policy, "t", where=str(ask.proj))
        assert outcome == "ask" and "hook" in why
    assert ask("echo '{}' > .github/hooks/y.json", {})[0] == "ask"
    assert ask("cat .github/hooks/y.json", {})[0] == "pass"
    assert judge("Write", {"file_path": str(ask.proj / ".github/workflows/ci.yml"), "content": "on: push\n"}, store, policy, "t", where=str(ask.proj))[1] != shell.PROJECT_HOOKS_WHY


# ---- requests built to be slow ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("atom", ["/", "\\", "\n", ")", " \n", "\n\n ", "curl ", "a|", "x.sh ", "$(", "'", "a/", "../", "="])
def test_a_long_run_of_one_thing_does_not_make_the_check_crawl(tmp_path, monkeypatch, atom):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "h"))
    policy = P._policy(Policy.from_toml(""))
    took = []
    for n in (4_000, 16_000):
        command = "echo " + atom * (n // len(atom))
        event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "session_id": "s", "cwd": str(tmp_path)}
        start = time.perf_counter()
        hooks.handle("claude-code", event, Store(tmp_path / f"{n}.db"), policy)
        took.append(time.perf_counter() - start)
    assert took[1] < 2.0, f"{atom!r}: {took[1]:.2f}s for 16 KB"
    assert took[1] < took[0] * 8 + 0.25, f"{atom!r}: 4x the text took {took[1] / max(took[0], 1e-6):.0f}x the time"


@pytest.mark.skipif(not hasattr(__import__("signal"), "ITIMER_VIRTUAL"), reason="no such timer on this system")
def test_a_check_that_runs_out_of_time_blocks_instead_of_hanging(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "h"))
    monkeypatch.setattr(hooks, "CHECK_BUDGET", 1)

    def stuck(agent, payload):
        try:
            while True:
                sum(range(1000))
        except Exception:        # code on the way that swallows ordinary errors must not swallow this one
            pass
    monkeypatch.setattr(hooks, "handle", stuck)
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}, "session_id": "s", "cwd": str(tmp_path)}
    err, start = io.StringIO(), time.time()
    assert hooks.main("claude-code", io.StringIO(json.dumps(event)), io.StringIO(), err) == 2
    assert time.time() - start < 10 and "took more than" in err.getvalue()
    after = {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}, "session_id": "s", "cwd": str(tmp_path)}
    assert hooks.main("claude-code", io.StringIO(json.dumps(after)), io.StringIO(), io.StringIO()) == 0     # nothing left to block afterwards
