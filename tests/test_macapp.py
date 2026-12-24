"""Holdshort.app: the launcher inside it, run the way the app runs it but with the windows and the browser switched off.
What this can't show is macOS itself opening the app from Finder."""
import json
import os
import plistlib
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="a Mac app; its launcher is a shell script")


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    out = tmp_path_factory.mktemp("app")
    subprocess.run([sys.executable, "-m", "pip", "wheel", str(ROOT), "--no-deps", "-q", "-w", str(out / "dist")], check=True)
    wheel = next((out / "dist").glob("holdshort-*.whl"))
    made = subprocess.run([sys.executable, str(ROOT / "packaging/macos/build_app.py"), str(wheel), str(out)],
                          check=True, capture_output=True, text=True).stdout.strip()
    return Path(made)


def launch(app, home, answer, port=0):
    env = {"HOME": str(home), "PATH": os.path.dirname(sys.executable) + ":/usr/local/bin:/usr/bin:/bin",
           "HOLDSHORT_APP_TEST": answer, "HOLDSHORT_APP_PORT": str(port)}
    return subprocess.run([str(app / "Contents/MacOS/Holdshort")], env=env, capture_output=True, text=True, timeout=180, cwd=str(home))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def stop(home):
    try:
        os.kill(int((home / ".holdshort/dashboard.pid").read_text()), 15)
    except (OSError, ValueError):
        pass


def test_the_bundle_is_a_proper_app(app):
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    assert info["CFBundleExecutable"] == "Holdshort" and info["CFBundlePackageType"] == "APPL"
    assert os.access(app / "Contents/MacOS/Holdshort", os.X_OK)
    import holdshort
    assert info["CFBundleShortVersionString"] == holdshort.__version__ == (app / "Contents/Resources/version").read_text().strip()
    assert list((app / "Contents/Resources").glob("holdshort-*.whl"))


def test_nothing_happens_until_the_person_says_yes(app, tmp_path):
    (tmp_path / ".claude").mkdir()
    run = launch(app, tmp_path, "no")
    assert run.returncode == 0 and "ASK: Holdshort checks what AI agents do" in run.stdout
    assert not (tmp_path / ".holdshort/app").exists() and not (tmp_path / ".claude/settings.json").exists()
    assert not (tmp_path / ".holdshort/dashboard.pid").exists()


def test_one_launch_installs_protects_and_opens_the_dashboard(app, tmp_path):
    (tmp_path / ".claude").mkdir()
    port = free_port()
    try:
        run = launch(app, tmp_path, "yes", port)
        assert run.returncode == 0, run.stdout + run.stderr
        holdshort = tmp_path / ".holdshort/app/bin/holdshort"
        assert holdshort.exists() and (tmp_path / ".local/bin/holdshort").is_symlink()
        hooks = json.loads((tmp_path / ".claude/settings.json").read_text())["hooks"]
        assert "PreToolUse" in hooks and "holdshort hook claude-code" in json.dumps(hooks)          # Claude Code is protected
        link = ""
        for _ in range(50):
            text = (tmp_path / ".holdshort/dashboard.test").read_text() if (tmp_path / ".holdshort/dashboard.test").exists() else ""
            link = next((w for w in text.split() if w.startswith("http://127.0.0.1")), "")
            if link:
                break
            time.sleep(0.2)
        assert link, "the dashboard didn't start"
        import http.cookiejar
        browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        page = browser.open(link, timeout=10).read().decode()
        assert "<title>Holdshort</title>" in page
        first = int((tmp_path / ".holdshort/dashboard.pid").read_text())

        # opening the app again: no question this time, and one dashboard, not two
        again = launch(app, tmp_path, "no", port)
        assert again.returncode == 0 and "ASK:" not in again.stdout
        second = int((tmp_path / ".holdshort/dashboard.pid").read_text())
        assert second != first
        time.sleep(0.5)
        with pytest.raises(OSError):
            os.kill(first, 0)
        log = (tmp_path / ".holdshort/app.log").read_text()
        assert log.count("dashboard started") == 2
    finally:
        stop(tmp_path)


def test_a_newer_app_updates_an_older_install(app, tmp_path):
    port = free_port()
    try:
        assert launch(app, tmp_path, "yes", port).returncode == 0
        py = tmp_path / ".holdshort/app/bin/python"
        init = Path(subprocess.run([str(py), "-P", "-c", "import holdshort; print(holdshort.__file__)"], capture_output=True, text=True,
                                   cwd=str(tmp_path)).stdout.strip())
        assert tmp_path in init.parents            # the installed copy, never this source tree
        init.write_text(init.read_text().replace('__version__ = "', '__version__ = "0.0.1-was-'))   # pretend an old one is installed
        run = launch(app, tmp_path, "no", port)
        assert run.returncode == 0 and "ASK:" not in run.stdout
        now = subprocess.run([str(py), "-P", "-c", "import holdshort; print(holdshort.__version__)"], capture_output=True, text=True,
                             cwd=str(tmp_path)).stdout.strip()
        assert now == (app / "Contents/Resources/version").read_text().strip()
        assert "updated 0.0.1-was-" in (tmp_path / ".holdshort/app.log").read_text()
    finally:
        stop(tmp_path)


def test_a_mac_without_a_new_enough_python_is_told_so(app, tmp_path):
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "HOLDSHORT_APP_TEST": "yes"}
    script = (app / "Contents/MacOS/Holdshort").read_text()
    # Same launcher, but every place it looks for Python comes up empty.
    (tmp_path / "Resources").mkdir()
    for f in (app / "Contents/Resources").iterdir():
        (tmp_path / "Resources" / f.name).write_bytes(f.read_bytes())
    (tmp_path / "MacOS").mkdir()
    cut = script.replace("find_python() {", "find_python() { return 1\n")
    (tmp_path / "MacOS/Holdshort").write_text(cut)
    run = subprocess.run(["/bin/bash", str(tmp_path / "MacOS/Holdshort")], env=env, capture_output=True, text=True, timeout=60)
    assert run.returncode == 1 and "needs Python 3.11 or newer" in run.stdout
    assert not (tmp_path / ".holdshort/app").exists()


def test_an_install_whose_python_was_removed_is_repaired_by_opening_the_app(app, tmp_path):
    """A Homebrew update can remove the Python that Holdshort was installed with. Every hook then fails to start and the AI
    apps run unchecked. Before 0.26, opening the app again asked the first-time question and then failed."""
    port = free_port()
    try:
        assert launch(app, tmp_path, "yes", port).returncode == 0
        stop(tmp_path)
        hooked = (tmp_path / ".claude/settings.json").read_text() if (tmp_path / ".claude/settings.json").exists() else ""
        for name in ("python", "python3"):
            link = tmp_path / ".holdshort/app/bin" / name
            if link.is_symlink() or link.exists():
                link.unlink()
                link.symlink_to("/opt/gone/python3.12")
        for marker in (True, False):                      # with this version's marker, and as an install from before it
            if not marker:
                (tmp_path / ".holdshort/app-set-up").unlink()
                (tmp_path / ".claude").mkdir(exist_ok=True)
                (tmp_path / ".claude/settings.json").write_text(
                    hooked or json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command":
                                          f'"{tmp_path}/.holdshort/app/bin/python" -P -m holdshort hook claude-code'}]}]}}))
                for name in ("python", "python3"):
                    link = tmp_path / ".holdshort/app/bin" / name
                    link.unlink()
                    link.symlink_to("/opt/gone/python3.12")
            run = launch(app, tmp_path, "no", port)       # "no": the first-time question must not be what stands in the way
            assert run.returncode == 0 and "ASK:" not in run.stdout and "has been repaired" in run.stdout, run.stdout
            py = tmp_path / ".holdshort/app/bin/python"
            now = subprocess.run([str(py), "-P", "-c", "import holdshort; print(holdshort.__version__)"], capture_output=True, text=True,
                                 cwd=str(tmp_path)).stdout.strip()
            assert now == (app / "Contents/Resources/version").read_text().strip()
            stop(tmp_path)
    finally:
        stop(tmp_path)


def test_opening_it_twice_at_once_does_not_end_in_an_error_window(app, tmp_path):
    port = free_port()
    try:
        assert launch(app, tmp_path, "yes", port).returncode == 0
        stop(tmp_path)
        py = tmp_path / ".holdshort/app/bin/python"
        init = Path(subprocess.run([str(py), "-P", "-c", "import holdshort; print(holdshort.__file__)"], capture_output=True, text=True,
                                   cwd=str(tmp_path)).stdout.strip())
        init.write_text(init.read_text().replace('__version__ = "', '__version__ = "0.0.1-was-'))
        env = {"HOME": str(tmp_path), "PATH": os.path.dirname(sys.executable) + ":/usr/local/bin:/usr/bin:/bin",
               "HOLDSHORT_APP_TEST": "no", "HOLDSHORT_APP_PORT": str(port)}
        both = [subprocess.Popen([str(app / "Contents/MacOS/Holdshort")], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                 cwd=str(tmp_path)) for _ in range(2)]
        said = [p.communicate(timeout=180)[0] for p in both]
        log = (tmp_path / ".holdshort/app.log").read_text()
        if [p.returncode for p in both] != [0, 0] or "couldn't be updated" in "".join(said):
            print("SAID:", said, "\nLOG:\n" + log)        # in full: an assertion message would be cut short
        assert [p.returncode for p in both] == [0, 0] and "couldn't be updated" not in "".join(said), (said, log)
        # Either the second copy found the first still at work and left it to it, or (on a fast machine) the first had
        # already finished. Both are fine; what must not happen is two updates over each other.
        assert "already running" in log or log.count("updated ") == 1, log
        assert not os.path.lexists(tmp_path / ".holdshort/app.lock")      # and the lock is not left behind
    finally:
        stop(tmp_path)


def _set_up_once(app, home, port):
    assert launch(app, home, "yes", port).returncode == 0
    stop(home)
    return home / ".holdshort"


@pytest.mark.parametrize("kind", ["link", "folder from 0.35"])
def test_a_lock_held_by_a_running_copy_is_left_alone(app, tmp_path, kind):
    port = free_port()
    try:
        data = _set_up_once(app, tmp_path, port)
        lock = data / "app.lock"
        if kind == "link":
            os.symlink(str(os.getpid()), lock)                             # this test is alive, so the lock is in use
        else:
            lock.mkdir()
            (lock / "pid").write_text(str(os.getpid()))
            old = time.time() - 3600
            os.utime(lock, (old, old))                                     # however old the folder looks
        assert launch(app, tmp_path, "no", port).returncode == 0
        assert (data / "app.log").read_text().rstrip().endswith("already running: left to the other one")
        held = os.readlink(lock) if kind == "link" else (lock / "pid").read_text()
        assert held == str(os.getpid())                                    # and it was not taken from its holder
    finally:
        stop(tmp_path)


@pytest.mark.parametrize("left", ["a run that died", "a run from 0.35 that died", "a version before the pid was kept",
                                  "something that is not a number"])
def test_a_lock_nobody_holds_any_more_is_taken_over(app, tmp_path, left):
    port = free_port()
    try:
        data = _set_up_once(app, tmp_path, port)
        lock = data / "app.lock"
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        if left == "a run that died":
            os.symlink(str(dead.pid), lock)
        elif left == "something that is not a number":
            os.symlink("x", lock)
        else:
            lock.mkdir()
            if left == "a run from 0.35 that died":
                (lock / "pid").write_text(str(dead.pid))
            else:
                old = time.time() - 3600
                os.utime(lock, (old, old))
        assert launch(app, tmp_path, "no", port).returncode == 0
        log = (data / "app.log").read_text()
        assert log.rstrip().splitlines()[-1].endswith(": done") and "has the lock" in log.split("----")[-1], log
        assert not os.path.lexists(lock) and not list(data.glob("app.lock.old.*"))
    finally:
        stop(tmp_path)


def test_two_runs_that_find_the_same_dead_lock_do_not_both_take_it(app, tmp_path):
    """The race 0.36 fixed: both saw a lock left by a run that died, and both removed it and made their own."""
    port = free_port()
    try:
        data = _set_up_once(app, tmp_path, port)
        py = tmp_path / ".holdshort/app/bin/python"
        init = Path(subprocess.run([str(py), "-P", "-c", "import holdshort; print(holdshort.__file__)"], capture_output=True, text=True,
                                   cwd=str(tmp_path)).stdout.strip())
        init.write_text(init.read_text().replace('__version__ = "', '__version__ = "0.0.1-was-'))
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        os.symlink(str(dead.pid), data / "app.lock")
        env = {"HOME": str(tmp_path), "PATH": os.path.dirname(sys.executable) + ":/usr/local/bin:/usr/bin:/bin",
               "HOLDSHORT_APP_TEST": "no", "HOLDSHORT_APP_PORT": str(port)}
        runs = [subprocess.Popen([str(app / "Contents/MacOS/Holdshort")], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, cwd=str(tmp_path)) for _ in range(3)]
        said = [p.communicate(timeout=180)[0] for p in runs]
        log = (data / "app.log").read_text().split("pid", 1)[-1]
        assert [p.returncode for p in runs] == [0, 0, 0] and "couldn't be updated" not in "".join(said), (said, log)
        assert log.count("has the lock") == 1 or log.count("updated ") == 1, log
        assert not os.path.lexists(data / "app.lock")
    finally:
        stop(tmp_path)
