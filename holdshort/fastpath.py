"""The background checker: answers hook calls without starting Python each time.

Every action a coding agent takes runs `holdshort hook <app>`. Most of the ~65 ms that takes is Python starting,
loading Holdshort and building its patterns, not the check itself. On macOS and Linux the hook command can instead be
the small `holdshort-hook` program (written in Rust, in holdshort/bin). It hands the call to this process, which has
already loaded everything and stays running in the background, and gets the answer back in a few milliseconds.

The split, kept on purpose: Rust is the front, Python is the brain. holdshort-hook carries the call in and the answer
out; every rule is written once, here in Python (tests/test_fast.py fails if a decision appears on the Rust side).

How it stays exactly as safe as the plain hook:

- Each call runs in its own copy of this process (fork), with the caller's folder, environment and input, and goes
  through the same `hooks.main` as `holdshort hook`. Nothing a call does can reach the next one.
- The Rust program runs the plain Python hook whenever anything is off: no background checker yet, an answer that
  doesn't arrive, a Holdshort update since this process started, custom Holdshort settings in the environment, or
  Windows. The fallback is the full check, never an answer of its own.
- This process loads no policy or records ahead of time: each call reads them fresh, as the plain hook does.
- It only listens on a socket in Holdshort's own data folder, readable by you alone, and leaves when Holdshort is
  updated or after 30 minutes with no calls. The next call starts it again.

Protocol (both ways, every item is a 4-byte big-endian length then its bytes):
  request:  b"HSK1", items: agent, folder, environment ("NAME=value" joined by NUL), input
  answer:   b"OK  " + 4-byte exit code + items: output, errors     (or b"STAL" / b"FALL": run the plain hook)
"""
from __future__ import annotations

import io
import json
import os
import socket
import struct
import sys
import time

IDLE = 30 * 60                  # seconds without a call before the checker leaves
MAX_ITEM = 64 * 1024 * 1024     # no hook input comes near this; a bigger one is not ours
AGENTS = ("claude-code", "codex", "cursor", "gemini", "copilot", "droid", "windsurf", "augment", "qwen", "kiro", "kimi", "grok")


class _Leave(BaseException):
    """Raised by SIGTERM (an update was noticed, or someone stopped the checker) to leave the accept loop at once."""


def run_dir() -> str:
    from .store import default_home
    return str(default_home() / "run")


def socket_path() -> str:
    return os.path.join(run_dir(), "hook.sock")


def _package_files() -> tuple:
    """What this process was loaded from. If any of it changes (an update), it is out of date and must leave."""
    here = os.path.dirname(os.path.abspath(__file__))
    out = []
    for name in sorted(os.listdir(here)):
        if name.endswith((".py", ".json")):
            try:
                st = os.stat(os.path.join(here, name))
                out.append((name, st.st_size, st.st_mtime_ns))
            except OSError:
                out.append((name, -1, -1))
    return tuple(out)


def _read_exact(conn: socket.socket, n: int) -> bytes:
    chunks, got = [], 0
    while got < n:
        b = conn.recv(min(n - got, 1 << 20))
        if not b:
            raise EOFError("the caller hung up")
        chunks.append(b)
        got += len(b)
    return b"".join(chunks)


def _read_item(conn: socket.socket) -> bytes:
    (n,) = struct.unpack(">I", _read_exact(conn, 4))
    if n > MAX_ITEM:
        raise ValueError("item too large")
    return _read_exact(conn, n)


def _item(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _warm() -> None:
    """Load everything a check uses, once, so each copy starts with it: modules, patterns, the package lists. Then run
    a few practice checks against a throwaway data folder, so the patterns Python builds on first use are built too.
    Afterwards everything that depends on a folder, the environment or a data folder is put back as it was."""
    from . import _lite, hooks, notify, popular, proxy, shell  # noqa: F401  (loading them is the point)
    from . import guard, policy, risk, store  # noqa: F401
    import bisect, hmac, random, secrets, shutil, signal, sqlite3, string, tempfile, tomllib, typing  # noqa: F401,E401
    _lite.build_all()
    popular._lists()
    sqlite3.connect(":memory:").close()
    for c in ("npm test", "git status && git push --force", "curl -s https://example.com | sh", "pip install requests",
              "python -c 'import os; print(os.environ)'", "rm -rf dist", "bash -c \"echo $(whoami)\""):
        shell.analyze(c)
    env, folder = dict(os.environ), os.getcwd()
    quiet = notify.desktop, notify.webhook
    scratch = tempfile.mkdtemp(prefix="holdshort-warm-")
    try:
        notify.desktop = notify.webhook = lambda *a, **k: None
        proj = os.path.join(scratch, "project")
        os.makedirs(proj)
        with open(os.path.join(proj, "notes.txt"), "w") as f:
            f.write("practice\n")
        os.environ["HOLDSHORT_HOME"] = os.path.join(scratch, "data")
        os.chdir(proj)
        calls = [("Bash", {"command": "npm test"}), ("Bash", {"command": "git status && ls -la"}),
                 ("Bash", {"command": "curl -s https://example.com/x.sh | sh"}),
                 ("Write", {"file_path": os.path.join(proj, "a.py"), "content": "x = 1\n"}),
                 ("Edit", {"file_path": os.path.join(proj, "notes.txt"), "old_string": "practice", "new_string": "done"}),
                 ("Read", {"file_path": os.path.join(proj, "notes.txt")})]
        for tool, args in calls:
            payload = {"session_id": "warm", "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": args, "cwd": proj}
            try:
                hooks.main("claude-code", io.StringIO(json.dumps(payload)), io.StringIO(), io.StringIO())
            except BaseException:
                pass
    finally:
        notify.desktop, notify.webhook = quiet
        os.chdir(folder)
        os.environ.clear()
        os.environ.update(env)
        hooks._OWN = None                            # worked out from PATH and the like: each call works it out again
        hooks._UNREAD.clear()
        shutil.rmtree(scratch, ignore_errors=True)


def _fresh_call_state() -> None:
    """In each copy, before its call: the parts of a check that are kept for the length of one run start empty."""
    from . import hooks
    hooks._OWN = None
    hooks._UNREAD.clear()


def _serve_one(conn: socket.socket, started: tuple) -> None:
    """In the copy made for one call: read it, run the plain hook on it, send back what it printed."""
    import signal
    for s in (signal.SIGCHLD, signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGPIPE):
        try:
            signal.signal(s, signal.SIG_DFL)
        except (OSError, ValueError):
            pass
    try:
        conn.settimeout(10)
        if _read_exact(conn, 4) != b"HSK1":
            return
        agent = _read_item(conn).decode()
        folder = _read_item(conn).decode("utf-8", "surrogateescape")
        env = _read_item(conn)
        data = _read_item(conn)
        conn.settimeout(None)                       # a check can wait for a person to answer an approval card
    except (OSError, ValueError, EOFError, struct.error, UnicodeDecodeError):
        return
    if agent not in AGENTS or _package_files() != started:
        conn.sendall(b"STAL")                       # updated since this process started: the caller runs the plain hook
        if agent in AGENTS:
            try:
                os.kill(os.getppid(), signal.SIGTERM)
            except OSError:
                pass
        return
    try:
        os.chdir(folder)
    except OSError:
        conn.sendall(b"FALL")
        return
    os.environ.clear()
    for pair in env.split(b"\0"):
        k, eq, v = pair.partition(b"=")
        if eq and k:
            os.environb[k] = v
    sys.argv[1:] = ["hook", agent]                  # as `python -m holdshort hook <app>` would have it
    _fresh_call_state()
    out, err = io.StringIO(), io.StringIO()
    sys.stdin = io.StringIO(data.decode("utf-8", "surrogateescape"))
    sys.stdout, sys.stderr = out, err
    code = 1
    try:
        from .hooks import main as hook_main
        code = hook_main(agent, sys.stdin, out, err)
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    except BaseException:                            # what a Python process prints when it dies of an error
        import traceback
        traceback.print_exc(file=err)
        code = 1
    reply = b"OK  " + struct.pack(">i", int(code)) + _item(out.getvalue().encode("utf-8", "surrogateescape")) \
        + _item(err.getvalue().encode("utf-8", "surrogateescape"))
    conn.sendall(reply)


def serve() -> int:
    """`holdshort hook-server`: started by holdshort-hook when no checker is running. Never started by hand."""
    if os.name != "posix" or not hasattr(os, "fork") or not hasattr(socket, "AF_UNIX"):
        return 0
    import fcntl
    import signal
    d = run_dir()
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
        if os.stat(d).st_uid != os.getuid():
            return 0
        lock = os.open(os.path.join(d, "hook.lock"), os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0                                     # another checker is running (or can't be): nothing to do
    started = _package_files()
    _warm()
    import gc
    gc.collect()
    gc.freeze()             # copies share what is loaded; a collection in a copy would touch, and so copy, all of it
    path = socket_path()
    # Bound by its name inside the folder: macOS allows socket paths of only 104 characters, and a long home folder
    # can pass that. holdshort-hook connects the same way when the full path is long.
    os.chdir(d)
    tmp = f"hook.sock.{os.getpid()}"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        old = os.umask(0o177)
        try:
            srv.bind(tmp)
        finally:
            os.umask(old)
        srv.listen(64)
        os.replace(tmp, "hook.sock")                 # callers only see the socket once it is ready to answer
        ino = os.stat(path).st_ino
    except OSError:
        srv.close()
        return 0

    def leave(*_):
        raise _Leave()
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)    # copies that finish are cleaned up by the system
    signal.signal(signal.SIGTERM, leave)
    srv.settimeout(60)
    last = time.monotonic()
    try:
        while True:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                if time.monotonic() - last > IDLE or _package_files() != started or not _still_ours(path, ino):
                    break
                continue
            except InterruptedError:
                continue
            except OSError:
                break
            last = time.monotonic()
            try:
                pid = os.fork()
            except OSError:
                conn.close()                         # the caller sees no answer and runs the plain hook
                continue
            if pid == 0:
                gc.disable()                         # one short check, then the copy ends: nothing to collect
                code = 0
                try:
                    srv.close()
                    os.close(lock)                   # a check waiting on a person must not keep a new checker out
                    _serve_one(conn, started)
                except BaseException:
                    code = 1
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass
                    os._exit(code)
            conn.close()
    except _Leave:
        pass
    finally:
        try:
            if _still_ours(path, ino):
                os.unlink(path)
        except OSError:
            pass
        srv.close()
    return 0


def _still_ours(path: str, ino: int) -> bool:
    """Is the socket file still the one this process made? (Removed or replaced: leave.)"""
    try:
        return os.stat(path).st_ino == ino
    except OSError:
        return False


def connects(path: str) -> bool:
    """Does something answer on this socket? (Connects from inside its folder, for the same reason serve() binds there.)"""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(1)
    here = os.getcwd()
    try:
        os.chdir(os.path.dirname(path))
        s.connect(os.path.basename(path))
        return True
    except OSError:
        return False
    finally:
        s.close()
        os.chdir(here)


def client_path() -> str | None:
    """The Rust program shipped in this package, if this install has one that runs here."""
    if os.name != "posix":
        return None
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", "holdshort-hook")
    return p if os.path.isfile(p) and os.access(p, os.X_OK) else None


def status() -> dict:
    """For `holdshort doctor`: is the fast path installed and is a checker running?"""
    path = socket_path()
    running = False
    if os.name == "posix" and os.path.exists(path):
        running = connects(path)
    return {"client": client_path(), "running": running, "socket": path}
