"""Check what `holdshort harden` set up on this machine. Run it as an ordinary user after the lock-down
script (CI does, on Linux, macOS and Windows). Exits non-zero and says why if anything is off.

    python tests/lockdown_check.py [--no-service]
"""
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

WINDOWS, MAC = sys.platform == "win32", sys.platform == "darwin"
problems: list[str] = []


def check(ok: bool, what: str) -> None:
    print(("  ok    " if ok else "  FAIL  ") + what)
    if not ok:
        problems.append(what)


def answering(host: str = "127.0.0.1", port: int = 7788, wait: float = 30) -> bool:
    end = time.time() + wait
    while time.time() < end:
        try:
            socket.create_connection((host, port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.5)
    return False


def gateway_refuses_strangers() -> bool:
    """No token, no entry: the gateway must answer, and must not hand anything over."""
    import urllib.error
    import urllib.request
    req = urllib.request.Request("http://127.0.0.1:7788/mcp/files", data=b"{}", method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=5)
        return False
    except urllib.error.HTTPError as e:
        return e.code in (401, 403)
    except OSError:
        return False


def posix() -> None:
    import pwd
    account = "_holdshort" if MAC else "holdshort"
    base = Path("/Library/Application Support/Holdshort") if MAC else Path("/opt/holdshort")
    policy = base / "policy.toml" if MAC else Path("/etc/holdshort/policy.toml")
    gw_dir = base / "gateway" if MAC else Path("/etc/holdshort/gateway")
    try:
        uid = pwd.getpwnam(account).pw_uid
    except KeyError:
        uid = None
    check(uid is not None, f"service account '{account}' exists")
    check(os.getuid() != 0, "this check is running as an ordinary user, not root")

    app = base / "app"
    st = app.stat()
    check(st.st_uid == 0 and not st.st_mode & 0o022, f"{app} is owned by root and nobody else can write to it")
    loose = [str(p) for p in app.rglob("*") if not p.is_symlink() and (p.stat().st_uid != 0 or p.stat().st_mode & 0o022)]
    check(not loose, f"nothing inside the install is writable by users ({len(loose)} loose: {loose[:3]})")
    check(not os.access(app / "bin" / "holdshort", os.W_OK), "an ordinary user can't replace the holdshort program")

    pst = policy.stat()
    check(pst.st_uid == 0 and oct(pst.st_mode & 0o777) == "0o644", f"{policy} is root-owned and read-only for users")
    check(not os.access(policy, os.W_OK) and not os.access(policy.parent, os.W_OK),
          "an ordinary user can't edit or swap the organization policy")
    try:
        (gw_dir / "gateway.toml").read_text()
        check(False, "an ordinary user can't read the gateway's secrets")
    except PermissionError:
        check(True, "an ordinary user can't read the gateway's secrets")

    r = subprocess.run(["/usr/local/bin/holdshort", "--version"], capture_output=True, text=True)
    check(r.returncode == 0, f"`holdshort` runs for ordinary users ({(r.stdout or r.stderr).strip()})")
    d = subprocess.run(["/usr/local/bin/holdshort", "doctor"], capture_output=True, text=True,
                       env=dict(os.environ, HOLDSHORT_HOME=tempfile.mkdtemp(prefix="holdshort-check-")))
    out = d.stdout + d.stderr
    check(str(policy) in out or "organization policy" in out.lower(), "`holdshort doctor` sees the organization policy")


def windows() -> None:
    base = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Holdshort"
    check((base / "app" / "Scripts" / "holdshort.exe").exists(), f"installed in {base}")
    check((base / "policy.toml").exists(), "organization policy is in place")

    def acl(p: Path) -> str:
        return subprocess.run(["icacls", str(p)], capture_output=True, text=True).stdout

    top = acl(base)
    users = [ln for ln in top.splitlines() if "BUILTIN\\Users" in ln]
    check(bool(users) and all("(F)" not in ln and "(M)" not in ln and "(W" not in ln for ln in users),
          f"standard users can read the install but not change it ({'; '.join(x.strip() for x in users)})")
    check("Everyone" not in top and "Authenticated Users" not in top, "no wide-open permissions on the install")
    gw = acl(base / "gateway")
    check("BUILTIN\\Users" not in gw and "Everyone" not in gw, "standard users can't read the gateway's secrets")
    check("holdshort-svc" in gw, "the service account can read its own config")
    who = subprocess.run(["net", "user", "holdshort-svc"], capture_output=True, text=True)
    check(who.returncode == 0, "service account 'holdshort-svc' exists")
    check("*Administrators" not in who.stdout, "the service account is not an administrator")
    task = subprocess.run(["schtasks", "/Query", "/TN", "Holdshort Gateway", "/V", "/FO", "LIST"], capture_output=True, text=True)
    check(task.returncode == 0 and "holdshort-svc" in task.stdout, "the 'Holdshort Gateway' task exists and runs as holdshort-svc")
    if task.returncode == 0:
        print("\n".join("        " + ln for ln in task.stdout.splitlines()
                        if ln.startswith(("Status", "Last Result", "Run As User", "Task To Run"))))


def main() -> int:
    print(f"Lock-down check on {sys.platform}")
    (windows if WINDOWS else posix)()
    if "--no-service" not in sys.argv:
        up = answering()
        check(up, "the gateway is running in the background and answering on 127.0.0.1:7788")
        if up:
            check(gateway_refuses_strangers(), "the gateway refuses a request that has no token")
    if problems:
        print(f"\n{len(problems)} problem(s):")
        for p in problems:
            print("  - " + p)
        return 1
    print("\nAll good.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
