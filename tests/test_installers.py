"""Run the real installer script for this operating system against a live test server.

It needs the internet (pip downloads the build tools and the `cryptography` package) and takes
about a minute, so it only runs when HOLDSHORT_TEST_INSTALLERS=1 (CI sets it on Linux, macOS and Windows).
It never touches your real home folder, PATH or AI-app settings: everything goes into a temp folder.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_cloud import Browser, cloud  # noqa: F401  (cloud is a fixture)

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = sys.platform == "win32"

pytestmark = pytest.mark.skipif(os.environ.get("HOLDSHORT_TEST_INSTALLERS") != "1",
                                reason="set HOLDSHORT_TEST_INSTALLERS=1 to run the real installers")


def build_wheel(dest: Path) -> Path:
    src = dest.parent / "src"   # build from a copy so the repository stays clean
    shutil.copytree(ROOT, src, ignore=shutil.ignore_patterns(".git", "build", "dist", "*.egg-info", "__pycache__",
                                                             ".pytest_cache", "screenshots", "*.zip"))
    subprocess.run([sys.executable, "-m", "pip", "wheel", str(src), "--no-deps", "-q", "-w", str(dest)], check=True)
    return next(dest.glob("holdshort-*.whl"))


def test_installer_installs_and_connects(cloud, tmp_path):  # noqa: F811
    url, app, st = cloud()
    wheel = build_wheel(st.dist_dir)
    b = Browser(url)
    b.signup()
    code = b.new_code()
    assert code

    home = tmp_path / "home"
    home.mkdir()
    holdshort_home = home / ".holdshort"
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), HOLDSHORT_HOME=str(holdshort_home),
               HOLDSHORT_SKIP_PATH="1", HOLDSHORT_PYTHON=sys.executable,
               HOLDSHORT_MANAGED_POLICY=str(tmp_path / "none.toml"))
    if WINDOWS:
        env.pop("PSModulePath", None)   # inherited from PowerShell 7, it breaks Windows PowerShell's own modules
        script = tmp_path / "install.ps1"
        script.write_text(b.get("/install.ps1")[1], encoding="utf-8")
        cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
               "-Connect", code, "-NoWrap"]
        holdshort = holdshort_home / "app" / "Scripts" / "holdshort.exe"
    else:
        script = tmp_path / "install.sh"
        script.write_text(b.get("/install.sh")[1], encoding="utf-8")
        cmd = ["sh", str(script), "--connect", code, "--no-wrap"]
        holdshort = holdshort_home / "app" / "bin" / "holdshort"
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, errors="replace", timeout=600)
    assert r.returncode == 0, f"installer failed\n--- stdout\n{r.stdout}\n--- stderr\n{r.stderr}"
    assert "Holdshort is installed" in r.stdout
    assert holdshort.exists()

    # the installed copy runs, is the build the server published, and knows it is connected
    v = subprocess.run([str(holdshort), "--version"], env=env, capture_output=True, text=True, errors="replace", timeout=60)
    assert v.returncode == 0 and wheel.name.split("-")[1] in (v.stdout + v.stderr)
    s = subprocess.run([str(holdshort), "sync"], env=env, capture_output=True, text=True, errors="replace", timeout=60)
    assert s.returncode == 0, s.stdout + s.stderr
    # ...and the server sees the device
    from holdshort_cloud.db import DB
    assert DB(st.data_dir / "cloud.db").one("SELECT COUNT(*) AS n FROM devices")["n"] == 1
    # nothing leaked outside the temp home
    assert not (home / ".local").exists()
    if not WINDOWS:
        assert oct(holdshort_home.stat().st_mode & 0o777) == "0o700"

    # a used code can't install a second device
    home2 = tmp_path / "home2"
    home2.mkdir()
    env2 = dict(env, HOME=str(home2), USERPROFILE=str(home2), HOLDSHORT_HOME=str(home2 / ".holdshort"))
    r2 = subprocess.run(cmd, env=env2, capture_output=True, text=True, errors="replace", timeout=600)
    assert r2.returncode != 0 and "couldn't connect" in (r2.stdout + r2.stderr)


def test_installer_refuses_a_tampered_download(cloud, tmp_path):  # noqa: F811
    if WINDOWS:
        pytest.skip("covered by the POSIX installer; the PowerShell check is the same comparison")
    url, app, st = cloud()
    (st.dist_dir / "holdshort-9.9.9-py3-none-any.whl").write_bytes(b"real build")
    b = Browser(url)
    script = tmp_path / "install.sh"
    # the installer is told a checksum that doesn't match what it downloads
    text = b.get("/install.sh")[1].replace('SHA="$(', 'SHA="x$(', 1)
    assert 'SHA="x$(' in text
    script.write_text(text, encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), HOLDSHORT_HOME=str(home / ".holdshort"), HOLDSHORT_SKIP_PATH="1",
               HOLDSHORT_PYTHON=sys.executable)
    r = subprocess.run(["sh", str(script), "--no-wrap"], env=env, capture_output=True, text=True, errors="replace", timeout=300)
    assert r.returncode != 0 and "checksum didn't match" in r.stderr
    assert not (home / ".holdshort" / "app" / "bin" / "holdshort").exists()
