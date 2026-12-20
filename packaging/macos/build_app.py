#!/usr/bin/env python3
"""Build Holdshort.app: one thing to double-click on a Mac.

    python packaging/macos/build_app.py dist/holdshort-X.Y.Z-py3-none-any.whl [output-folder]

The app is a folder macOS treats as an application. Inside: a shell script (launcher.sh), the wheel, and an icon.
It carries no Python of its own, so the Mac needs Python 3.11 or newer; the app says so if it's missing.
It is not signed or notarized: an app downloaded from the internet will be stopped by macOS until it is.
"""
from __future__ import annotations

import plistlib
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def icon(path: Path) -> bool:
    """A teal tile with a rope loop and one orange knot. Needs Pillow; without it the app gets the plain icon."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return False
    s = 1024
    im = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((64, 64, s - 64, s - 64), radius=220, fill=(11, 122, 117, 255))
    d.ellipse((262, 200, 762, 700), outline=(255, 255, 255, 255), width=84)                 # the loop
    d.rounded_rectangle((470, 610, 554, 850), radius=42, fill=(255, 255, 255, 255))         # the rope running down from it
    d.ellipse((424, 560, 600, 736), fill=(217, 91, 6, 255), outline=(11, 122, 117, 255), width=22)   # the knot
    try:
        im.save(path, format="ICNS", sizes=[(n, n) for n in (16, 32, 64, 128, 256, 512, 1024)])
    except (OSError, ValueError, KeyError):
        return False
    return True


def build(wheel: Path, out: Path) -> Path:
    m = re.match(r"holdshort-([0-9][^-]*)-", wheel.name)
    if not m:
        raise SystemExit(f"{wheel.name} doesn't look like a Holdshort wheel")
    version = m.group(1)
    app = out / "Holdshort.app"
    if app.exists():
        shutil.rmtree(app)
    macos, res = app / "Contents" / "MacOS", app / "Contents" / "Resources"
    macos.mkdir(parents=True)
    res.mkdir()
    shutil.copy(HERE / "launcher.sh", macos / "Holdshort")
    (macos / "Holdshort").chmod(0o755)
    shutil.copy(wheel, res / wheel.name)
    (res / "version").write_text(version + "\n")
    has_icon = icon(res / "Holdshort.icns")
    info = {"CFBundleName": "Holdshort", "CFBundleDisplayName": "Holdshort", "CFBundleIdentifier": "dev.holdshort.app",
            "CFBundleExecutable": "Holdshort", "CFBundlePackageType": "APPL", "CFBundleInfoDictionaryVersion": "6.0",
            "CFBundleShortVersionString": version, "CFBundleVersion": version, "LSMinimumSystemVersion": "12.0",
            "LSUIElement": True,                       # no Dock icon that bounces forever: it starts the dashboard and is done
            "NSHumanReadableCopyright": "Holdshort: a safety layer for AI agents"}
    if has_icon:
        info["CFBundleIconFile"] = "Holdshort"
    with open(app / "Contents" / "Info.plist", "wb") as f:
        plistlib.dump(info, f)
    (app / "Contents" / "PkgInfo").write_text("APPL????")
    return app


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    made = build(Path(sys.argv[1]).resolve(), Path(sys.argv[2] if len(sys.argv) > 2 else ".").resolve())
    print(made)
