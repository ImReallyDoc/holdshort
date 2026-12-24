"""Make a wheel for one system that carries holdshort-hook, from the plain wheel and the program built for that system.

    python packaging/fast_wheel.py dist/holdshort-X-py3-none-any.whl path/to/holdshort-hook <platform tags> <out dir>

The Python code is the same in every wheel; the system wheels add holdshort/bin/holdshort-hook. pip picks the wheel
that matches the computer and falls back to the plain one everywhere else (Windows, other systems), which works as
before. The platform tags are dot-separated, as in a wheel's file name, e.g.
manylinux_2_17_x86_64.manylinux2014_x86_64.musllinux_1_1_x86_64 (the Linux program is fully static, so it runs on
both kinds of Linux)."""
import base64
import hashlib
import os
import sys
import zipfile


def record_line(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{name},sha256={digest},{len(data)}"


def make(pure: str, program: str, platform: str, out_dir: str) -> str:
    base = os.path.basename(pure)
    if not base.endswith("-py3-none-any.whl"):
        raise SystemExit(f"expected a py3-none-any wheel, got {base}")
    out = os.path.join(out_dir, base.replace("-py3-none-any.whl", f"-py3-none-{platform}.whl"))
    with open(program, "rb") as f:
        prog = f.read()
    os.makedirs(out_dir, exist_ok=True)
    with zipfile.ZipFile(pure) as src, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        names = src.namelist()
        info_dir = next(n.split("/")[0] for n in names if n.endswith(".dist-info/WHEEL"))
        records = []
        for name in names:
            if name in (f"{info_dir}/RECORD",):
                continue
            data = src.read(name)
            if name == f"{info_dir}/WHEEL":
                lines = [ln for ln in data.decode().splitlines() if not ln.startswith(("Tag:", "Root-Is-Purelib:"))]
                lines.append("Root-Is-Purelib: false")
                lines += [f"Tag: py3-none-{p}" for p in platform.split(".")]
                data = ("\n".join(lines) + "\n").encode()
            zi = src.getinfo(name)
            zo = zipfile.ZipInfo(name, date_time=zi.date_time)
            zo.external_attr = zi.external_attr
            zo.compress_type = zipfile.ZIP_DEFLATED
            dst.writestr(zo, data)
            records.append(record_line(name, data))
        name = "holdshort/bin/holdshort-hook"
        zo = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
        zo.external_attr = (0o100755 & 0xFFFF) << 16          # a program: pip keeps it runnable
        zo.compress_type = zipfile.ZIP_DEFLATED
        dst.writestr(zo, prog)
        records.append(record_line(name, prog))
        records.append(f"{info_dir}/RECORD,,")
        dst.writestr(f"{info_dir}/RECORD", "\n".join(records) + "\n")
    return out


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    print(make(*sys.argv[1:]))
