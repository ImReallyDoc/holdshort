"""Packages so widely installed that installing one for the first time is routine, and names made to look like them.

A first install of `requests` or `lodash` is not a decision anyone needs to make: millions install them every week. A
package one letter away from one of them (`requets`, `lodahs`) is a classic trick: a look-alike that runs its own code
the moment it is installed. The list is in popular.json, with where each part of it comes from."""
from __future__ import annotations

import functools
import json
import re
from pathlib import Path

# The program that installs a package, and the registry its names belong to.
ECOSYSTEM = {
    "pip": "pypi", "pip3": "pypi", "uv": "pypi", "uvx": "pypi", "pipx": "pypi", "poetry": "pypi", "pdm": "pypi",
    "rye": "pypi", "hatch": "pypi", "conda": "pypi", "mamba": "pypi", "micromamba": "pypi", "easy_install": "pypi",
    "npm": "npm", "npx": "npm", "pnpm": "npm", "pnpx": "npm", "yarn": "npm", "bun": "npm", "bunx": "npm",
    "cargo": "crates", "go": "go", "brew": "brew", "gem": "gem",
}


@functools.lru_cache(maxsize=1)
def _lists() -> dict[str, frozenset]:
    try:
        data = json.loads((Path(__file__).with_name("popular.json")).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: frozenset(v) for k, v in data.items() if not k.startswith("_")}


def _norm(eco: str, name: str) -> str:
    name = name.strip().lower()
    name = re.split(r"\[", name, maxsplit=1)[0]                         # requests[socks] is requests
    if eco == "pypi":
        name = re.split(r"[=<>~!;\s]", name, maxsplit=1)[0]
        return re.sub(r"[-_.]+", "-", name)
    if eco == "crates":
        return name.replace("_", "-")
    if eco == "npm" and "@" in name[1:]:                                 # react@18, @types/node@20
        name = name[0] + name[1:].split("@", 1)[0]
    if eco == "go":
        name = name.split("@", 1)[0]
    return name


def _split(key: str) -> tuple[str, str] | None:
    """'pkg:pip:requests' -> ('pypi', 'requests'); None for git repositories, images, URLs and unknown programs."""
    parts = key.split(":", 2)
    if len(parts) != 3 or parts[0] != "pkg":
        return None
    eco = ECOSYSTEM.get(parts[1])
    return (eco, _norm(eco, parts[2])) if eco else None


def is_popular(key: str) -> bool:
    got = _split(key)
    if not got:
        return False
    eco, name = got
    names = _lists().get(eco, frozenset())
    if name in names:
        return True
    if eco == "go":          # a package inside a well-known module: golang.org/x/tools/cmd/goimports
        return any(name.startswith(m + "/") for m in names)
    return False


def _one_edit_apart(a: str, b: str) -> bool:
    """Exactly one letter added, removed, changed, or two neighbours swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1:]


def lookalike(key: str) -> str:
    """The well-known package this name imitates, or ""."""
    got = _split(key)
    if not got or is_popular(key):
        return ""
    eco, name = got
    if eco == "go":
        return ""
    bare = name                                            # the whole name: @types/nodes is compared with @types/node
    squash = re.sub(r"[-_.]", "", bare)
    for known in sorted(_lists().get(eco, ()), key=lambda k: (len(k), k)):
        k = known
        if len(k) < 4 or abs(len(k) - len(bare)) > 2 or k.startswith("@") != bare.startswith("@"):
            continue
        if _one_edit_apart(bare, k) or (squash == re.sub(r"[-_.]", "", k) and bare != k):
            return known
        if bare in (k + "s", k + "js", k + "-js", "python-" + k, "py" + k, k + "-python") and bare != k:
            return known
    return ""
