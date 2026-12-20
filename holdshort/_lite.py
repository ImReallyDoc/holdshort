"""Two small stand-ins that keep start-up short.

Holdshort's check runs as a new process for every action an agent takes, so the time Python spends loading it is paid
each time. Two things made up a third of that: building every pattern in the rule files whether or not the action in
front of us needs it, and the standard library's dataclasses module, which loads `inspect` to write four small classes.

`rx()` gives a pattern that is built the first time it is used. `dataclass` and `field` cover exactly what the four
classes here need: values in order, defaults, a fresh default per object, and the usual repr and equality."""
import re

_ALL: list = []          # every lazy pattern, so a test can build them all and catch a bad one that no test happens to use


class Pattern:
    __slots__ = ("pattern", "flags", "_built")

    def __init__(self, pattern, flags=0):
        self.pattern, self.flags, self._built = pattern, flags, None
        _ALL.append(self)

    def _re(self):
        built = self._built
        if built is None:
            built = self._built = re.compile(self.pattern, self.flags)
        return built

    def search(self, *a, **k):
        return self._re().search(*a, **k)

    def match(self, *a, **k):
        return self._re().match(*a, **k)

    def fullmatch(self, *a, **k):
        return self._re().fullmatch(*a, **k)

    def finditer(self, *a, **k):
        return self._re().finditer(*a, **k)

    def findall(self, *a, **k):
        return self._re().findall(*a, **k)

    def sub(self, *a, **k):
        return self._re().sub(*a, **k)

    def subn(self, *a, **k):
        return self._re().subn(*a, **k)

    def split(self, *a, **k):
        return self._re().split(*a, **k)

    def __repr__(self):
        return f"rx({self.pattern!r})"


def rx(pattern, flags=0) -> Pattern:
    return Pattern(pattern, flags)


def build_all() -> int:
    """Build every pattern now. Raises re.error for a bad one. Returns how many there are."""
    for p in _ALL:
        p._re()
    return len(_ALL)


class _Fresh:
    __slots__ = ("make",)

    def __init__(self, make):
        self.make = make


def field(*, default_factory) -> _Fresh:
    return _Fresh(default_factory)


_NONE = object()


def _names(cls) -> list:
    try:
        return list(cls.__dict__.get("__annotations__") or cls.__annotations__)
    except NameError:                      # Python 3.14 works annotations out late; a name may not exist yet
        import annotationlib
        return list(annotationlib.get_annotations(cls, format=annotationlib.Format.FORWARDREF))


def dataclass(cls):
    names = _names(cls)
    defaults = {}
    for n in names:
        v = cls.__dict__.get(n, _NONE)
        if v is not _NONE:
            defaults[n] = v
            if isinstance(v, _Fresh):
                delattr(cls, n)
    late = [n for n in names if n not in defaults]
    if any(names.index(n) > min((names.index(d) for d in defaults), default=len(names)) for n in late):
        raise TypeError(f"{cls.__name__}: a value without a default follows one with a default")

    def __init__(self, *args, **kw):
        if len(args) > len(names):
            raise TypeError(f"{cls.__name__}() takes at most {len(names)} values, got {len(args)}")
        for n, a in zip(names, args):
            if n in kw:
                raise TypeError(f"{cls.__name__}() got two values for '{n}'")
            kw[n] = a
        for n in names:
            if n in kw:
                setattr(self, n, kw.pop(n))
                continue
            d = defaults.get(n, _NONE)
            if d is _NONE:
                raise TypeError(f"{cls.__name__}() is missing '{n}'")
            setattr(self, n, d.make() if isinstance(d, _Fresh) else d)
        if kw:
            raise TypeError(f"{cls.__name__}() got an unexpected value '{next(iter(kw))}'")

    def __repr__(self):
        return f"{cls.__name__}({', '.join(f'{n}={getattr(self, n)!r}' for n in names)})"

    def __eq__(self, other):
        if other.__class__ is not self.__class__:
            return NotImplemented
        return all(getattr(self, n) == getattr(other, n) for n in names)

    cls.__init__, cls.__repr__, cls.__eq__, cls.__hash__ = __init__, __repr__, __eq__, None
    cls.__match_args__ = tuple(names)
    return cls


class later:
    """A standard-library module that is loaded the first time something in it is used.
    `shutil = later("shutil")` in place of `import shutil`, for modules only a few rare paths need."""
    __slots__ = ("_name",)

    def __init__(self, name):
        self._name = name

    def __getattr__(self, attr):
        import importlib
        return getattr(importlib.import_module(self._name), attr)


# ---- reading text and settings files the way the programs that own them do -----------------------------------------
def decode(data: bytes) -> str:
    """Bytes of a text file as text. Windows tools often save UTF-8 with a mark in front, or UTF-16; a file read
    as plain UTF-8 then looks like nothing (and its JSON does not parse), while the program it belongs to reads it fine."""
    if data[:3] == b"\xef\xbb\xbf":
        return data[3:].decode("utf-8", "replace")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if len(data) >= 4 and data[1:2] == b"\x00" and data[3:4] == b"\x00" and data[0:1] != b"\x00" and data[2:3] != b"\x00":
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace")


def strip_jsonc(text: str) -> str:
    """JSON with // and /* */ comments and trailing commas (what several apps accept in their settings) as plain JSON."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == "/" and text[i + 1:i + 2] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif c == "/" and text[i + 1:i + 2] == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def loads_loose(text: str):
    """(value, loose): parse JSON; `loose` is True when it only parsed after comments or trailing commas were dropped."""
    import json
    text = text.lstrip("\ufeff")
    try:
        return json.loads(text), False
    except ValueError as first:
        try:
            return json.loads(strip_jsonc(text)), True
        except ValueError:
            raise first from None


def read_json(path) -> tuple[object, bool]:
    """A settings file as (value, loose). An empty or missing file is {}."""
    from pathlib import Path
    p = Path(path)
    if not p.exists():
        return {}, False
    text = decode(p.read_bytes())
    if not text.strip():
        return {}, False
    return loads_loose(text)
