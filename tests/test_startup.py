"""The check starts a new process for every action, so what it loads at start is paid every time."""
import os
import pathlib
import re
import subprocess
import sys

import pytest

from holdshort import _lite


def test_every_lazily_built_pattern_is_a_valid_pattern():
    import holdshort.guard, holdshort.hooks, holdshort.redact, holdshort.risk, holdshort.scanner, holdshort.shell  # noqa: E401,F401
    assert _lite.build_all() >= 100


def test_a_lazy_pattern_behaves_like_a_built_one():
    p = _lite.rx(r"(\d+)-(\d+)", re.I)
    assert p._built is None                                    # nothing built until it is used
    assert p.search("a 12-34 b").group(2) == "34" and p._built is not None
    assert p.match("1-2") and not p.match("x1-2") and p.fullmatch("1-2") and not p.fullmatch("1-2 ")
    assert p.findall("1-2 3-4") == [("1", "2"), ("3", "4")] and [m.group(1) for m in p.finditer("1-2 3-4")] == ["1", "3"]
    assert p.sub("x", "1-2 3-4") == "x x" and p.subn("x", "1-2")[1] == 1 and p.split("a1-2b") == ["a", "1", "2", "b"]
    assert p.pattern == r"(\d+)-(\d+)" and p.flags == re.I
    with pytest.raises(re.error):
        _lite.rx("(").search("x")
    _lite._ALL.pop()                                           # don't leave the bad one for the test above


def test_the_small_dataclass_does_what_the_four_classes_need():
    @_lite.dataclass
    class Thing:
        name: str
        risk: str = "low"
        tags: list = _lite.field(default_factory=list)

        def loud(self):
            return self.name.upper()

    a, b = Thing("a"), Thing("a")
    assert (a.name, a.risk, a.tags) == ("a", "low", []) and a.tags is not b.tags          # a fresh list each
    assert a == b and a != Thing("a", "high") and a != "a" and a.loud() == "A"
    assert repr(Thing("x", tags=[1])) == "Thing(name='x', risk='low', tags=[1])"
    assert Thing(name="k", risk="high").risk == "high"
    for bad in (lambda: Thing(), lambda: Thing("a", "b", [], 4), lambda: Thing("a", name="b"), lambda: Thing("a", colour=1)):
        with pytest.raises(TypeError):
            bad()
    with pytest.raises(TypeError):
        hash(a)
    with pytest.raises(TypeError):
        @_lite.dataclass
        class Wrong:
            a: int = 1
            b: int


def test_the_real_classes_still_build_and_compare():
    from holdshort.policy import Decision, Policy, Rule
    from holdshort.shell import Verdict
    assert Decision("ask", "high", "why") == Decision("ask", "high", "why", "default")
    assert Rule().tool == "*" and Rule(tool="x", action="deny").action == "deny"
    one, two = Policy(), Policy()
    assert one.guard == two.guard and one.guard is not two.guard
    v = Verdict()
    v.add("high", "because", "writes")
    assert v.risk == "high" and Verdict().reasons == [] and "risk='high'" in repr(v)


def test_starting_the_check_does_not_load_what_it_does_not_need():
    code = ("import sys, holdshort.hooks; heavy = sorted(m for m in ('dataclasses', 'inspect', 'shutil', 'subprocess', 'difflib', "
            "'argparse', 'holdshort.cli', 'holdshort.dashboard') if m in sys.modules); print(heavy)")
    root = str(pathlib.Path(__file__).parent.parent)
    out = subprocess.run([sys.executable, "-P", "-c", code], capture_output=True, text=True,
                         env=dict(os.environ, PYTHONPATH=root))
    assert out.stdout.strip() == "[]", out.stdout + out.stderr


def test_a_module_loaded_later_works_when_it_is_needed():
    late = _lite.later("difflib")
    assert list(late.unified_diff(["a\n"], ["b\n"]))[-1] == "+b\n"
