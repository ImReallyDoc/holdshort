"""Dates and times in the audit log: exact, unambiguous, and honest about a clock that moved."""
import csv
import io
import json
import re
import time

from holdshort import store as S
from holdshort.cli import main
from holdshort.dashboard import export_rows
from holdshort.store import Store, stamp

LOCAL = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} [+-]\d{4}"
UTC = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"


def test_a_moment_is_written_out_in_full():
    ts = 1797237723.5124
    assert stamp(ts, utc=True) == "2026-12-14T08:42:03.512Z"
    assert re.fullmatch(LOCAL, stamp(ts)) and stamp(ts).split()[1].endswith(".512")
    assert stamp(1797237723.9996, utc=True) == "2026-12-14T08:42:04.000Z"      # rounds up cleanly into the next second
    assert stamp(0, utc=True) == "1970-01-01T00:00:00.000Z"


def test_the_log_shows_date_time_zone_and_entry_number(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path))
    Store().log("claude-code", "call", "Bash", "denied", "high", {"reason": "deletes everything"})
    assert main(["log"]) == 0
    line = capsys.readouterr().out.strip()
    assert re.match(r"#1\s+" + LOCAL + r"\s+claude-code\s+call\s+Bash\s+denied\s+deletes everything", line), line
    assert main(["log", "--utc"]) == 0
    assert re.search(UTC, capsys.readouterr().out)


def test_exports_keep_the_exact_time(tmp_path):
    st = Store(tmp_path / "b.db")
    st.log("srv", "call", "t", "allowed", "low", {})
    stored = st.events(1)[0]["ts"]
    body, _ = export_rows(st, "jsonl")
    rec = json.loads(body.decode().splitlines()[0])
    assert re.fullmatch(UTC, rec["time_utc"]) and re.fullmatch(LOCAL, rec["time_local"]) and rec["ts"] == stored
    body, _ = export_rows(st, "csv")
    rows = list(csv.reader(io.StringIO(body.decode())))
    assert rows[0][:3] == ["id", "time_utc", "time_local"] and re.fullmatch(UTC, rows[1][1])


def test_a_clock_that_moved_back_is_noticed_without_calling_it_tampering(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path))
    st, real = Store(), time.time
    st.log("srv", "call", "a", "allowed", "low", {})
    monkeypatch.setattr(S.time, "time", lambda: real() - 7200)       # someone set the clock back two hours
    st.log("srv", "call", "b", "allowed", "low", {})
    monkeypatch.setattr(S.time, "time", real)
    st.log("srv", "call", "c", "allowed", "low", {})
    v = st.verify()
    assert v["ok"] and v["checked"] == 3                              # nothing was edited: the chain is intact
    assert [j["id"] for j in v["clock_jumps"]] == [2] and 7100 < v["clock_jumps"][0]["back_seconds"] < 7300
    assert main(["verify"]) == 0
    out = capsys.readouterr().out
    assert "Audit log intact: 3 events" in out and "clock moved back" in out and "before event 2" in out


def test_ordinary_use_reports_no_clock_changes(tmp_path):
    st = Store(tmp_path / "b.db")
    for i in range(20):
        st.log("srv", "call", f"t{i}", "allowed", "low", {})
    assert st.verify()["clock_jumps"] == []
