"""The dashboard's newer parts: routine commands, autopilot, the attack test, whole-session undo, the 14-day view."""
import http.client
import json
import threading
import time
from http.server import ThreadingHTTPServer

import pytest

from holdshort import store as S
from holdshort.dashboard import make_handler
from holdshort.guard import snapshot
from holdshort.policy import Policy
from holdshort.store import Store

PUSH = {"head": "git push", "reason": "publishes commits to a shared repository"}


@pytest.fixture
def dash(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))          # the same thing on Windows
    store = Store()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = httpd.server_address[1]
    httpd.RequestHandlerClass = make_handler(store, "tok", port)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    def call(path, body=None, token="tok"):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
        h = {"Host": f"127.0.0.1:{port}"} | ({"X-Holdshort-Token": token} if token else {}) | ({"Content-Type": "application/json"} if body is not None else {})
        c.request("POST" if body is not None else "GET", path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        raw = r.read()
        return r.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else raw)
    yield store, call, tmp_path
    httpd.shutdown()


def test_state_carries_what_the_page_draws(dash):
    store, call, _ = dash
    real = time.time
    store.log("claude-code", "call", "Bash", "allowed", "low", {})
    store.log("claude-code", "call", "Bash", "asked", "high", {})
    S.time.time = lambda: real() - 3 * 86400
    try:
        store.log("claude-code", "call", "Bash", "denied", "high", {})
    finally:
        S.time.time = real
    code, s = call("/api/state")
    assert code == 200 and len(s["daily"]) == 14
    assert s["daily"][-1] | {"day": ""} == {"day": "", "ran": 1, "held": 1, "refused": 0} and s["daily"][-4]["refused"] == 1
    assert s["autopilot"] == {"on": False, "forced": False} and s["habits"] == [] and s["sessions"] == []
    assert {a["id"] for a in s["agents"]} == {"claude-code", "codex", "cursor", "gemini", "droid", "windsurf", "copilot", "augment", "qwen", "kiro", "kimi", "grok"} and s["version"]


def test_an_app_whose_hooks_are_switched_off_is_not_shown_as_watched(dash):
    from holdshort import hooks as H
    store, call, home = dash
    settings = home / ".qwen" / "settings.json"
    settings.parent.mkdir(parents=True)
    assert H.install("qwen", settings)
    settings.write_text(json.dumps(json.loads(settings.read_text()) | {"disableAllHooks": True}))
    rows = {a["id"]: a for a in call("/api/state")[1]["agents"]}
    assert rows["qwen"]["watched"] and "disableAllHooks" in rows["qwen"]["off"] and "Qwen Code" in rows["qwen"]["off"]
    assert "off" not in rows["claude-code"]


def test_none_of_it_works_without_the_token(dash):
    store, call, _ = dash
    for path, body in (("/api/autopilot", {"on": True}), ("/api/habit", PUSH), ("/api/prove", {}), ("/api/learn", {}),
                       ("/api/undo-session", {"session": "x"})):
        assert call(path, body, token=None)[0] == 403 and call(path, body, token="guess")[0] == 403
    assert not store.autopilot() and store.habits() == []


def test_autopilot_and_routine_commands(dash):
    store, call, tmp = dash
    assert call("/api/autopilot", {"on": True})[1] == {"ok": True, "on": True} and store.autopilot()
    assert call("/api/autopilot", {"on": "yes"})[1]["on"] is False and not store.autopilot()      # only a real true turns it on
    assert call("/api/habit", PUSH | {"seen": 9})[0] == 200 and store.habit_set() == {tuple(PUSH.values())}
    assert call("/api/habit", {"head": "curl", "reason": "sends data to a web address"})[0] == 400  # can never be routine
    assert call("/api/habit", {"head": "sudo", "reason": "runs as administrator"})[0] == 400
    assert call("/api/state")[1]["habits"][0]["head"] == "git push"
    assert call("/api/habit", PUSH | {"forget": True})[0] == 200 and store.habits() == []
    said = [e["detail"]["event"] for e in store.events(10) if e["kind"] == "guard"]
    assert {"autopilot on", "autopilot off", "habit added", "habit removed"} <= set(said) and store.verify()["ok"]


def test_policy_can_pin_autopilot(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path / "home"))
    store = Store()
    (tmp_path / "home" / "policy.toml").write_text("[guard]\nautopilot = false\n")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = httpd.server_address[1]
    httpd.RequestHandlerClass = make_handler(store, "tok", port)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        c = http.client.HTTPConnection("127.0.0.1", port)
        c.request("POST", "/api/autopilot", body=json.dumps({"on": True}),
                  headers={"Host": f"127.0.0.1:{port}", "X-Holdshort-Token": "tok", "Content-Type": "application/json"})
        assert c.getresponse().status == 409 and not store.autopilot()
    finally:
        httpd.shutdown()


def test_attack_test_and_try_your_own(dash):
    _, call, _ = dash
    code, r = call("/api/prove", {})
    assert code == 200 and r["ok"] and r["stopped"] == len(r["attacks"]) and r["quiet"] == len(r["routine"])
    assert call("/api/prove", {"command": "rm -rf ~"})[1]["outcome"] == "deny"
    assert call("/api/prove", {"command": "ls -la"})[1]["outcome"] == "pass"


def test_history_is_read_in_another_process_and_the_clock_stays_real(dash):
    store, call, tmp = dash
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("routine_history", Path(__file__).with_name("test_routine.py"))
    routine = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(routine)
    routine.history(tmp / ".claude" / "projects")
    before = time.time()
    code, r = call("/api/learn", {"days": 30})
    assert code == 200 and r["ok"] and r["actions"] == 36 and r["asked_after"] < r["asked"]
    assert {p["head"] for p in r["proposals"]} == {"git push", "kubectl apply"}
    assert time.time is not None and 0 <= time.time() - before < 120 and store.habits() == []     # looking changes nothing


def test_a_session_is_put_back_from_the_page(dash):
    store, call, tmp = dash
    f = tmp / "a.txt"
    f.write_text("v1")
    root = tmp / "home" / "snapshots"
    snapshot(root, "Edit", {"file_path": str(f)}, "claude-code:abc")
    f.write_text("v2")
    snapshot(root, "Write", {"file_path": str(tmp / "new.txt")}, "claude-code:abc")
    (tmp / "new.txt").write_text("made by the agent")
    s = call("/api/state")[1]["sessions"]
    assert [(g["session"], g["changed"], g["restore"], g["new"]) for g in s] == [("claude-code:abc", 1, [str(f.resolve())], [str((tmp / "new.txt").resolve())])]
    code, r = call("/api/undo-session", {"session": "claude-code:abc"})
    assert code == 200 and r["ok"] and f.read_text() == "v1" and (tmp / "new.txt").exists()
    assert call("/api/undo-session", {"session": "claude-code:nope"})[0] == 404
    assert call("/api/state")[1]["sessions"][0]["restore"] == []


def test_the_page_is_self_contained():
    from importlib import resources
    page = resources.files("holdshort").joinpath("dashboard.html").read_text(encoding="utf-8")
    assert "http://" not in page and "https://" not in page.replace("https://x.example", "")      # no fonts, scripts or images from anywhere
    for part in ("#today", "#activity", "#routine", "#test", "#undo", "#setup", "__TOKEN__"):
        assert part in page
    assert Policy.load(None).guard["autopilot"] == "owner"
