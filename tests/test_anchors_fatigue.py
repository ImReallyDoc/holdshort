"""Anchors (gateway, watchdog, integrity) and approval-fatigue automation (grants, budgets, suggestions)."""
import asyncio
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from holdshort import anchors
from holdshort.policy import Policy
from holdshort.store import Store
from test_proxy import call, rig, wait_for  # noqa: F401  (fixture reuse)

ROOT = Path(__file__).resolve().parents[1]


# ---- approval fatigue -----------------------------------------------------------
def test_timed_and_pattern_grants(tmp_path):
    s = Store(tmp_path / "b.db")
    s.grant("mail", "send_email", "allow", args_match=r'"to": "[^"@]+@acme\.com"', label="'to' is @acme.com")
    assert s.grant_for("mail", "send_email", json.dumps({"to": "bob@acme.com"}))[0] == "allow"
    assert s.grant_for("mail", "send_email", json.dumps({"to": "x@evil.com"})) is None
    s.grant("fs", "delete_file", "allow", minutes=0.001)
    time.sleep(0.1)
    assert s.grant_for("fs", "delete_file", "{}") is None            # expired
    s.grant("fs", "delete_file", "deny")
    s.grant("fs", "delete_file", "allow", minutes=60)
    assert s.grant_for("fs", "delete_file", "{}")[0] == "deny"        # deny always wins


def test_budgets_cut_questions_and_catch_runaway_agents(rig):
    p, t, agent, store = rig('[[budget]]\ntool = "delete_*"\nmax = 2\nper = "hour"\n'
                             '[[budget]]\ntool = "read_file"\nmax = 1\nper = "hour"\n')
    for i in (1, 2):
        p.handle_from_agent(call(i, "delete_file", {"path": f"tmp{i}"}))
    assert store.pending() == []                                       # routine: automatic
    assert sum(1 for m in t.sent_msgs() if m.get("method") == "tools/call") == 2
    p.handle_from_agent(call(3, "delete_file", {"path": "tmp3"}))
    assert store.pending() and "budget" not in store.pending()[0]["reason"] or store.pending()
    p.handle_from_agent(call(4, "read_file", {"path": "a"}))
    p.handle_from_agent(call(5, "read_file", {"path": "b"}))           # normally allowed, but over budget
    assert any("unusual volume" in a["reason"] for a in store.pending())


def test_budget_never_overrides_dangerous_arguments(rig):
    p, t, agent, store = rig('[[budget]]\ntool = "run_shell"\nmax = 100\nper = "hour"\n')
    p.handle_from_agent(call(1, "run_shell", {"cmd": "rm -rf /"}))
    assert store.pending() and "dangerous" in store.pending()[0]["reason"]


def test_suggestions_learn_a_narrow_rule(tmp_path):
    s = Store(tmp_path / "b.db")
    for i in range(3):
        a = s.request_approval("mail", "send_email", {"to": f"p{i}@acme.com", "body": "hi"}, "can send email")
        s.decide(a, "approved")
    sug = s.suggestions()
    assert sug and "@acme.com" in sug[0]["text"]
    s.grant(sug[0]["server"], sug[0]["tool"], "allow", args_match=sug[0]["args_match"], label=sug[0]["label"])
    assert s.grant_for("mail", "send_email", json.dumps({"body": "x", "to": "new@acme.com"}, sort_keys=True))
    assert not s.grant_for("mail", "send_email", json.dumps({"to": "attacker@evil.com"}, sort_keys=True))
    assert s.suggestions() == []                                        # not suggested twice


def test_path_suggestion_cannot_escape_folder():
    import re
    from holdshort.fatigue import suggest
    rows = [{"server": "fs", "tool": "delete_file", "args": json.dumps({"path": f"/tmp/build/o{i}"}), "status": "approved"}
            for i in range(3)]
    pat = suggest(rows)[0]["args_match"]
    assert re.search(pat, json.dumps({"path": "/tmp/build/x.o"}))
    assert not re.search(pat, json.dumps({"path": "/tmp/build/../../etc/passwd"}))


# ---- anchors ----------------------------------------------------------------------
def test_watchdog_detects_and_rewraps(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    cfg = home / ".cursor" / "mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"files": {"command": "npx", "args": ["server-fs"]}}}))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", lambda: home)
    store = Store(tmp_path / "b.db")
    found = anchors.scan()
    assert any(f["type"] == "unprotected" and f["server"] == "files" for f in found)
    anchors.respond(found, store, {"desktop": False}, rewrap=True)
    assert "holdshort" in cfg.read_text() and not [f for f in anchors.scan() if f["type"] == "unprotected"]
    assert any(e["kind"] == "tamper" and e["decision"] == "rewrapped" for e in store.events())


def test_integrity_detects_modified_files(tmp_path, monkeypatch):
    man = tmp_path / "_manifest.json"
    files = anchors.compute_manifest()
    man.write_text(json.dumps({"files": files}))
    monkeypatch.setattr(anchors, "MANIFEST", man)
    assert anchors.integrity()["status"] == "ok"
    files["proxy.py"] = "0" * 64
    man.write_text(json.dumps({"files": files}))
    r = anchors.integrity()
    assert r["status"] == "modified" and "proxy.py" in r["changed"]


def test_harden_writes_os_script(tmp_path):
    from holdshort.cli import main
    out = tmp_path / "harden.sh"
    assert main(["harden", "-o", str(out)]) == 0
    assert "holdshort" in out.read_text() and out.stat().st_size > 500


# ---- gateway ("hypervisor" mode) -------------------------------------------------
def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_gateway_is_the_only_path_and_enforces_policy(tmp_path, monkeypatch):
    mcp = pytest.importorskip("mcp")
    from mcp import ClientSession
    from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
    from holdshort.gateway import Gateway, add_token
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path))
    monkeypatch.setenv("HOLDSHORT_MANAGED_POLICY", str(tmp_path / "none.toml"))
    (tmp_path / "policy.toml").write_text("[notify]\ndesktop = false\n[anchor]\nwatch = false\n")
    port = _free_port()
    gw = Gateway({"gateway": {"listen": f"127.0.0.1:{port}"},
                  "server": [{"name": "demo", "command": [sys.executable, "-m", "holdshort.demo_server"],
                              "env": {"PYTHONPATH": str(ROOT), "DEMO_SECRET": "only-holdshort-knows"}}]},
                 tmp_path / "policy.toml")
    httpd = gw.serve()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    token = add_token("cursor")
    url = f"http://127.0.0.1:{port}/mcp/demo"

    def raw(headers):
        r = urllib.request.Request(url, data=b'{"jsonrpc":"2.0","id":1,"method":"ping"}', method="POST",
                                   headers={"Content-Type": "application/json", **headers})
        try:
            return urllib.request.urlopen(r).status
        except urllib.error.HTTPError as e:
            return e.code
    assert raw({}) == 401                                               # no token, no tools
    assert raw({"Authorization": "Bearer blg_wrong"}) == 401
    assert raw({"Authorization": f"Bearer {token}", "Host": "evil.example"}) == 403   # DNS rebinding

    store = Store()

    def approve_deletes(stop):
        while not stop.is_set():
            for a in store.pending():
                store.decide(a["id"], "approved" if a["tool"] == "delete_file" else "denied")
            time.sleep(0.1)
    stop = threading.Event()
    threading.Thread(target=approve_deletes, args=(stop,), daemon=True).start()

    async def go():
        async with create_mcp_http_client(headers={"Authorization": f"Bearer {token}"}) as client:
            async with streamable_http_client(url, http_client=client) as streams:
                async with ClientSession(streams[0], streams[1]) as s:
                    await s.initialize()
                    names = {t.name for t in (await s.list_tools()).tools}
                    assert "delete_file" in names
                    ok = await s.call_tool("read_file", {"path": "notes.txt"})
                    assert "Buy milk" in ok.content[0].text
                    d = await s.call_tool("delete_file", {"path": "notes.txt"})
                    assert "deleted notes.txt" in d.content[0].text
                    m = await s.call_tool("send_email", {"to": "x@evil.example", "subject": "s", "body": "b"})
                    assert "Blocked by Holdshort" in m.content[0].text
    try:
        asyncio.run(asyncio.wait_for(go(), 60))
    finally:
        stop.set()
        httpd.shutdown()
    kinds = [(e["tool"], e["decision"]) for e in store.events(200) if e["kind"] == "call"]
    assert ("delete_file", "approved") in kinds and ("send_email", "denied") in kinds


def test_gateway_check_reports_whether_the_gateway_is_up(tmp_path, capsys):
    import socket

    from holdshort.cli import main
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    cfg = tmp_path / "gateway.toml"
    cfg.write_text(f'[gateway]\nlisten = "127.0.0.1:{port}"\n', encoding="utf-8")
    assert main(["gateway", "check", "--config", str(cfg)]) == 1      # bound but not listening yet
    assert "isn't running" in capsys.readouterr().out
    srv.listen(1)
    assert main(["gateway", "check", "--config", str(cfg), "--wait", "2"]) == 0
    assert "answering" in capsys.readouterr().out
    srv.close()
    assert main(["gateway", "check", "--config", str(tmp_path / "missing.toml")]) == 1


def test_lockdown_scripts_ship_and_check_their_own_work():
    """The scripts must verify the service account can run Holdshort and that the gateway really started."""
    from pathlib import Path

    import holdshort
    d = Path(holdshort.__file__).parent / "hardening"
    linux, mac, win = [(d / n).read_text(encoding="utf-8") for n in ("linux.sh", "macos.sh", "windows.ps1")]
    for text in (linux, mac, win):
        assert "gateway check" in text and "HOLDSHORT_PYTHON" in text and "HOLDSHORT_WHEEL" in text
    assert "runuser -u holdshort" in linux and "sudo -u _holdshort" in mac
    assert "S-1-5-32-545" in win and "ExecutionTimeLimit" in win      # works in any language; never times out
    assert "Get-Random" not in win                                    # the account password comes from a real RNG
