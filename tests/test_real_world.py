"""Things found by putting Holdshort in front of real, official MCP servers (see tests/real_servers.py)."""
import asyncio
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("mcp", reason="the official MCP client is optional: pip install mcp")
from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402

from holdshort import fatigue
from holdshort.policy import Policy
from holdshort.risk import only_reads, rate_call
from holdshort.store import Store

ROOT = Path(__file__).resolve().parents[1]
QUIRKY = [sys.executable, str(ROOT / "tests" / "quirky_server.py")]


def decide_all(store, decision, stop, seen):
    while not stop.is_set():
        for a in store.pending():
            seen.append(a["tool"])
            store.decide(a["id"], decision)
        time.sleep(0.05)


def text_of(result) -> str:
    return "\n".join(c.text for c in result.content if getattr(c, "type", "") == "text")


def test_a_call_made_without_listing_tools_is_still_judged_by_the_authors_warning(tmp_path):
    """A client can skip tools/list. Holdshort must still learn that 'frobnicate' is marked destructive."""
    env = dict(os.environ, HOLDSHORT_HOME=str(tmp_path), PYTHONPATH=str(ROOT), HOLDSHORT_MANAGED_POLICY=str(tmp_path / "none.toml"))
    (tmp_path / "policy.toml").write_text("[notify]\ndesktop = false\n[anchor]\nwatch = false\n")
    params = StdioServerParameters(command=sys.executable, args=["-m", "holdshort", "run", "--name", "quirky", "--", *QUIRKY],
                                   env=env, cwd=str(ROOT))
    store = Store(tmp_path / "holdshort.db")
    stop, seen = threading.Event(), []
    threading.Thread(target=decide_all, args=(store, "denied", stop, seen), daemon=True).start()

    async def go():
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                out = await s.call_tool("frobnicate", {})          # note: no list_tools() first
                assert "Blocked by Holdshort" in text_of(out)
                ok = await s.call_tool("peek", {})
                assert "peek done" in text_of(ok)
    try:
        asyncio.run(asyncio.wait_for(go(), 60))
    finally:
        stop.set()
    assert seen == ["frobnicate"]
    reasons = [e["detail"].get("reason", "") for e in store.events(50) if e["kind"] == "call" and e["tool"] == "frobnicate"]
    assert any("destructive" in r for r in reasons)


def _gateway(tmp_path, monkeypatch):
    from holdshort.gateway import Gateway, add_token
    monkeypatch.setenv("HOLDSHORT_HOME", str(tmp_path))
    monkeypatch.setenv("HOLDSHORT_MANAGED_POLICY", str(tmp_path / "none.toml"))
    (tmp_path / "policy.toml").write_text("[notify]\ndesktop = false\n[anchor]\nwatch = false\n")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    gw = Gateway({"gateway": {"listen": f"127.0.0.1:{port}"}, "server": [{"name": "quirky", "command": QUIRKY}]},
                 tmp_path / "policy.toml")
    httpd = gw.serve()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port, add_token("app")


def test_gateway_does_not_hang_when_a_server_asks_the_client_something(tmp_path, monkeypatch):
    """The official filesystem server asks a roots-capable client for its folders. Through the gateway
    that question can't be carried back, so the gateway must not promise it and must never leave it hanging."""
    import mcp.types as T
    from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
    httpd, port, token = _gateway(tmp_path, monkeypatch)
    store = Store()
    stop, seen = threading.Event(), []
    threading.Thread(target=decide_all, args=(store, "denied", stop, seen), daemon=True).start()

    async def roots(ctx):
        return T.ListRootsResult(roots=[])

    async def go():
        async with create_mcp_http_client(headers={"Authorization": f"Bearer {token}"}) as client:
            async with streamable_http_client(f"http://127.0.0.1:{port}/mcp/quirky", http_client=client) as streams:
                async with ClientSession(streams[0], streams[1], list_roots_callback=roots) as s:
                    await s.initialize()
                    told = json.loads(text_of(await s.call_tool("whoami", {})))
                    assert not {"roots", "sampling", "elicitation"} & set(told)
                    t = time.time()
                    assert "peek done" in text_of(await s.call_tool("peek", {}))   # roots was never promised, so never asked
                    assert time.time() - t < 10
                    # and a client that never listed tools still can't slip a destructive call through
                    assert "Blocked by Holdshort" in text_of(await s.call_tool("frobnicate", {}))
    try:
        asyncio.run(asyncio.wait_for(go(), 60))
    finally:
        stop.set()
        httpd.shutdown()
    assert seen == ["frobnicate"]


def test_gateway_answers_a_server_question_itself_if_one_still_arrives(tmp_path):
    from holdshort.gateway import Session
    (tmp_path / "policy.toml").write_text("[notify]\ndesktop = false\n[anchor]\nwatch = false\n")
    s = Session("sid", {"name": "quirky", "command": QUIRKY}, Policy.load(tmp_path / "policy.toml"), Store(tmp_path / "holdshort.db"), "app")
    try:
        def ask(msg):
            q = s.out.expect(msg["id"])
            s.proxy.handle_from_agent(json.dumps(msg).encode() + b"\n")
            return q.get(timeout=15)
        # tell the server the client has roots, bypassing the gateway's own filter
        ask({"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {"roots": {}}, "clientInfo": {"name": "t", "version": "1"}}})
        reply = ask({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "peek", "arguments": {}}})
        assert "roots answer: error" in reply["result"]["content"][0]["text"]
    finally:
        s.close()


def test_gateway_ends_the_connection_after_refusing(tmp_path, monkeypatch):
    """A refusal is sent before the request's body is read. On a kept-alive connection the unread body
    must not be read as the next request."""
    httpd, port, token = _gateway(tmp_path, monkeypatch)
    try:
        body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        req = (b"POST /mcp/quirky HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Type: application/json\r\n"
               b"Content-Length: %d\r\n\r\n" % (port, len(body))) + body
        c = socket.create_connection(("127.0.0.1", port), timeout=5)
        c.sendall(req + req)                      # two requests back to back, neither with a token
        data = b""
        while True:
            chunk = c.recv(65536)
            if not chunk:
                break
            data += chunk
        c.close()
        assert data.startswith(b"HTTP/1.1 401") and b"Connection: close" in data
        assert data.count(b"HTTP/1.1 ") == 1      # one answer, then the connection ended; no "501"
    finally:
        httpd.shutdown()


@pytest.mark.parametrize("path", [
    "/home/u/.bashrc", "/home/u/.zshrc", "/home/u/.profile", "/home/u/proj/.envrc", "/home/u/.gitconfig",
    "/home/u/proj/.git/hooks/pre-commit", "/Users/u/Library/LaunchAgents/com.x.plist", "/etc/cron.d/job",
    "/home/u/.config/autostart/x.desktop", "/home/u/.config/systemd/user/x.service",
    "C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.bat",
    "C:\\Users\\u\\Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1",
])
def test_changing_a_file_that_runs_by_itself_always_goes_to_a_person(path, tmp_path):
    assert any("runs by itself" in r for r in rate_call({"path": path, "content": "x"}))
    assert not rate_call({"path": path}, writes=False)          # just reading one is fine
    p = Policy.load(tmp_path / "none.toml")
    info = {"description": "", "annotations": None}
    # even with "always allow" saved for the tool
    d = p.decide("files", "write_file", {"path": path, "content": "x"}, info, remembered="allow")
    assert d.action == "ask" and d.source == "danger"
    r = p.decide("files", "read_text_file", {"path": path}, {"description": "", "annotations": {"readOnlyHint": True}})
    assert r.action == "allow"


@pytest.mark.parametrize("path", [
    "/home/u/.netrc", "/home/u/.kube/config", "/home/u/.docker/config.json", "/home/u/.git-credentials",
    "/Users/u/Library/Application Support/Google/Chrome/Default/Cookies", "/Users/u/Library/Keychains/login.keychain-db",
])
def test_more_places_secrets_live_are_recognized(path):
    assert "touches secret or key files" in rate_call({"path": path}, writes=False)


@pytest.mark.parametrize("path", [
    "/home/u/proj/notes.md", "/home/u/proj/src/profile.py", "/home/u/proj/user_profile.json", "/home/u/proj/.gitignore",
    "/home/u/proj/.github/workflows/ci.yml", "/home/u/proj/cookies.md", "/home/u/proj/etc/settings.toml",
])
def test_ordinary_project_files_are_not_flagged(path):
    assert rate_call({"path": path, "content": "x"}) == []


def test_only_reads_is_conservative():
    assert only_reads("read_text_file", None) and only_reads("anything", {"readOnlyHint": True})
    assert not only_reads("write_file", None) and not only_reads("get_and_delete", None) and not only_reads("frobnicate", None)


def test_folder_suggestion_ignores_holdshorts_own_preview():
    """The approval card shows "(what will change)". It was being baked into the suggested rule, which then
    never matched a real call."""
    rows = [{"server": "files", "tool": "write_file", "status": "approved",
             "args": json.dumps({"path": f"/home/u/proj/{n}.txt", "content": "x",
                                 "(what will change)": f"--- /home/u/proj/{n}.txt (now)\n+++ new\n+x"})} for n in "abc"]
    s = fatigue.suggest(rows)[0]
    assert "what will change" not in s["label"] and s["label"] == "'path' is inside /home/u/proj/"
    import re
    real_call = json.dumps({"path": "/home/u/proj/sub/d.txt", "content": "y"}, sort_keys=True)
    assert re.search(s["args_match"], real_call)
    assert not re.search(s["args_match"], json.dumps({"path": "/home/u/proj/../.zshrc", "content": "y"}, sort_keys=True))


def test_malformed_messages_never_raise(tmp_path):
    """A fuzz run found two messages that raised inside the proxy. `holdshort run` contained them (tool calls
    fail closed), but they should simply be handled."""
    import io

    from holdshort.proxy import Proxy

    class T:
        sent = []

        def send(self, b):
            self.sent.append(b)
    out = io.BytesIO()
    (tmp_path / "p.toml").write_text("[notify]\ndesktop = false\n")
    p = Proxy(T(), "x", Policy.load(tmp_path / "p.toml"), Store(tmp_path / "holdshort.db"), agent_in=io.BytesIO(), agent_out=out)
    for params in ("text", 5, True, [1, 2], 1e308):
        p.handle_from_agent(json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": params}).encode())
        p.handle_from_agent(json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": params}).encode())
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert len(replies) == 5 and all(r["result"]["isError"] and "Blocked by Holdshort" in r["result"]["content"][0]["text"] for r in replies)
