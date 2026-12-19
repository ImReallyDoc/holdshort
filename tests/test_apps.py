import json
import sys

from holdshort.apps import is_wrapped, servers, unwrap, wrap


def test_wrap_and_unwrap_round_trip(tmp_path):
    original = {
        "mcpServers": {
            "files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me/Docs"],
                      "env": {"X": "1"}},
            "github": {"url": "https://api.example.com/mcp", "headers": {"Authorization": "Bearer ${GH}"}},
            "legacy": {"url": "https://old.example.com/sse"},
        },
        "otherSetting": True,
    }
    cfg = tmp_path / "claude_desktop_config.json"
    cfg.write_text(json.dumps(original))

    done, skipped, backup = wrap(cfg)
    assert set(done) == {"files", "github"} and skipped == ["legacy"] and backup.exists()
    data = json.loads(cfg.read_text())
    f = data["mcpServers"]["files"]
    assert f["command"] == sys.executable and is_wrapped(f) and f["env"] == {"X": "1"}
    assert f["args"][-3:] == ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me/Docs"][-3:]
    g = data["mcpServers"]["github"]
    assert "--url" in g["args"] and "url" not in g
    assert "Bearer" not in json.dumps(g["args"])            # tokens never land in the process list
    assert g["env"]["HOLDSHORT_HEADER_1"] == "Bearer ${GH}"
    assert data["otherSetting"] is True

    assert wrap(cfg)[0] == []  # idempotent

    undone, _ = unwrap(cfg)
    assert set(undone) == {"files", "github"}
    assert json.loads(cfg.read_text()) == original


def test_vscode_and_claude_code_shapes(tmp_path):
    vs = tmp_path / "mcp.json"
    vs.write_text(json.dumps({"servers": {"db": {"type": "stdio", "command": "uvx", "args": ["db-mcp"]},
                                          "web": {"type": "http", "url": "https://x.example/mcp"}}}))
    assert set(wrap(vs)[0]) == {"db", "web"}
    data = json.loads(vs.read_text())
    assert data["servers"]["web"]["type"] == "stdio"
    unwrap(vs)
    assert json.loads(vs.read_text())["servers"]["web"] == {"type": "http", "url": "https://x.example/mcp"}

    cc = tmp_path / ".claude.json"
    cc.write_text(json.dumps({"mcpServers": {"a": {"command": "a"}},
                              "projects": {"/repo": {"mcpServers": {"b": {"command": "b", "args": ["--x"]}}}}}))
    assert set(wrap(cc)[0]) == {"a", "b"}
    assert all(is_wrapped(c) for _, c in servers(json.loads(cc.read_text())))
