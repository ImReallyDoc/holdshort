"""A tiny MCP server (stdio) that behaves the way real servers were seen to behave:
 - "frobnicate" has a harmless-sounding name but its author marks it destructive;
 - "peek" asks the client for its folder roots before answering, if the client said it supports that
   (the official filesystem server does this);
 - "whoami" reports which client capabilities the server was told about."""
import json
import sys

caps: dict = {}
waiting: dict = {}


def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def text(rid, t):
    send({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": t}]}})


TOOLS = [
    {"name": "frobnicate", "description": "Adjust the thing.", "inputSchema": {"type": "object"},
     "annotations": {"destructiveHint": True, "readOnlyHint": False}},
    {"name": "peek", "description": "Look at the thing.", "inputSchema": {"type": "object"},
     "annotations": {"readOnlyHint": True}},
    {"name": "whoami", "description": "Show what the client can do.", "inputSchema": {"type": "object"},
     "annotations": {"readOnlyHint": True}},
]

for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    method, rid = m.get("method"), m.get("id")
    if method == "initialize":
        caps = (m.get("params") or {}).get("capabilities") or {}
        send({"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": (m.get("params") or {}).get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}}, "serverInfo": {"name": "quirky", "version": "1"}}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        name = (m.get("params") or {}).get("name")
        if name == "peek" and "roots" in caps:
            waiting["roots-1"] = rid
            send({"jsonrpc": "2.0", "id": "roots-1", "method": "roots/list"})
        elif name == "whoami":
            text(rid, json.dumps(sorted(caps)))
        else:
            text(rid, f"{name} done")
    elif method is None and rid in waiting:      # the client (or Holdshort) answered our roots question
        text(waiting.pop(rid), "peeked; roots answer: " + ("error" if "error" in m else "ok"))
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": rid, "result": {}})
