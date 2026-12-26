"""A stand-in for the Anthropic Messages API, for driving the real Claude Code binary in tests.

It plays a script: the first time the agent asks (with tools on offer) it answers with one tool call taken from the
user's prompt, and once the tool result comes back it says "done". Every request is appended to a log file.
Prompt format the test uses:   TOOL <name> <json input>
"""
import json, re, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = sys.argv[2] if len(sys.argv) > 2 else "/tmp/fake_anthropic.log"
asked = 0
lock = threading.Lock()


def texts(content):
    if isinstance(content, str):
        return [content]
    return [b.get("text", "") for b in content or [] if isinstance(b, dict) and b.get("type") == "text"]


def plan(body):
    """(kind, payload): what to answer. The prompt lists the tool calls to make, one per line; the next one is made
    after each tool result comes back, then "done"."""
    msgs = body.get("messages") or []
    script, results = [], 0
    for m in msgs:
        content = m.get("content")
        if isinstance(content, list):
            results += sum(1 for b in content if isinstance(b, dict) and b.get("type") == "tool_result")
        if m.get("role") == "user" and not script:
            for t in texts(content):
                script = [(n, json.loads(j)) for n, j in re.findall(r"^TOOL (\w+) (\{.*\})\s*$", t, re.M)] or script
    if not (body.get("tools") or []) or not script:
        return "text", "ok"
    global asked
    asked += 1
    if results < len(script) and asked <= 3 * len(script) + 2:      # never loop: a confused client gets "done"
        return "tool", script[results] + (results + 1,)
    return "text", "done"


def events(kind, payload, model):
    mid = "msg_fake_0001"
    yield "message_start", {"type": "message_start", "message": {"id": mid, "type": "message", "role": "assistant", "model": model,
                            "content": [], "stop_reason": None, "stop_sequence": None,
                            "usage": {"input_tokens": 10, "output_tokens": 1, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}}}
    if kind == "tool":
        name, inp, n = payload
        yield "content_block_start", {"type": "content_block_start", "index": 0,
                                      "content_block": {"type": "tool_use", "id": f"toolu_fake_{n:04d}", "name": name, "input": {}}}
        yield "content_block_delta", {"type": "content_block_delta", "index": 0,
                                      "delta": {"type": "input_json_delta", "partial_json": json.dumps(inp)}}
        stop = "tool_use"
    else:
        yield "content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}
        yield "content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": payload}}
        stop = "end_turn"
    yield "content_block_stop", {"type": "content_block_stop", "index": 0}
    yield "message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 12}}
    yield "message_stop", {"type": "message_stop"}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        global asked
        if self.path == "/reset":
            asked = 0
            return self._json(200, {"ok": True})
        with lock, open(LOG, "a") as f:
            f.write(json.dumps({"GET": self.path}) + "\n")
        self._json(200, {"data": [], "has_more": False})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {}
        path = self.path.split("?")[0]
        kind, payload = plan(body) if path.endswith("/v1/messages") else ("other", None)
        with lock, open(LOG, "a") as f:
            f.write(json.dumps({"POST": self.path, "answer": [kind, payload], "body": body}) + "\n")
        if path.endswith("/count_tokens"):
            return self._json(200, {"input_tokens": 10})
        if kind == "other":
            return self._json(200, {})
        model = body.get("model", "claude-test")
        if not body.get("stream"):
            content = ([{"type": "tool_use", "id": f"toolu_fake_{payload[2]:04d}", "name": payload[0], "input": payload[1]}] if kind == "tool"
                       else [{"type": "text", "text": payload}])
            return self._json(200, {"id": "msg_fake_0001", "type": "message", "role": "assistant", "model": model, "content": content,
                                    "stop_reason": "tool_use" if kind == "tool" else "end_turn", "stop_sequence": None,
                                    "usage": {"input_tokens": 10, "output_tokens": 12}})
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.send_header("connection", "close")
        self.end_headers()
        for name, data in events(kind, payload, model):
            self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())
            self.wfile.flush()
        self.close_connection = True


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H)
    print("listening", srv.server_address, flush=True)
    srv.serve_forever()
