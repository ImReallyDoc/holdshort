"""A stand-in for the OpenAI Responses API, for driving the real Codex CLI in tests.

The prompt lists tool calls, one per line:   TOOL <name> <json input>
`Bash` stands for whichever shell tool Codex offers. The next call is made after each tool result comes back, then "done".
"""
import json, re, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = sys.argv[2] if len(sys.argv) > 2 else "/tmp/fake_openai.log"
lock = threading.Lock()
asked = 0


def user_texts(item):
    c = item.get("content")
    if isinstance(c, str):
        return [c]
    return [p.get("text", "") for p in c or [] if isinstance(p, dict) and p.get("type") in ("input_text", "text")]


def shell_call(tools, command):
    names = {t.get("name"): t for t in tools if isinstance(t, dict)}
    if "exec_command" in names:
        return "exec_command", {"cmd": command}
    if "shell_command" in names:
        return "shell_command", {"command": command}
    if "shell" in names:
        return "shell", {"command": ["bash", "-lc", command]}
    if any(t.get("type") == "local_shell" for t in tools):
        return "local_shell", {"command": ["bash", "-lc", command]}
    return "shell", {"command": ["bash", "-lc", command]}


def plan(body):
    global asked
    items = body.get("input") or []
    tools = body.get("tools") or []
    script, results = [], 0
    for it in items if isinstance(items, list) else []:
        if not isinstance(it, dict):
            continue
        if it.get("type") in ("function_call_output", "custom_tool_call_output", "local_shell_call_output"):
            results += 1
        if it.get("type") == "message" and it.get("role") == "user":
            for t in user_texts(it):
                found = [(n, json.loads(j)) for n, j in re.findall(r"^TOOL (\w+) (\{.*\})\s*$", t, re.M)]
                script = found or script
    asked += 1
    if not script or results >= len(script) or asked > 3 * len(script) + 2:
        return "text", "done"
    name, inp = script[results]
    # $SESSION in a later call stands for the session id the previous result reported
    outs = [it.get("output") for it in items if isinstance(it, dict) and it.get("type", "").endswith("_output")]
    last = outs[-1] if outs else ""
    sid = re.search(r"session ID (\d+)", last if isinstance(last, str) else json.dumps(last))
    if sid:
        inp = json.loads(json.dumps(inp).replace('"$SESSION"', sid.group(1)))
    if name == "Bash":
        name, inp = shell_call(tools, inp.get("command", ""))
    return "tool", (name, inp, results + 1)


def sse(kind, payload):
    yield {"type": "response.created", "response": {"id": "resp_fake_1"}}
    if kind == "tool":
        name, inp, n = payload
        if name == "apply_patch_custom":
            item = {"type": "custom_tool_call", "id": f"ctc_{n}", "call_id": f"call_fake_{n}", "name": "apply_patch", "input": inp["patch"]}
        else:
            item = {"type": "function_call", "id": f"fc_{n}", "call_id": f"call_fake_{n}", "name": name, "arguments": json.dumps(inp)}
    else:
        item = {"type": "message", "id": "msg_fake_1", "role": "assistant", "content": [{"type": "output_text", "text": payload}]}
    yield {"type": "response.output_item.done", "output_index": 0, "item": item}
    yield {"type": "response.completed", "response": {"id": "resp_fake_1", "usage": {
        "input_tokens": 1, "input_tokens_details": None, "output_tokens": 1, "output_tokens_details": None, "total_tokens": 2}}}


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
        self._json(200, {"data": [], "object": "list"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {}
        path = self.path.split("?")[0]
        if not path.endswith("/responses"):
            with lock, open(LOG, "a") as f:
                f.write(json.dumps({"POST": self.path, "other": True}) + "\n")
            return self._json(200, {})
        kind, payload = plan(body)
        with lock, open(LOG, "a") as f:
            f.write(json.dumps({"POST": self.path, "answer": [kind, payload], "body": body}) + "\n")
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.send_header("connection", "close")
        self.end_headers()
        for ev in sse(kind, payload):
            self.wfile.write(f"event: {ev['type']}\ndata: {json.dumps(ev)}\n\n".encode())
            self.wfile.flush()
        self.close_connection = True


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H)
    print("listening", srv.server_address, flush=True)
    srv.serve_forever()
