"""A stand-in for the Gemini API (generateContent and streamGenerateContent), for driving the real Gemini CLI in tests.

It plays the same script as tests/fake_model.py: the user's prompt lists tool calls, one per line, and each request is
answered with the next one until every result has come back; then it says "done". Every request is appended to a log.
Prompt format the test uses:   TOOL <name> <json input>
"""
import json, re, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = sys.argv[2] if len(sys.argv) > 2 else "/tmp/fake_gemini.log"
asked = 0
lock = threading.Lock()


def plan(body):
    """(kind, payload): what to answer."""
    script, results = [], 0
    for c in body.get("contents") or []:
        for part in c.get("parts") or [] if isinstance(c, dict) else []:
            if not isinstance(part, dict):
                continue
            if "functionResponse" in part:
                results += 1
            if c.get("role") == "user" and not script and isinstance(part.get("text"), str):
                script = [(n, json.loads(j)) for n, j in re.findall(r"^TOOL (\w+) (\{.*\})\s*$", part["text"], re.M)]
    declared = any(t.get("functionDeclarations") for t in body.get("tools") or [] if isinstance(t, dict))
    if (body.get("generationConfig") or {}).get("responseMimeType") == "application/json":
        # One of the CLI's own side questions (which model to use, whose turn it is): any well-formed answer will do.
        return "text", json.dumps({"reasoning": "scripted", "next_speaker": "user", "model_choice": "flash", "complexity_score": 1})
    if not declared or not script:
        return "text", "ok"
    global asked
    asked += 1
    if results < len(script) and asked <= 3 * len(script) + 2:      # never loop: a confused client gets "done"
        return "tool", script[results] + (results + 1,)
    return "text", "done"


def answer(kind, payload, model):
    if kind == "tool":
        name, args, n = payload
        parts = [{"functionCall": {"name": name, "args": args, "id": f"call_fake_{n:04d}"}}]
    else:
        parts = [{"text": payload}]
    return {"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP", "index": 0}],
            "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15},
            "modelVersion": model, "responseId": "resp_fake_0001"}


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
        self._json(200, {"models": []})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {}
        path = self.path.split("?")[0]
        model = path.rsplit("/", 1)[-1].split(":")[0]
        generate = path.endswith(":generateContent") or path.endswith(":streamGenerateContent")
        kind, payload = plan(body) if generate else ("other", None)
        with lock, open(LOG, "a") as f:
            f.write(json.dumps({"POST": self.path, "answer": [kind, payload], "body": body}) + "\n")
        if path.endswith(":countTokens"):
            return self._json(200, {"totalTokens": 10})
        if not generate:
            return self._json(200, {})
        if not path.endswith(":streamGenerateContent"):
            return self._json(200, answer(kind, payload, model))
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.send_header("connection", "close")
        self.end_headers()
        self.wfile.write(f"data: {json.dumps(answer(kind, payload, model))}\n\n".encode())
        self.wfile.flush()
        self.close_connection = True


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H)
    print("listening", srv.server_address, flush=True)
    srv.serve_forever()
