"""Connections to the real MCP server: a local process (stdio) or a remote URL (Streamable HTTP)."""
from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Iterator

_END = object()


class StdioTransport:
    def __init__(self, command: list[str], env: dict | None = None):
        self.command = command
        self.env = env
        self.proc: subprocess.Popen | None = None
        self.lock = threading.Lock()
        self.label = " ".join(command)

    def start(self) -> None:
        self.proc = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None,
                                     env=self.env)

    def send(self, data: bytes) -> None:
        with self.lock:
            try:
                self.proc.stdin.write(data)
                self.proc.stdin.flush()
            except (BrokenPipeError, ValueError, OSError):
                pass

    def lines(self) -> Iterator[bytes]:
        yield from iter(self.proc.stdout.readline, b"")

    def close(self) -> None:
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.terminate()

    def exit_code(self) -> int:
        return self.proc.wait() if self.proc else 0


_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def expand_env(value: str) -> str:
    """Let headers reference secrets as ${GITHUB_TOKEN} so the token isn't written in the config."""
    return _ENV.sub(lambda m: os.environ.get(m.group(1), ""), value)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: they could carry your auth header to a different site."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect to {newurl} refused", headers, fp)


_opener = urllib.request.build_opener(_NoRedirect)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class HttpTransport:
    local = False   # its file paths are on another machine: no local undo copies or diffs

    """Minimal MCP Streamable HTTP client (spec 2025-03-26 / 2025-06-18).

    Every message is POSTed; the reply is JSON or a server-sent-event stream.
    After initialize we also open the optional GET stream for server-initiated messages.
    """

    def __init__(self, url: str, headers: dict[str, str] | None = None, timeout: float = 300):
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme == "http" and parsed.hostname not in LOCAL_HOSTS:
            raise ValueError("remote MCP URL must use https:// (plain http is only allowed for localhost)")
        if parsed.scheme not in ("https", "http"):
            raise ValueError("remote MCP URL must start with https://")
        self.url = url
        self.headers = {k: expand_env(v) for k, v in (headers or {}).items()}
        self.timeout = timeout
        self.session_id: str | None = None
        self.protocol_version: str | None = None
        self.q: queue.Queue = queue.Queue()
        self.closed = False
        self.get_started = False
        self.label = url

    def start(self) -> None:
        pass

    def _base_headers(self) -> dict:
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
             "User-Agent": "holdshort"} | self.headers
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        if self.protocol_version:
            h["MCP-Protocol-Version"] = self.protocol_version
        return h

    def _emit(self, payload: str | bytes) -> None:
        if isinstance(payload, bytes):
            payload = payload.decode("utf-8", "replace")
        payload = payload.strip()
        if not payload:
            return
        try:
            msg = json.loads(payload)
        except ValueError:
            return
        for m in (msg if isinstance(msg, list) else [msg]):
            if isinstance(m, dict) and isinstance(m.get("result"), dict) and "protocolVersion" in m["result"]:
                self.protocol_version = str(m["result"]["protocolVersion"])
                self._start_get_stream()
            self.q.put((json.dumps(m, separators=(",", ":")) + "\n").encode())

    def _read_sse(self, resp) -> None:
        data_lines: list[str] = []
        for raw in resp:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if not line:
                if data_lines:
                    self._emit("\n".join(data_lines))
                    data_lines = []
                continue
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
        if data_lines:
            self._emit("\n".join(data_lines))

    def _post(self, data: bytes, msg_id) -> None:
        req = urllib.request.Request(self.url, data=data, headers=self._base_headers(), method="POST")
        try:
            with _opener.open(req, timeout=self.timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                ctype = resp.headers.get("Content-Type", "")
                if resp.status == 202:
                    return
                if "text/event-stream" in ctype:
                    self._read_sse(resp)
                else:
                    self._emit(resp.read())
        except urllib.error.HTTPError as e:
            self._fail(msg_id, f"remote MCP server returned HTTP {e.code}")
        except Exception as e:
            self._fail(msg_id, f"could not reach remote MCP server ({type(e).__name__})")

    def _fail(self, msg_id, text: str) -> None:
        if msg_id is not None:
            self.q.put((json.dumps({"jsonrpc": "2.0", "id": msg_id,
                                    "error": {"code": -32000, "message": text}}) + "\n").encode())

    def _start_get_stream(self) -> None:
        if self.get_started:
            return
        self.get_started = True

        def listen():
            h = self._base_headers()
            h["Accept"] = "text/event-stream"
            h.pop("Content-Type", None)
            try:
                with _opener.open(urllib.request.Request(self.url, headers=h, method="GET"),
                                            timeout=None) as resp:
                    if "text/event-stream" in resp.headers.get("Content-Type", ""):
                        self._read_sse(resp)
            except Exception:
                pass  # servers may not offer this stream (405); that's allowed

        threading.Thread(target=listen, daemon=True).start()

    def send(self, data: bytes) -> None:
        try:
            msg = json.loads(data)
            msg_id = msg.get("id") if isinstance(msg, dict) and "method" in msg else None
            method = msg.get("method") if isinstance(msg, dict) else None
        except ValueError:
            msg_id, method = None, None
        if method == "initialize":
            self._post(data.strip(), msg_id)  # wait: later messages need the session id it returns
        else:
            threading.Thread(target=self._post, args=(data.strip(), msg_id), daemon=True).start()

    def lines(self) -> Iterator[bytes]:
        while True:
            item = self.q.get()
            if item is _END:
                return
            yield item

    def close(self) -> None:
        if self.session_id:
            try:
                _opener.open(urllib.request.Request(self.url, headers=self._base_headers(),
                                                              method="DELETE"), timeout=5).close()
            except Exception:
                pass
        self.q.put(_END)

    def exit_code(self) -> int:
        return 0
