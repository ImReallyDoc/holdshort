"""Tell you when an action is waiting: desktop pop-up and/or a webhook (Slack, Discord, Teams).

Tool names come from MCP servers, which may be malicious, so nothing here ever
goes through a shell: commands get argument lists, and AppleScript receives the
text as an argument instead of having it pasted into the script.
"""
from __future__ import annotations

import json
import sys
import threading

from ._lite import later
from .redact import redact

shutil = later("shutil")             # loaded on first use: only a desktop notification needs them
subprocess = later("subprocess")

_MAC_SCRIPT = 'on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run'


def _clean(s: str, n: int = 180) -> str:
    s = "".join(c for c in str(s) if c.isprintable())
    return s if len(s) <= n else s[: n - 1] + "…"


def desktop(title: str, message: str) -> None:
    title, message = _clean(title, 60), _clean(message)
    try:
        if sys.platform == "darwin" and shutil.which("osascript"):
            subprocess.Popen(["osascript", "-e", _MAC_SCRIPT, title, message],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif sys.platform.startswith("linux") and shutil.which("notify-send"):
            subprocess.Popen(["notify-send", "--app-name=Holdshort", "--", title, message],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass  # notifications are best-effort; the dashboard still shows everything


def _payload(fmt: str, text: str) -> dict:
    if fmt == "discord":
        return {"content": text}
    if fmt == "teams":
        return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                "content": {"type": "AdaptiveCard", "version": "1.4",
                            "body": [{"type": "TextBlock", "text": text, "wrap": True}]}}]}
    if fmt == "json":
        return {"source": "holdshort", "text": text}
    return {"text": text}  # slack


def webhook(url: str, fmt: str, text: str) -> None:
    if not url or not url.startswith("https://"):
        return

    def send():
        try:
            import urllib.request      # loaded only when a webhook is actually sent
            req = urllib.request.Request(url, data=json.dumps(_payload(fmt, text)).encode(),
                                         headers={"Content-Type": "application/json", "User-Agent": "holdshort"})
            urllib.request.urlopen(req, timeout=5).close()
        except Exception:
            pass

    threading.Thread(target=send, daemon=True).start()


class Notifier:
    def __init__(self, settings: dict):
        self.s = settings

    def approval_needed(self, server: str, tool: str, reason: str, args: dict) -> None:
        if self.s.get("desktop", True):
            # where to answer comes first: a long reason is cut off at the end, and this is the part a person needs
            desktop("Holdshort: action waiting", f"Answer on the dashboard (run: holdshort dashboard). {server} wants to use {tool}: {reason}")
        if self.s.get("webhook"):
            text = f"Holdshort: {_clean(server, 60)} wants to use `{_clean(tool, 80)}` ({_clean(reason)}). " \
                   f"Approve or deny it in the Holdshort dashboard."
            if self.s.get("webhook_include_args"):
                safe, _ = redact(args)
                text += "\n```" + _clean(json.dumps(safe, ensure_ascii=False), 1500) + "```"
            webhook(self.s["webhook"], self.s.get("webhook_format", "slack"), text)

    def flagged(self, server: str, tool: str, reasons: list[str]) -> None:
        if self.s.get("webhook"):
            webhook(self.s["webhook"], self.s.get("webhook_format", "slack"),
                    f"Holdshort: possible hidden instructions from {_clean(server, 60)} / `{_clean(tool, 80)}` "
                    f"({_clean(', '.join(reasons))}).")
