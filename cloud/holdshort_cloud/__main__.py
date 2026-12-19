"""Run Holdshort Cloud:  python -m holdshort_cloud [--host 0.0.0.0] [--port 8000]
Read mail that couldn't be sent because no email provider is set up yet:  holdshort-cloud outbox"""
import argparse
import os
import time

import uvicorn

from .app import create_app


def outbox(limit: int) -> int:
    """Print the newest undelivered messages (sign-in codes and so on). Only for whoever runs the server."""
    from .config import Settings
    from .db import DB
    rows = DB(Settings().data_dir / "cloud.db").all(
        "SELECT ts, channel, recipient, subject, body FROM outbox ORDER BY id DESC LIMIT ?", limit)
    if not rows:
        print("Nothing waiting. (Once an email provider is set up, messages are sent and never land here.)")
        return 0
    for r in reversed(rows):
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))
        print(f"--- {when}  {r['channel']} to {r['recipient']}: {r['subject']}")
        print(r["body"].strip())
        print()
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(prog="holdshort-cloud")
    ap.add_argument("command", nargs="?", default="serve", choices=["serve", "outbox"])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--limit", type=int, default=5, help="outbox: how many messages to show")
    a = ap.parse_args()
    if a.command == "outbox":
        raise SystemExit(outbox(a.limit))
    uvicorn.run(create_app(), host=a.host, port=a.port, proxy_headers=True,
                # Only trust X-Forwarded-For from your reverse proxy, or rate limits could be dodged.
                forwarded_allow_ips=os.environ.get("HOLDSHORT_TRUSTED_PROXIES", "127.0.0.1"),
                server_header=False, log_level="info")


if __name__ == "__main__":
    main()
