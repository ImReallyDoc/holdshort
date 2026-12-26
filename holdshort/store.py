"""Shared SQLite store.

The proxy (launched by the agent app) and the dashboard (launched by you) are
separate processes, so they talk through one small database file that only
your user account can read (0600, inside a 0700 folder).

Every event is hash-chained to the one before it, so edits or deletions in the
middle of the audit log are detectable with `holdshort verify`.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import sys
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL NOT NULL,
    server    TEXT NOT NULL,
    kind      TEXT NOT NULL,      -- call | result | flag | list | info | warn | tamper | guard | snapshot
    tool      TEXT,
    decision  TEXT,
    risk      TEXT,
    detail    TEXT,               -- JSON
    prev_hash TEXT,
    hash      TEXT
);
CREATE TABLE IF NOT EXISTS approvals (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    server     TEXT NOT NULL,
    tool       TEXT NOT NULL,
    args       TEXT NOT NULL,     -- JSON, complete (secrets masked)
    reason     TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | denied | expired | cancelled
    decided_ts REAL,
    expires_ts REAL
);
CREATE TABLE IF NOT EXISTS tools (
    server      TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT,
    risk        TEXT NOT NULL,
    why         TEXT,
    action      TEXT NOT NULL,
    seen_ts     REAL NOT NULL,
    fingerprint TEXT,
    pinned_fp   TEXT,             -- the definition you trusted; differs => "changed"
    PRIMARY KEY (server, name)
);
CREATE TABLE IF NOT EXISTS grants (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    server     TEXT NOT NULL,
    tool       TEXT NOT NULL,
    args_match TEXT,              -- optional regex over the call's arguments (JSON)
    action     TEXT NOT NULL,     -- allow | deny
    expires_ts REAL,              -- NULL = until you remove it
    label      TEXT,
    created    REAL NOT NULL,
    uses       INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
-- Guard state is shared by every Holdshort proxy on this device, because agents read with one
-- MCP server and act with another.
CREATE TABLE IF NOT EXISTS guard_agent (
    key TEXT PRIMARY KEY, tainted_until REAL NOT NULL DEFAULT 0, taint_source TEXT, task TEXT,
    frozen TEXT, tools_server TEXT, tools_seen REAL, seen REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS guard_fp (
    scope TEXT NOT NULL, h INTEGER NOT NULL, label TEXT NOT NULL, ts REAL NOT NULL, PRIMARY KEY (scope, h)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS guard_blocks (key TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS destinations (
    value TEXT PRIMARY KEY, first_ts REAL NOT NULL, how TEXT
);
CREATE TABLE IF NOT EXISTS canaries (value TEXT PRIMARY KEY, label TEXT, planted TEXT, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS habits (
    head    TEXT NOT NULL,        -- the command: "git push"
    reason  TEXT NOT NULL,        -- the one reason it stops asking about
    seen    INTEGER NOT NULL,     -- how many times the owner had run it when they made it routine
    created REAL NOT NULL,
    PRIMARY KEY (head, reason)
);
CREATE TABLE IF NOT EXISTS remembered (
    server  TEXT NOT NULL,
    tool    TEXT NOT NULL,
    action  TEXT NOT NULL,        -- allow | deny
    ts      REAL NOT NULL,
    PRIMARY KEY (server, tool)
);
"""

MIGRATIONS = {
    "events": {"prev_hash": "TEXT", "hash": "TEXT"},
    "approvals": {"expires_ts": "REAL"},
    "tools": {"fingerprint": "TEXT", "pinned_fp": "TEXT"},
}


def stamp(ts: float, utc: bool = False) -> str:
    """A moment written out in full: date, time to the millisecond, and the time zone it is expressed in.
    2026-12-14 17:42:03.512 +0900   (or, with utc=True, 2026-12-14T08:42:03.512Z)"""
    ms = int(round((ts - int(ts)) * 1000))
    whole = int(ts) + (1 if ms == 1000 else 0)
    ms = 0 if ms == 1000 else ms
    if utc:
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(whole)) + f".{ms:03d}Z"
    local = time.localtime(whole)
    return time.strftime("%Y-%m-%d %H:%M:%S", local) + f".{ms:03d} " + time.strftime("%z", local)


def default_home() -> Path:
    """Where Holdshort keeps its data. An install from when it was called Belay keeps using its folder."""
    named = os.environ.get("HOLDSHORT_HOME") or os.environ.get("BELAY_HOME")
    if named:
        return Path(named).expanduser()
    new, old = Path.home() / ".holdshort", Path.home() / ".belay"
    return old if old.is_dir() and not new.exists() else new


def db_path(home: Path) -> Path:
    old = home / "belay.db"
    return old if old.exists() and not (home / "holdshort.db").exists() else home / "holdshort.db"


def _event_hash(prev: str, ts: float, server: str, kind: str, tool, decision, risk, detail: str) -> str:
    payload = json.dumps([prev, round(ts, 6), server, kind, tool, decision, risk, detail],
                         separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()


class StoreDamaged(Exception):
    """The file Holdshort keeps its records in can't be read as a database (a crash or a full disk mid-write, usually)."""

    def __init__(self, path: str, detail: str = ""):
        self.path, self.detail = str(path), detail
        super().__init__(f"Holdshort's records file is damaged ({path}). Run in your own terminal: holdshort doctor --repair")


def is_damage(e: BaseException) -> bool:
    text = str(e).lower()
    return isinstance(e, StoreDamaged) or (isinstance(e, sqlite3.DatabaseError) and not isinstance(e, sqlite3.OperationalError | sqlite3.IntegrityError)
                                           and ("not a database" in text or "malformed" in text or "disk image" in text))


def set_aside(path: Path | str) -> Path | None:
    """Move a damaged records file (and its two helper files) out of the way, keeping it. Returns where it went."""
    path = Path(path)
    if not path.exists():
        return None
    kept = path.with_name(path.name + ".damaged-" + time.strftime("%Y%m%d-%H%M%S"))
    n = 1
    while kept.exists():
        n += 1
        kept = path.with_name(path.name + ".damaged-" + time.strftime("%Y%m%d-%H%M%S") + f"-{n}")
    _move(path, kept)
    for suffix in ("-wal", "-shm"):
        side = Path(str(path) + suffix)
        if side.exists():
            _move(side, Path(str(kept) + suffix))
    return kept


def _move(src: Path, dst: Path) -> None:
    """os.replace, allowing for Windows: a file still open anywhere in this process (a connection nobody closed yet)
    can't be moved there, so collect stray connections and try again for a moment before giving up."""
    for attempt in range(6):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if os.name != "nt" or attempt == 5:
                raise
            import gc
            gc.collect()
            time.sleep(0.2 * (attempt + 1))


def _schema_stamp() -> int:
    """A number for this version's tables. Kept in the file, it lets a check skip setting the tables up again."""
    text = SCHEMA + json.dumps(MIGRATIONS, sort_keys=True)
    return int(hashlib.sha256(text.encode()).hexdigest()[:7], 16) or 1


class _Kept:
    """One connection used for the whole of a short run (one hook check), instead of a new one per question. Code that
    closes it after each use leaves it open; an unfinished write is undone, as a real close would do."""
    __slots__ = ("_c",)

    def __init__(self, con: sqlite3.Connection):
        self._c = con

    def __getattr__(self, name):
        return getattr(self._c, name)

    def close(self) -> None:
        if self._c.in_transaction:
            self._c.rollback()


class Store:
    def __init__(self, path: Path | str | None = None, keep_open: bool = False):
        """keep_open: use one connection for the life of this object (a single check); left False for anything that
        runs for long (the proxy, the dashboard). Each thread keeps its own: a connection can't be handed from the
        thread that judges an action to the one that waits for a person's answer about it."""
        self._kept = threading.local()
        self._keep = keep_open
        os.umask(0o077)  # anything we create is private to this user
        if path is None:
            home = default_home()
            home.mkdir(parents=True, exist_ok=True)
            path = db_path(home)
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        for p in (path.parent,):
            try:
                os.chmod(p, 0o700)
            except OSError:
                pass
        self.path = str(path)
        try:
            con = self._con()
            try:
                stamp = _schema_stamp()
                if con.execute("PRAGMA user_version").fetchone()[0] != stamp:
                    con.executescript(SCHEMA)
                    self._migrate(con)
                    con.execute(f"PRAGMA user_version={stamp}")
            finally:
                con.close()
        except sqlite3.DatabaseError as e:
            if is_damage(e):
                raise StoreDamaged(self.path, str(e)) from None
            raise
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(self.path + suffix, 0o600)
            except OSError:
                pass

    def _con(self) -> sqlite3.Connection:
        kept = getattr(self._kept, "con", None)
        if kept is not None:
            return kept
        con = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA busy_timeout=15000")
        except sqlite3.Error:
            con.close()             # a damaged file must not be left open: on Windows an open file can't be moved aside
            raise
        con.row_factory = sqlite3.Row
        if self._keep:
            self._kept.con = _Kept(con)
            return self._kept.con
        return con

    @staticmethod
    def _migrate(con: sqlite3.Connection) -> None:
        for table, cols in MIGRATIONS.items():
            have = {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}
            for col, typ in cols.items():
                if col not in have:
                    con.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")

    # ---- events (hash-chained) ---------------------------------------
    def log(self, server: str, kind: str, tool: str | None = None, decision: str | None = None,
            risk: str | None = None, detail: dict | None = None) -> int:
        ts = time.time()
        d = json.dumps(detail or {}, default=str, ensure_ascii=False, sort_keys=True)
        con = self._con()
        try:
            con.execute("BEGIN IMMEDIATE")  # serialize writers so the chain never forks
            row = con.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            prev = (row["hash"] if row and row["hash"] else "") or "genesis"
            h = _event_hash(prev, ts, server, kind, tool, decision, risk, d)
            cur = con.execute(
                "INSERT INTO events (ts, server, kind, tool, decision, risk, detail, prev_hash, hash) "
                "VALUES (?,?,?,?,?,?,?,?,?)", (ts, server, kind, tool, decision, risk, d, prev, h))
            con.execute("COMMIT")
            return cur.lastrowid
        except Exception:
            con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def events(self, limit: int = 200, after_id: int = 0, since_ts: float = 0) -> list[dict]:
        con = self._con()
        try:
            rows = con.execute("SELECT * FROM events WHERE id > ? AND ts >= ? ORDER BY id DESC LIMIT ?",
                               (after_id, since_ts, limit)).fetchall()
            return [dict(r) | {"detail": json.loads(r["detail"] or "{}")} for r in rows]
        finally:
            con.close()

    def daily(self, days: int = 14) -> list[dict]:
        """For each of the last `days` local days: how many actions ran, were held for a person, or were refused."""
        offset = -(time.altzone if time.localtime().tm_isdst > 0 else time.timezone)     # seconds east of UTC, now
        today = int((time.time() + offset) // 86400)
        con = self._con()
        try:
            rows = con.execute("SELECT CAST((ts + ?) / 86400 AS INTEGER) AS day, decision, COUNT(*) AS n FROM events "
                               "WHERE kind='call' AND ts >= ? AND decision IN ('allowed','asked','denied') GROUP BY day, decision",
                               (offset, (today - days + 1) * 86400 - offset)).fetchall()
        finally:
            con.close()
        out = {d: {"day": time.strftime("%Y-%m-%d", time.gmtime(d * 86400)), "ran": 0, "held": 0, "refused": 0}
               for d in range(today - days + 1, today + 1)}
        names = {"allowed": "ran", "asked": "held", "denied": "refused"}
        for r in rows:
            if r["day"] in out:
                out[r["day"]][names[r["decision"]]] = r["n"]
        return list(out.values())

    def raw_events(self, after_id: int = 0, limit: int = 500) -> list[dict]:
        """Events in write order with the exact stored detail text (needed to re-verify hashes elsewhere)."""
        con = self._con()
        try:
            return [dict(r) for r in con.execute("SELECT * FROM events WHERE id > ? ORDER BY id LIMIT ?", (after_id, limit))]
        finally:
            con.close()

    CLOCK_SLACK = 5.0     # seconds; several programs write to the log at once, so tiny reorderings are normal

    def verify(self) -> dict:
        """Recompute the hash chain. Returns {"ok", "checked", "first_id", "broken_at", "problem"}."""
        con = self._con()
        try:
            prev = None
            n = 0
            first = None
            last_ts, jumps = None, []
            for r in con.execute("SELECT * FROM events ORDER BY id"):
                if r["hash"] is None:      # rows written before hashing existed
                    continue
                if first is None:
                    first = r["id"]
                    prev = r["prev_hash"]  # chain may start after old rows were pruned
                if r["prev_hash"] != prev:
                    return {"ok": False, "checked": n, "first_id": first, "broken_at": r["id"],
                            "problem": "an event before this one was deleted or changed"}
                h = _event_hash(r["prev_hash"], r["ts"], r["server"], r["kind"], r["tool"], r["decision"],
                                r["risk"], r["detail"])
                if h != r["hash"]:
                    return {"ok": False, "checked": n, "first_id": first, "broken_at": r["id"],
                            "problem": "this event was edited after it was written"}
                prev = r["hash"]
                n += 1
                # Entries are written in order, so time should only move forward. A step back means the computer's
                # clock was changed (or was wrong and got corrected): times around it can't be taken at face value.
                if last_ts is not None and r["ts"] < last_ts - self.CLOCK_SLACK:
                    jumps.append({"id": r["id"], "back_seconds": round(last_ts - r["ts"], 1), "before": last_ts, "at": r["ts"]})
                last_ts = max(last_ts or r["ts"], r["ts"])
            return {"ok": True, "checked": n, "first_id": first, "broken_at": None, "problem": None, "clock_jumps": jumps}
        finally:
            con.close()

    def prune(self, days: float) -> int:
        if not days or days <= 0:
            return 0
        con = self._con()
        try:
            cutoff = time.time() - days * 86400
            n = con.execute("DELETE FROM events WHERE ts < ?", (cutoff,)).rowcount
            con.execute("DELETE FROM approvals WHERE ts < ? AND status != 'pending'", (cutoff,))
            return n
        finally:
            con.close()

    # ---- approvals ----------------------------------------------------
    def request_approval(self, server: str, tool: str, args: dict, reason: str, timeout: float = 120) -> int:
        now = time.time()
        con = self._con()
        try:
            cur = con.execute("INSERT INTO approvals (ts, server, tool, args, reason, expires_ts) VALUES (?,?,?,?,?,?)",
                              (now, server, tool, json.dumps(args, default=str, ensure_ascii=False), reason,
                               now + timeout))
            return cur.lastrowid
        finally:
            con.close()

    def approval_status(self, approval_id: int) -> str:
        con = self._con()
        try:
            row = con.execute("SELECT status FROM approvals WHERE id=?", (approval_id,)).fetchone()
            return row["status"] if row else "denied"
        finally:
            con.close()

    def decide(self, approval_id: int, decision: str) -> bool:
        """Approve/deny a pending, unexpired request. Returns False if it was too late."""
        if decision not in ("approved", "denied", "expired", "cancelled"):
            raise ValueError(decision)
        con = self._con()
        try:
            now = time.time()
            if decision == "approved":
                cur = con.execute("UPDATE approvals SET status=?, decided_ts=? WHERE id=? AND status='pending' "
                                  "AND (expires_ts IS NULL OR expires_ts > ?)", (decision, now, approval_id, now))
            else:
                cur = con.execute("UPDATE approvals SET status=?, decided_ts=? WHERE id=? AND status='pending'",
                                  (decision, now, approval_id))
            return cur.rowcount == 1
        finally:
            con.close()

    def get_approval(self, approval_id: int) -> dict | None:
        con = self._con()
        try:
            r = con.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            return dict(r) if r else None
        finally:
            con.close()

    def pending(self) -> list[dict]:
        con = self._con()
        try:
            now = time.time()
            con.execute("UPDATE approvals SET status='expired', decided_ts=? WHERE status='pending' "
                        "AND expires_ts IS NOT NULL AND expires_ts <= ?", (now, now))
            rows = con.execute("SELECT * FROM approvals WHERE status='pending' ORDER BY id").fetchall()
            return [dict(r) | {"args": json.loads(r["args"])} for r in rows]
        finally:
            con.close()

    # ---- habits: commands the owner has made routine (see shell.settle) ----
    def habits(self) -> list[dict]:
        con = self._con()
        try:
            return [dict(r) for r in con.execute("SELECT head, reason, seen, created FROM habits ORDER BY head, reason")]
        finally:
            con.close()

    def habit_set(self) -> set[tuple[str, str]]:
        return {(h["head"], h["reason"]) for h in self.habits()}

    def add_habit(self, head: str, reason: str, seen: int = 0) -> None:
        from .shell import learnable
        if not learnable(head, reason):
            raise ValueError(f"'{head}' can't be made routine")
        con = self._con()
        try:
            con.execute("INSERT OR REPLACE INTO habits (head, reason, seen, created) VALUES (?,?,?,?)",
                        (head, reason, int(seen), time.time()))
        finally:
            con.close()

    def drop_habit(self, head: str, reason: str) -> None:
        con = self._con()
        try:
            con.execute("DELETE FROM habits WHERE head=? AND reason=?", (head, reason))
        finally:
            con.close()

    def autopilot(self, on: bool | None = None) -> bool:
        """The owner's switch for "answer the routine questions for me" (a policy file can force it either way)."""
        if on is not None:
            self._set("autopilot", bool(on))
        return bool(self._get("autopilot"))

    def strict(self, on: bool | None = None) -> bool:
        """The owner's switch for strict mode: hold a program Holdshort has no rule for the first time it runs, and a file
        an agent runs the first time it is seen with its current contents."""
        if on is not None:
            self._set("strict", bool(on))
        return bool(self._get("strict"))

    # ---- remembered decisions (compatibility layer over grants) ---------
    def remember(self, server: str, tool: str, action: str) -> None:
        self.grant(server, tool, action)

    def forget(self, server: str, tool: str) -> None:
        con = self._con()
        try:
            con.execute("DELETE FROM grants WHERE server=? AND tool=?", (server, tool))
        finally:
            con.close()

    def remembered(self, server: str | None = None, tool: str | None = None):
        if server is not None and tool is not None:
            g = self.grant_for(server, tool, "{}")
            return g[0] if g else None
        return [{"server": g["server"], "tool": g["tool"], "action": g["action"], "ts": g["created"]}
                for g in self.grants() if not g["args_match"] and not g["expires_ts"]]

    # ---- grants: "always", "for the next hour", "when the arguments look like this" ----
    def grant(self, server: str, tool: str, action: str, minutes: float | None = None, args_match: str | None = None,
              label: str | None = None) -> int:
        if action not in ("allow", "deny"):
            raise ValueError(action)
        if args_match:
            import re
            re.compile(args_match)
        con = self._con()
        try:
            if not args_match and minutes is None:  # replaces an older plain "always" choice for this tool
                con.execute("DELETE FROM grants WHERE server=? AND tool=? AND args_match IS NULL AND expires_ts IS NULL",
                            (server, tool))
            return con.execute("INSERT INTO grants (server, tool, args_match, action, expires_ts, label, created) "
                               "VALUES (?,?,?,?,?,?,?)", (server, tool, args_match, action,
                                                          time.time() + minutes * 60 if minutes else None, label,
                                                          time.time())).lastrowid
        finally:
            con.close()

    def grant_for(self, server: str, tool: str, args_json: str) -> tuple[str, str] | None:
        """The saved choice that applies to this exact call, if any: (action, description). Deny wins."""
        import re
        con = self._con()
        try:
            now = time.time()
            rows = con.execute("SELECT * FROM grants WHERE server=? AND tool=? AND (expires_ts IS NULL OR expires_ts > ?) "
                               "ORDER BY action='deny' DESC, id DESC", (server, tool, now)).fetchall()
            for r in rows:
                if r["args_match"] and not re.search(r["args_match"], args_json):
                    continue
                con.execute("UPDATE grants SET uses=uses+1 WHERE id=?", (r["id"],))
                when = "" if not r["expires_ts"] else f" (until {time.strftime('%H:%M', time.localtime(r['expires_ts']))})"
                what = f"for calls like: {r['label']}" if r["label"] else "for this tool"
                return r["action"], f"your saved choice to {r['action']} {what}{when}"
            return None
        finally:
            con.close()

    def grants(self) -> list[dict]:
        con = self._con()
        try:
            return [dict(r) for r in con.execute("SELECT * FROM grants WHERE expires_ts IS NULL OR expires_ts > ? "
                                                 "ORDER BY server, tool", (time.time(),))]
        finally:
            con.close()

    def revoke_grant(self, grant_id: int) -> None:
        con = self._con()
        try:
            con.execute("DELETE FROM grants WHERE id=?", (grant_id,))
        finally:
            con.close()

    def recent_count(self, server: str, tool: str, seconds: float) -> int:
        """How many times this tool actually ran (allowed or approved) in the last `seconds`."""
        con = self._con()
        try:
            return con.execute("SELECT COUNT(*) FROM events WHERE server=? AND tool=? AND kind='call' "
                               "AND decision IN ('allowed','approved') AND ts > ?",
                               (server, tool, time.time() - seconds)).fetchone()[0]
        finally:
            con.close()

    def suggestions(self, days: float = 14, min_approvals: int = 3) -> list[dict]:
        """Spot questions you always answer 'yes' to, and propose a narrow automatic rule."""
        from .fatigue import suggest
        con = self._con()
        try:
            rows = con.execute("SELECT server, tool, args, status FROM approvals WHERE ts > ? AND status IN "
                               "('approved','denied')", (time.time() - days * 86400,)).fetchall()
        finally:
            con.close()
        have = {(g["server"], g["tool"], g["args_match"]) for g in self.grants()}
        return [sg for sg in suggest([dict(r) for r in rows], min_approvals)
                if (sg["server"], sg["tool"], sg["args_match"]) not in have]

    # ---- freeze (kill switch / circuit breaker) --------------------------
    def _get(self, key: str):
        con = self._con()
        try:
            r = con.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
            return json.loads(r["value"]) if r else None
        finally:
            con.close()

    def _set(self, key: str, value) -> None:
        con = self._con()
        try:
            con.execute("INSERT INTO state (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, json.dumps(value)))
        finally:
            con.close()

    def frozen(self) -> dict | None:
        return self._get("frozen")

    def freeze(self, reason: str, source: str) -> None:
        self._set("frozen", {"reason": reason, "source": source, "ts": time.time()})

    def unfreeze(self) -> None:
        con = self._con()
        try:
            con.execute("DELETE FROM state WHERE key='frozen'")
        finally:
            con.close()

    def control_version(self) -> int:
        return int(self._get("control_version") or 0)

    def set_control_version(self, v: int) -> None:
        self._set("control_version", int(v))

    # ---- guard: taint, declared task, circuit breaker (shared across proxies) ----
    def guard_state(self, key: str) -> dict:
        con = self._con()
        try:
            r = con.execute("SELECT * FROM guard_agent WHERE key=?", (key,)).fetchone()
        finally:
            con.close()
        d = dict(r) if r else {"key": key, "tainted_until": 0.0, "taint_source": None, "task": None, "frozen": None,
                               "tools_server": None, "tools_seen": None}
        d["task"] = json.loads(d["task"]) if d.get("task") else None
        return d

    def _guard_set(self, key: str, **fields) -> None:
        cols = list(fields)
        con = self._con()
        try:
            con.execute(f"INSERT INTO guard_agent (key, seen, {', '.join(cols)}) VALUES (?, ?, {', '.join('?' * len(cols))}) "
                        f"ON CONFLICT(key) DO UPDATE SET seen=excluded.seen, "
                        + ", ".join(f"{c}=excluded.{c}" for c in cols), (key, time.time(), *fields.values()))
        finally:
            con.close()

    def guard_taint(self, key: str, source: str, minutes: float) -> None:
        if minutes <= 0:
            return
        con = self._con()
        try:
            con.execute("INSERT INTO guard_agent (key, seen, tainted_until, taint_source) VALUES (?,?,?,?) "
                        "ON CONFLICT(key) DO UPDATE SET seen=excluded.seen, taint_source=excluded.taint_source, "
                        "tainted_until=max(tainted_until, excluded.tainted_until)",
                        (key, time.time(), time.time() + minutes * 60, source[:120]))
        finally:
            con.close()

    def guard_clear_taint(self, key: str | None = None) -> None:
        con = self._con()
        try:
            con.execute("UPDATE guard_agent SET tainted_until=0" + (" WHERE key=?" if key else ""), (key,) if key else ())
        finally:
            con.close()

    def guard_set_task(self, key: str, task: dict | None) -> None:
        self._guard_set(key, task=json.dumps(task) if task else None)

    def guard_freeze_agent(self, key: str, reason: str | None) -> None:
        self._guard_set(key, frozen=reason)

    def guard_stopped(self) -> list[dict]:
        """Agents the circuit breaker stopped."""
        con = self._con()
        try:
            return [dict(r) for r in con.execute("SELECT key, frozen, seen FROM guard_agent WHERE frozen IS NOT NULL")]
        finally:
            con.close()

    def guard_resume(self, key: str | None = None) -> None:
        con = self._con()
        try:
            con.execute("UPDATE guard_agent SET frozen=NULL" + (" WHERE key=?" if key else ""), (key,) if key else ())
            con.execute("DELETE FROM guard_blocks" + (" WHERE key=?" if key else ""), (key,) if key else ())
        finally:
            con.close()

    def guard_note_block(self, key: str, window: float = 120) -> int:
        now = time.time()
        con = self._con()
        try:
            con.execute("DELETE FROM guard_blocks WHERE ts < ?", (now - 3600,))
            con.execute("INSERT INTO guard_blocks (key, ts) VALUES (?,?)", (key, now))
            return con.execute("SELECT COUNT(*) FROM guard_blocks WHERE key=? AND ts > ?", (key, now - window)).fetchone()[0]
        finally:
            con.close()

    def guard_claim_tools(self, key: str, server: str, stale: float = 12 * 3600) -> bool:
        """Only one of an agent's servers offers Holdshort's own tools, so the agent doesn't see five copies."""
        now = time.time()
        con = self._con()
        try:
            con.execute("INSERT OR IGNORE INTO guard_agent (key, seen) VALUES (?,?)", (key, now))
            n = con.execute("UPDATE guard_agent SET tools_server=?, tools_seen=?, seen=? WHERE key=? AND "
                            "(tools_server IS NULL OR tools_server=? OR tools_seen < ?)",
                            (server, now, now, key, server, now - stale)).rowcount
            return n > 0
        finally:
            con.close()

    # ---- guard: fingerprints of what agents have read (hashes only, never the text) ----
    def guard_remember(self, scope: str, label: str, hashes: list[int], keep_hours: float = 24,
                       cap: int = 300_000) -> None:
        if not hashes:
            return
        now = time.time()
        con = self._con()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.executemany("INSERT OR IGNORE INTO guard_fp (scope, h, label, ts) VALUES (?,?,?,?)",
                            [(scope, h, label[:80], now) for h in hashes])
            if int(now * 1000) % 16 == 0:   # housekeeping now and then, not on every result
                con.execute("DELETE FROM guard_fp WHERE ts < ?", (now - keep_hours * 3600,))
                n = con.execute("SELECT COUNT(*) FROM guard_fp WHERE scope=?", (scope,)).fetchone()[0]
                if n > cap:  # forget the oldest
                    con.execute("DELETE FROM guard_fp WHERE scope=? AND ts <= (SELECT ts FROM guard_fp WHERE scope=? "
                                "ORDER BY ts LIMIT 1 OFFSET ?)", (scope, scope, n - cap))
                con.execute("DELETE FROM guard_agent WHERE seen < ? AND frozen IS NULL", (now - 7 * 86400,))
            con.execute("COMMIT")
        except sqlite3.Error:
            try:
                con.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            con.close()

    def guard_lookup(self, scope: str, hashes: list[int]) -> dict:
        found: dict = {}
        con = self._con()
        try:
            for i in range(0, len(hashes), 800):
                chunk = hashes[i:i + 800]
                for r in con.execute(f"SELECT h, label FROM guard_fp WHERE scope=? AND h IN ({','.join('?' * len(chunk))})",
                                     (scope, *chunk)):
                    found[r["h"]] = r["label"]
        finally:
            con.close()
        return found

    def guard_forget(self, scope: str | None = None) -> None:
        con = self._con()
        try:
            con.execute("DELETE FROM guard_fp" + (" WHERE scope=?" if scope else ""), (scope,) if scope else ())
        finally:
            con.close()

    # ---- destinations the agents have sent to (with a person's OK) -------
    def known_destination(self, value: str) -> bool:
        con = self._con()
        try:
            return con.execute("SELECT 1 FROM destinations WHERE value=?", (value,)).fetchone() is not None
        finally:
            con.close()

    def add_destinations(self, values, how: str) -> None:
        con = self._con()
        try:
            for v in values:
                con.execute("INSERT OR IGNORE INTO destinations (value, first_ts, how) VALUES (?,?,?)", (v, time.time(), how))
        finally:
            con.close()

    # ---- files that commands downloaded -----------------------------------
    FETCHED_DAYS = 7

    def fetched(self) -> dict:
        """{path: {"ts": when, "from": where}} for files a command saved from the internet and nobody has run yet."""
        got = self._get("fetched")
        cutoff = time.time() - self.FETCHED_DAYS * 86400
        return {k: v for k, v in got.items() if isinstance(v, dict) and v.get("ts", 0) > cutoff} if isinstance(got, dict) else {}

    def add_fetched(self, paths, source: str = "") -> None:
        if not paths:
            return
        got = self.fetched()
        for path in paths:
            got[str(path)] = {"ts": time.time(), "from": source}
        newest = sorted(got.items(), key=lambda kv: kv[1]["ts"])[-300:]
        self._set("fetched", dict(newest))

    def forget_fetched(self, paths) -> None:
        got = self.fetched()
        if any(str(path) in got for path in paths):
            self._set("fetched", {k: v for k, v in got.items() if k not in {str(path) for path in paths}})

    def cloned(self) -> dict:
        """{folder: repository} for repositories a command downloaded here."""
        got = self._get("cloned")
        return got if isinstance(got, dict) else {}

    def add_cloned(self, pairs) -> None:
        got = self.cloned()
        for folder, repo in pairs:
            got.pop(str(folder), None)
            got[str(folder)] = str(repo)
        self._set("cloned", dict(list(got.items())[-200:]))

    # ---- canaries --------------------------------------------------------
    def add_canaries(self, values: dict, planted: str) -> None:
        con = self._con()
        try:
            for label, v in values.items():
                con.execute("INSERT OR IGNORE INTO canaries (value, label, planted, ts) VALUES (?,?,?,?)",
                            (v, label, planted, time.time()))
        finally:
            con.close()

    def canaries(self) -> list[str]:
        con = self._con()
        try:
            return [r["value"] for r in con.execute("SELECT value FROM canaries")]
        finally:
            con.close()

    # ---- tool inventory + pinning ------------------------------------
    def upsert_tool(self, server: str, name: str, description: str, risk: str, why: str, action: str,
                    fingerprint: str | None = None) -> str:
        """Record a tool. Returns "new", "same" or "changed" versus the definition you trusted."""
        con = self._con()
        try:
            row = con.execute("SELECT pinned_fp FROM tools WHERE server=? AND name=?", (server, name)).fetchone()
            if row is None or row["pinned_fp"] is None:
                state = "new"
                pinned = fingerprint
            else:
                pinned = row["pinned_fp"]
                state = "same" if (fingerprint is None or fingerprint == pinned) else "changed"
            con.execute(
                "INSERT INTO tools (server, name, description, risk, why, action, seen_ts, fingerprint, pinned_fp) "
                "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(server, name) DO UPDATE SET description=excluded.description, "
                "risk=excluded.risk, why=excluded.why, action=excluded.action, seen_ts=excluded.seen_ts, "
                "fingerprint=excluded.fingerprint",
                (server, name, description, risk, why, action, time.time(), fingerprint, pinned))
            return state
        finally:
            con.close()

    def tool_changed(self, server: str, name: str) -> bool:
        con = self._con()
        try:
            r = con.execute("SELECT fingerprint, pinned_fp FROM tools WHERE server=? AND name=?",
                            (server, name)).fetchone()
            return bool(r and r["fingerprint"] and r["pinned_fp"] and r["fingerprint"] != r["pinned_fp"])
        finally:
            con.close()

    def trust_tool(self, server: str, name: str) -> bool:
        con = self._con()
        try:
            return con.execute("UPDATE tools SET pinned_fp=fingerprint WHERE server=? AND name=?",
                               (server, name)).rowcount == 1
        finally:
            con.close()

    def tools(self) -> list[dict]:
        con = self._con()
        try:
            rows = con.execute("SELECT * FROM tools ORDER BY server, "
                               "CASE risk WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, name").fetchall()
            return [dict(r) | {"changed": bool(r["fingerprint"] and r["pinned_fp"] and r["fingerprint"] != r["pinned_fp"])}
                    for r in rows]
        finally:
            con.close()


def warn(msg: str) -> None:
    print(f"holdshort: {msg}", file=sys.stderr, flush=True)
