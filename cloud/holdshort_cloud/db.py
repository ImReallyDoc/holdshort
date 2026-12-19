"""SQLite storage (WAL). Every query that touches customer data is scoped by org_id."""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, name TEXT,
  totp_secret TEXT, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS orgs (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, plan TEXT NOT NULL DEFAULT 'free', email_domain TEXT,
  stripe_customer TEXT, stripe_sub TEXT, sub_status TEXT, webhook_url TEXT, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS members (
  org_id INTEGER NOT NULL, user_id INTEGER NOT NULL, role TEXT NOT NULL, PRIMARY KEY (org_id, user_id));
CREATE TABLE IF NOT EXISTS invites (
  token_hash TEXT PRIMARY KEY, org_id INTEGER NOT NULL, email TEXT NOT NULL, role TEXT NOT NULL,
  expires REAL NOT NULL, created_by INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, org_id INTEGER, csrf TEXT NOT NULL,
  created REAL NOT NULL, expires REAL NOT NULL, mfa_pending INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS enroll_codes (
  code_hash TEXT PRIMARY KEY, org_id INTEGER NOT NULL, created_by INTEGER NOT NULL, expires REAL NOT NULL,
  used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL, name TEXT NOT NULL, hostname TEXT, os TEXT,
  token_hash TEXT UNIQUE NOT NULL, pubkey TEXT NOT NULL, enrolled REAL NOT NULL, last_seen REAL,
  version TEXT, inventory TEXT, revoked INTEGER NOT NULL DEFAULT 0, chain_ok INTEGER, chain_head TEXT);
CREATE TABLE IF NOT EXISTS policies (
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL, version INTEGER NOT NULL, toml TEXT NOT NULL,
  settings TEXT NOT NULL, created_by INTEGER, created REAL NOT NULL, UNIQUE(org_id, version));
CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL, device_id INTEGER NOT NULL, server TEXT, tool TEXT,
  args TEXT, reason TEXT, status TEXT NOT NULL DEFAULT 'pending', created REAL NOT NULL, expires REAL NOT NULL,
  decided_by INTEGER, decided_at REAL, grant_minutes INTEGER);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL, device_id INTEGER NOT NULL, ts REAL, server TEXT, kind TEXT,
  tool TEXT, decision TEXT, risk TEXT, detail TEXT, prev_hash TEXT, hash TEXT NOT NULL, UNIQUE(device_id, hash));
CREATE INDEX IF NOT EXISTS events_org_ts ON events(org_id, ts);
CREATE TABLE IF NOT EXISTS admin_log (
  id INTEGER PRIMARY KEY, org_id INTEGER, user_id INTEGER, ts REAL NOT NULL, action TEXT NOT NULL,
  detail TEXT, prev_hash TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS codes (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, purpose TEXT NOT NULL, code_hash TEXT NOT NULL,
  expires REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS recovery_codes (user_id INTEGER NOT NULL, code_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS known_locations (
  user_id INTEGER NOT NULL, network TEXT NOT NULL, first_ip TEXT, user_agent TEXT, first_seen REAL,
  PRIMARY KEY (user_id, network));
CREATE TABLE IF NOT EXISTS resets (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires REAL NOT NULL, ip TEXT);
CREATE TABLE IF NOT EXISTS pending_policies (
  id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL, settings TEXT NOT NULL, created_by INTEGER, created REAL NOT NULL,
  effective REAL NOT NULL, reasons TEXT, status TEXT NOT NULL DEFAULT 'waiting');
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY, ts REAL, channel TEXT, recipient TEXT, subject TEXT, body TEXT);
CREATE TABLE IF NOT EXISTS rate (key TEXT NOT NULL, ts REAL NOT NULL);
CREATE INDEX IF NOT EXISTS rate_key ON rate(key, ts);
"""


class DB:
    def __init__(self, path: Path):
        self.path = str(path)
        self.local = threading.local()
        con = self.con()
        con.executescript(SCHEMA)
        adds = {"approvals": {"grant_minutes": "INTEGER"},
                "users": {"email_verified": "INTEGER NOT NULL DEFAULT 0", "mfa_method": "TEXT", "phone": "TEXT"},
                "sessions": {"sudo_until": "REAL", "ip": "TEXT", "user_agent": "TEXT", "stage": "TEXT"},
                "orgs": {"loosen_delay_hours": "REAL NOT NULL DEFAULT 24", "frozen": "INTEGER NOT NULL DEFAULT 0",
                         "frozen_reason": "TEXT", "control_version": "INTEGER NOT NULL DEFAULT 0"},
                "devices": {"frozen": "INTEGER NOT NULL DEFAULT 0", "frozen_reason": "TEXT",
                            "clear_local_version": "INTEGER NOT NULL DEFAULT 0"}}
        for table, cols in adds.items():
            have = {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}
            for col, typ in cols.items():
                if col not in have:
                    con.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")

    def con(self) -> sqlite3.Connection:
        c = getattr(self.local, "c", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=15, isolation_level=None, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA busy_timeout=15000")
            self.local.c = c
        return c

    def one(self, sql: str, *args):
        r = self.con().execute(sql, args).fetchone()
        return dict(r) if r else None

    def all(self, sql: str, *args) -> list[dict]:
        return [dict(r) for r in self.con().execute(sql, args).fetchall()]

    def run(self, sql: str, *args) -> int:
        """Execute and return the number of rows changed (0 means nothing matched)."""
        return self.con().execute(sql, args).rowcount

    def insert(self, sql: str, *args) -> int:
        """Execute an INSERT and return the new row's id."""
        return self.con().execute(sql, args).lastrowid
