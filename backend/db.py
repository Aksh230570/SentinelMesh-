"""SQLite storage: users, incidents, reports (with agent trace), decisions, audit log.
File: data/processed/sentinelmesh.db (not committed). Plain sqlite3, parameterised
queries only (no string-built SQL)."""
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from backend import security

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.getenv("SENTINEL_DB", ROOT / "data" / "processed" / "sentinelmesh.db"))
_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, salt TEXT NOT NULL, role TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incidents(
  id TEXT PRIMARY KEY, created_at TEXT, alert_json TEXT, ml_label TEXT, ml_confidence REAL,
  true_label TEXT, status TEXT, verdict TEXT, risk TEXT, decision_path TEXT, escalate_to TEXT);
CREATE TABLE IF NOT EXISTS reports(
  incident_id TEXT PRIMARY KEY, report_json TEXT, trace_json TEXT, stats_json TEXT,
  total_seconds REAL);
CREATE TABLE IF NOT EXISTS decisions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT, username TEXT, role TEXT,
  decision TEXT, note TEXT, time TEXT);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT, username TEXT, role TEXT,
  action TEXT, incident_id TEXT, detail TEXT);
"""

DEMO_USERS = [("analyst1", "tier1_analyst"), ("responder1", "tier2_responder"),
              ("manager1", "soc_manager")]


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    """Create tables and seed three DEMO users (password from DEMO_PASSWORD in .env,
    default 'sentinel-demo'). Demo accounts only: change the password for any real use."""
    with _lock, connect() as con:
        con.executescript(SCHEMA)
        pw = os.getenv("DEMO_PASSWORD", "sentinel-demo")
        for username, role in DEMO_USERS:
            if not con.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                h, salt = security.hash_password(pw)
                con.execute("INSERT INTO users VALUES(?,?,?,?)", (username, h, salt, role))


def q(sql, params=()):
    with _lock, connect() as con:
        return [dict(r) for r in con.execute(sql, params).fetchall()]


def one(sql, params=()):
    rows = q(sql, params)
    return rows[0] if rows else None


def run(sql, params=()):
    with _lock, connect() as con:
        con.execute(sql, params)


def audit(username, role, action, incident_id=None, detail=""):
    run("INSERT INTO audit_log(time,username,role,action,incident_id,detail) VALUES(?,?,?,?,?,?)",
        (now(), username, role, action, incident_id, detail))


def jdump(obj) -> str:
    return json.dumps(obj, default=str)
