"""Gateway state: tasks, logical operations (idempotency) and the decision log.

P0 uses SQLite; the AWS deployment uses PostgreSQL. State is persisted so a
gateway restart does not lose task context or operation state (FR-105).
"""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from aisec.common.config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
  task_id TEXT PRIMARY KEY, user_sub TEXT NOT NULL, user_sid TEXT NOT NULL, username TEXT,
  agent_client TEXT NOT NULL, task_type TEXT NOT NULL, capabilities TEXT NOT NULL, cap_digest TEXT NOT NULL,
  created_at REAL NOT NULL, expires_at REAL NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS operations (
  task_id TEXT NOT NULL, op_id TEXT NOT NULL, request_digest TEXT NOT NULL, state TEXT NOT NULL,
  response_status INTEGER, response_body BLOB, response_type TEXT, created_at REAL NOT NULL,
  updated_at REAL NOT NULL, PRIMARY KEY (task_id, op_id));
CREATE TABLE IF NOT EXISTS decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, config TEXT NOT NULL, task_id TEXT, op_id TEXT,
  agent TEXT, user_sub TEXT, server TEXT, method TEXT, tool TEXT, arguments TEXT,
  verdict TEXT NOT NULL, verdict_class TEXT NOT NULL, reason TEXT, rule TEXT, timings TEXT);
"""


def db_path() -> Path:
    return settings.gateway_state_dir / "gateway.db"


@contextmanager
def connect():
    p = db_path()
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    conn = sqlite3.connect(p, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init() -> None:
    with connect() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)


def reset() -> None:
    for suffix in ("", "-wal", "-shm"):
        Path(str(db_path()) + suffix).unlink(missing_ok=True)
    init()


# ---------------- tasks ----------------

def create_task(t: dict) -> None:
    with connect() as c:
        c.execute("INSERT INTO tasks VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                  (t["task_id"], t["user_sub"], t["user_sid"], t.get("username"), t["agent_client"],
                   t["task_type"], json.dumps(t["capabilities"]), t["cap_digest"], t["created_at"],
                   t["expires_at"], "active"))


def get_task(task_id: str) -> dict | None:
    with connect() as c:
        r = c.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["capabilities"] = json.loads(d["capabilities"])
    return d


def terminate_task(task_id: str) -> None:
    with connect() as c:
        c.execute("UPDATE tasks SET status='terminated' WHERE task_id=?", (task_id,))


# ---------------- logical operations (FR-103, D-04) ----------------

def reserve_operation(task_id: str, op_id: str, request_digest: str) -> tuple[str, dict | None]:
    """Atomically reserve (task_id, op_id).

    Returns ("new", None) when this caller owns the operation, or
    ("existing", row) when it was already reserved by an earlier attempt.
    """
    now = time.time()
    with connect() as c:
        try:
            c.execute("INSERT INTO operations (task_id, op_id, request_digest, state, created_at, updated_at) "
                      "VALUES (?,?,?,?,?,?)", (task_id, op_id, request_digest, "pending", now, now))
            return "new", None
        except sqlite3.IntegrityError:
            r = c.execute("SELECT * FROM operations WHERE task_id=? AND op_id=?", (task_id, op_id)).fetchone()
            return "existing", dict(r)


def complete_operation(task_id: str, op_id: str, status: int, body: bytes, ctype: str) -> None:
    with connect() as c:
        c.execute("UPDATE operations SET state='completed', response_status=?, response_body=?, response_type=?, "
                  "updated_at=? WHERE task_id=? AND op_id=?", (status, body, ctype, time.time(), task_id, op_id))


def release_operation(task_id: str, op_id: str) -> None:
    """Forwarding failed before a response arrived: allow a retry with the same op id.
    Exactly-once is preserved end to end because the backend also deduplicates on (task_id, op)."""
    with connect() as c:
        c.execute("DELETE FROM operations WHERE task_id=? AND op_id=? AND state='pending'", (task_id, op_id))


# ---------------- decision log (FR-39) ----------------

def log_decision(d: dict) -> None:
    with connect() as c:
        c.execute("INSERT INTO decisions (ts, config, task_id, op_id, agent, user_sub, server, method, tool, "
                  "arguments, verdict, verdict_class, reason, rule, timings) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (time.time(), d.get("config"), d.get("task_id"), d.get("op_id"), d.get("agent"),
                   d.get("user_sub"), d.get("server"), d.get("method"), d.get("tool"),
                   json.dumps(d.get("arguments")), d["verdict"], d["verdict_class"], d.get("reason"),
                   d.get("rule"), json.dumps(d.get("timings"))))


def decisions() -> list[dict]:
    with connect() as c:
        return [dict(r) for r in c.execute("SELECT * FROM decisions ORDER BY id")]
