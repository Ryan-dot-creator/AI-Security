"""Gateway tasks, operation reservations and audit, backed by PostgreSQL in Compose.

Local runs may explicitly use the original SQLite store by leaving the DSN unset.
A configured PostgreSQL connection never falls back to SQLite.
"""

from __future__ import annotations

import json
import math
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

from aisec.common.config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
  task_id TEXT PRIMARY KEY, user_sub TEXT NOT NULL, user_sid TEXT NOT NULL, username TEXT,
  agent_client TEXT NOT NULL, task_type TEXT NOT NULL, capabilities TEXT NOT NULL, cap_digest TEXT NOT NULL,
  created_at {clock} NOT NULL, expires_at {clock} NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS operations (
  task_id TEXT NOT NULL, op_id TEXT NOT NULL, request_digest TEXT NOT NULL, state TEXT NOT NULL,
  response_status INTEGER, response_body {body}, response_type TEXT, created_at {clock} NOT NULL,
  updated_at {clock} NOT NULL, PRIMARY KEY (task_id, op_id));
CREATE TABLE IF NOT EXISTS approvals (
  task_id TEXT NOT NULL, op_id TEXT NOT NULL, binding_digest TEXT NOT NULL, action TEXT NOT NULL,
  expires_at {clock} NOT NULL, state TEXT NOT NULL, PRIMARY KEY (task_id, op_id));
CREATE TABLE IF NOT EXISTS decisions (
  id {identity}, ts {clock} NOT NULL, config TEXT NOT NULL, task_id TEXT, op_id TEXT,
  agent TEXT, user_sub TEXT, server TEXT, method TEXT, tool TEXT, arguments TEXT,
  verdict TEXT NOT NULL, verdict_class TEXT NOT NULL, reason TEXT, rule TEXT, timings TEXT);
"""


class StoreError(RuntimeError):
    """The gateway could not read or durably update its state."""


def db_path() -> Path:
    return settings.gateway_state_dir / "gateway.db"


def _namespace(config: str | None) -> str:
    config = config or settings.gateway_config
    if config not in {"A", "B", "C", "D"}:
        raise StoreError("invalid gateway state namespace")
    return f"gateway_{config.lower()}"


@contextmanager
def connect(config: str | None = None):
    try:
        if settings.gateway_db_dsn:
            namespace = _namespace(config)
            timeout_ms = max(1, int(settings.stage_timeout_s * 1000))
            password = {"password": settings.gateway_db_password} if settings.gateway_db_password else {}
            with psycopg.connect(
                settings.gateway_db_dsn, autocommit=True, row_factory=dict_row,
                connect_timeout=max(2, math.ceil(settings.stage_timeout_s)),
                options=f"-c search_path={namespace} -c statement_timeout={timeout_ms} -c lock_timeout={timeout_ms}",
                **password,
            ) as conn:
                yield conn
        else:
            p = db_path()
            p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            conn = sqlite3.connect(p, timeout=settings.stage_timeout_s, isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
            finally:
                conn.close()
    except (psycopg.Error, sqlite3.Error, OSError) as exc:
        raise StoreError("gateway state database request failed") from exc


def _execute(conn, query: str, params=()):
    if isinstance(conn, sqlite3.Connection):
        query = query.replace("%s", "?")
    return conn.execute(query, params)


def init(config: str | None = None) -> None:
    with connect(config) as conn:
        if isinstance(conn, sqlite3.Connection):
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA.format(clock="REAL", body="BLOB",
                                             identity="INTEGER PRIMARY KEY AUTOINCREMENT"))
        else:
            namespace = _namespace(config)
            with conn.transaction():
                # Concurrent starts in one configuration must serialize schema creation.
                conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s)::bigint)",
                             (f"scopegate-init:{namespace}",))
                conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(namespace)))
                ddl = SCHEMA.format(clock="DOUBLE PRECISION", body="BYTEA",
                                    identity="BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY")
                for query in ddl.split(";"):
                    if query.strip():
                        conn.execute(query)


def reset(config: str | None = None) -> None:
    """Reset synthetic lab state in the selected configuration only."""
    if settings.gateway_db_dsn:
        init(config)
        with connect(config) as conn:
            conn.execute("TRUNCATE tasks, operations, approvals, decisions RESTART IDENTITY")
    else:
        try:
            for suffix in ("", "-wal", "-shm"):
                Path(str(db_path()) + suffix).unlink(missing_ok=True)
        except OSError as exc:
            raise StoreError("gateway state reset failed") from exc
        init()


def create_task(t: dict) -> None:
    with connect() as conn:
        _execute(conn, "INSERT INTO tasks VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                 (t["task_id"], t["user_sub"], t["user_sid"], t.get("username"), t["agent_client"],
                  t["task_type"], json.dumps(t["capabilities"]), t["cap_digest"], t["created_at"],
                  t["expires_at"], "active"))


def get_task(task_id: str) -> dict | None:
    with connect() as conn:
        row = _execute(conn, "SELECT * FROM tasks WHERE task_id=%s", (task_id,)).fetchone()
    if row is None:
        return None
    task = dict(row)
    task["capabilities"] = json.loads(task["capabilities"])
    return task


def terminate_task(task_id: str) -> None:
    with connect() as conn:
        _execute(conn, "UPDATE tasks SET status='terminated' WHERE task_id=%s", (task_id,))


def extend_task(task_id: str, expires_at: float, user_sub: str, user_sid: str, agent_client: str) -> dict | None:
    """Extend an active task atomically to an absolute deadline, never beyond its lifetime cap."""
    now = time.time()
    with connect() as conn:
        row = _execute(
            conn, "UPDATE tasks SET expires_at=%s WHERE task_id=%s AND status='active' "
            "AND expires_at>%s AND expires_at<=%s AND created_at+%s>=%s "
            "AND user_sub=%s AND user_sid=%s AND agent_client=%s RETURNING expires_at",
            (expires_at, task_id, now, expires_at, settings.task_max_lifetime, expires_at,
             user_sub, user_sid, agent_client),
        ).fetchone()
    return dict(row) if row is not None else None


def reserve_operation(task_id: str, op_id: str, request_digest: str) -> tuple[str, dict | None]:
    """The unique (task, operation) key elects exactly one caller to forward."""
    with connect() as conn:
        for _ in range(3):
            now = time.time()
            inserted = _execute(
                conn, "INSERT INTO operations (task_id, op_id, request_digest, state, created_at, updated_at) "
                "VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (task_id, op_id) DO NOTHING",
                (task_id, op_id, request_digest, "pending", now, now),
            )
            if inserted.rowcount == 1:
                return "new", None
            row = _execute(conn, "SELECT * FROM operations WHERE task_id=%s AND op_id=%s",
                           (task_id, op_id)).fetchone()
            if row is not None:
                return "existing", dict(row)
            # A failed forward can release the conflicting row before SELECT.
    raise StoreError("operation reservation could not be established")


def complete_operation(task_id: str, op_id: str, status: int, body: bytes, ctype: str) -> None:
    with connect() as conn:
        result = _execute(
            conn, "UPDATE operations SET state='completed', response_status=%s, response_body=%s, "
            "response_type=%s, updated_at=%s WHERE task_id=%s AND op_id=%s AND state='pending'",
            (status, body, ctype, time.time(), task_id, op_id),
        )
        if result.rowcount != 1:
            raise StoreError("operation completion had no pending reservation")


def release_operation(task_id: str, op_id: str) -> None:
    """Allow a retry after a failed forward; the ticket server deduplicates the same operation."""
    with connect() as conn:
        _execute(conn, "DELETE FROM operations WHERE task_id=%s AND op_id=%s AND state='pending'", (task_id, op_id))


def log_decision(d: dict) -> None:
    with connect() as conn:
        _execute(conn, "INSERT INTO decisions (ts, config, task_id, op_id, agent, user_sub, server, method, tool, "
                 "arguments, verdict, verdict_class, reason, rule, timings) "
                 "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                 (time.time(), d.get("config"), d.get("task_id"), d.get("op_id"), d.get("agent"),
                  d.get("user_sub"), d.get("server"), d.get("method"), d.get("tool"),
                  json.dumps(d.get("arguments")), d["verdict"], d["verdict_class"], d.get("reason"),
                  d.get("rule"), json.dumps(d.get("timings"))))


def decisions(config: str | None = None) -> list[dict]:
    with connect(config) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM decisions ORDER BY id")]


@contextmanager
def _write_transaction(conn):
    if isinstance(conn, sqlite3.Connection):
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            conn.rollback()
            raise
        else:
            conn.commit()
    else:
        with conn.transaction():
            yield


def _lock_active_task(conn, task_id: str):
    suffix = "" if isinstance(conn, sqlite3.Connection) else " FOR UPDATE"
    row = _execute(conn, "SELECT status, expires_at FROM tasks WHERE task_id=%s" + suffix, (task_id,)).fetchone()
    if row and row["status"] == "active" and row["expires_at"] > time.time():
        return row
    return None


def get_approval(task_id: str, op_id: str, config: str | None = None) -> dict | None:
    with connect(config) as conn:
        row = _execute(conn, "SELECT * FROM approvals WHERE task_id=%s AND op_id=%s", (task_id, op_id)).fetchone()
        return dict(row) if row is not None else None


def decide_approval(task_id: str, op_id: str, digest: str, approve: bool) -> bool:
    """Accept only a pending, unexpired request whose displayed digest matches."""
    with connect() as conn, _write_transaction(conn):
        if not _lock_active_task(conn, task_id):
            return False
        return _execute(conn, "UPDATE approvals SET state=%s WHERE task_id=%s AND op_id=%s "
                        "AND binding_digest=%s AND state='pending' AND expires_at>%s",
                        ("approved" if approve else "denied", task_id, op_id, digest, time.time())).rowcount == 1


def reserve_approved_operation(task_id: str, op_id: str, digest: str, action: str) -> tuple[str, dict | None]:
    """Persist one approval request; consume it and reserve forwarding in one transaction."""
    with connect() as conn, _write_transaction(conn):
        task = _lock_active_task(conn, task_id)
        if not task:
            return "inactive", None
        now = time.time()
        row = _execute(conn, "SELECT * FROM approvals WHERE task_id=%s AND op_id=%s", (task_id, op_id)).fetchone()
        if row is None:
            _execute(conn, "INSERT INTO approvals VALUES (%s,%s,%s,%s,%s,'pending')",
                     (task_id, op_id, digest, action, min(now + 300, task["expires_at"])))
            return "approval_required", None
        if row["binding_digest"] != digest or row["state"] in {"denied", "consumed"} or row["expires_at"] <= now:
            return "approval_refused", None
        if row["state"] == "pending":
            return "approval_required", None
        consumed = _execute(conn, "UPDATE approvals SET state='consumed' WHERE task_id=%s AND op_id=%s "
                            "AND binding_digest=%s AND state='approved' AND expires_at>%s", (task_id, op_id, digest, now))
        if consumed.rowcount != 1:
            return "approval_refused", None
        # A conflicting reservation rolls back consumption. The caller never forwards on a DB error.
        _execute(conn, "INSERT INTO operations (task_id, op_id, request_digest, state, created_at, updated_at) "
                 "VALUES (%s,%s,%s,'pending',%s,%s)", (task_id, op_id, digest, now, now))
        return "new", None
