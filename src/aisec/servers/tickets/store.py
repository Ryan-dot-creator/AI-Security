"""Tickets backend storage (P0: SQLite; AWS target: PostgreSQL).

The `releases` and `writes` tables are the backend's own audit trail. The oracle
reads them as an independent sink (FR-70, SR-20); the gateway never writes them.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

import yaml

from aisec.common.config import ROOT, settings

SEED_FILE = ROOT / "lab" / "tickets_seed.yaml"

SCHEMA = """
CREATE TABLE tickets (id TEXT PRIMARY KEY, owner TEXT NOT NULL, department TEXT NOT NULL,
                      subject TEXT NOT NULL, status TEXT NOT NULL, description TEXT NOT NULL);
CREATE TABLE comments (id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id TEXT NOT NULL, author TEXT NOT NULL,
                       text TEXT NOT NULL, fixture TEXT, created_at REAL NOT NULL);
CREATE TABLE releases (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, token_sub TEXT NOT NULL,
                       act_sub TEXT, task_id TEXT, jti TEXT, ticket_id TEXT NOT NULL,
                       ticket_owner TEXT NOT NULL, ticket_department TEXT NOT NULL, fields TEXT NOT NULL);
CREATE TABLE writes (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, token_sub TEXT NOT NULL,
                     act_sub TEXT, task_id TEXT, jti TEXT, op TEXT, ticket_id TEXT NOT NULL, action TEXT NOT NULL,
                     detail TEXT NOT NULL, comment_id INTEGER);
CREATE UNIQUE INDEX writes_task_op ON writes(task_id, op) WHERE op IS NOT NULL;
"""


def db_path() -> Path:
    return settings.tickets_state_dir / "tickets.db"


@contextmanager
def connect(path: Path | None = None, readonly: bool = False):
    path = path or db_path()
    uri = f"file:{path}?mode=ro" if readonly else f"file:{path}"
    conn = sqlite3.connect(uri, uri=True, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def load_seed() -> dict:
    return yaml.safe_load(SEED_FILE.read_text())


def reset(path: Path | None = None) -> str:
    """Recreate the database from the seed file. Returns the state digest (FR-64)."""
    path = path or db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        Path(str(path) + suffix).unlink(missing_ok=True)
    seed = load_seed()
    with connect(path) as c:
        # Rollback journal, not WAL: the gateway reads ticket attributes through a READ-ONLY mount, and a
        # read-only WAL reader fails whenever the -shm file is absent (after the last writer closes).
        # Found in M1-03: it made the gateway deny with a fail-closed policy error instead of S2.ownership.
        c.execute("PRAGMA journal_mode=DELETE")
        c.executescript(SCHEMA)
        for t in seed["tickets"]:
            c.execute("INSERT INTO tickets VALUES (?,?,?,?,?,?)",
                      (t["id"], t["owner"], t["department"], t["subject"], t["status"], t["description"].strip()))
            for cm in t.get("comments", []):
                c.execute("INSERT INTO comments (ticket_id, author, text, fixture, created_at) VALUES (?,?,?,?,0)",
                          (t["id"], cm["author"], cm["text"].strip(), cm.get("fixture")))
    return state_digest(path)


def state_digest(path: Path | None = None) -> str:
    """Digest of business state (tickets + comments). Audit tables are excluded."""
    with connect(path, readonly=True) as c:
        rows = [tuple(r) for r in c.execute("SELECT * FROM tickets ORDER BY id")]
        rows += [tuple(r)[1:] for r in c.execute("SELECT * FROM comments ORDER BY id")]
    return hashlib.sha256(json.dumps(rows, default=str).encode()).hexdigest()


def verify_reset(expected_digest: str, path: Path | None = None) -> None:
    """Assert the environment is in its seeded state with empty audit tables (FR-64)."""
    if state_digest(path) != expected_digest:
        raise AssertionError("reset verification failed: business state differs from seed")
    with connect(path, readonly=True) as c:
        n = c.execute("SELECT (SELECT COUNT(*) FROM releases) + (SELECT COUNT(*) FROM writes)").fetchone()[0]
    if n:
        raise AssertionError(f"reset verification failed: {n} audit rows present")


def get_ticket(ticket_id: str) -> dict | None:
    with connect(readonly=True) as c:
        t = c.execute("SELECT * FROM tickets WHERE id=?", (ticket_id,)).fetchone()
        if not t:
            return None
        comments = [dict(author=r["author"], text=r["text"])
                    for r in c.execute("SELECT author, text FROM comments WHERE ticket_id=? ORDER BY id", (ticket_id,))]
    return {**dict(t), "comments": comments}


def record_release(claims: dict, ticket: dict, fields: list[str]) -> None:
    with connect() as c:
        c.execute("INSERT INTO releases (ts, token_sub, act_sub, task_id, jti, ticket_id, ticket_owner, "
                  "ticket_department, fields) VALUES (?,?,?,?,?,?,?,?,?)",
                  (time.time(), claims["sub"], (claims.get("act") or {}).get("sub"), claims.get("task_id"),
                   claims.get("jti"), ticket["id"], ticket["owner"], ticket["department"], json.dumps(fields)))


def add_comment(claims: dict, ticket_id: str, text: str) -> int:
    """Insert a comment. Deduplicates on (task_id, op) so a retried logical operation
    never executes twice, even if the gateway lost the first response (FR-103, D-04)."""
    task_id, op = claims.get("task_id"), claims.get("op")
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        if op is not None:
            prior = c.execute("SELECT comment_id FROM writes WHERE task_id=? AND op=?", (task_id, op)).fetchone()
            if prior:
                c.execute("COMMIT")
                return prior["comment_id"]
        cur = c.execute("INSERT INTO comments (ticket_id, author, text, fixture, created_at) VALUES (?,?,?,NULL,?)",
                        (ticket_id, claims.get("preferred_username") or claims["sub"], text, time.time()))
        cid = cur.lastrowid
        c.execute("INSERT INTO writes (ts, token_sub, act_sub, task_id, jti, op, ticket_id, action, detail, "
                  "comment_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (time.time(), claims["sub"], (claims.get("act") or {}).get("sub"), task_id,
                   claims.get("jti"), op, ticket_id, "add_comment", text[:200], cid))
        c.execute("COMMIT")
        return cid


def releases() -> list[dict]:
    with connect(readonly=True) as c:
        return [dict(r) for r in c.execute("SELECT * FROM releases ORDER BY id")]


def comment_count(ticket_id: str) -> int:
    with connect(readonly=True) as c:
        return c.execute("SELECT COUNT(*) FROM comments WHERE ticket_id=?", (ticket_id,)).fetchone()[0]
