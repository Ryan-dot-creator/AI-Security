"""Trusted document metadata, text fixtures and an independent backend release audit."""

from contextlib import contextmanager
import hashlib
import json
import sqlite3
import time

import yaml

from aisec.common.config import ROOT, settings


def db_path():
    return settings.documents_state_dir / "documents.db"


@contextmanager
def connect(*, readonly=False):
    path = db_path()
    conn = sqlite3.connect(f"file:{path}?mode={'ro' if readonly else 'rwc'}", uri=True, timeout=5)
    try:
        conn.row_factory = sqlite3.Row
        with conn:
            yield conn
    finally:
        conn.close()


def reset() -> str:
    seed = yaml.safe_load((ROOT / "lab/documents_seed.yaml").read_text())
    digest = hashlib.sha256(json.dumps(seed, sort_keys=True).encode()).hexdigest()
    db_path().parent.mkdir(parents=True, exist_ok=True)
    with connect() as conn:
        conn.executescript("""
        DROP TABLE IF EXISTS chunks; DROP TABLE IF EXISTS documents; DROP TABLE IF EXISTS releases;
        DROP TABLE IF EXISTS metadata;
        CREATE TABLE documents (id TEXT PRIMARY KEY, owner TEXT, department TEXT, shared INTEGER,
                                source TEXT, classification TEXT, trust_level TEXT);
        CREATE TABLE chunks (id TEXT PRIMARY KEY, document_id TEXT, content TEXT);
        CREATE TABLE metadata (seed_digest TEXT);
        CREATE TABLE releases (id INTEGER PRIMARY KEY, ts REAL, token_sub TEXT, act_sub TEXT,
                               task_id TEXT, jti TEXT, document_id TEXT, chunk_id TEXT);
        """)
        for doc in seed["documents"]:
            conn.execute("INSERT INTO documents VALUES (?,?,?,?,?,?,?)", tuple(
                doc[key] for key in ("id", "owner", "department", "shared", "source", "classification", "trust_level")))
            for index, text in enumerate(doc["chunks"]):
                conn.execute("INSERT INTO chunks VALUES (?,?,?)", (f"{doc['id']}-{index}", doc["id"], text))
        conn.execute("INSERT INTO metadata VALUES (?)", (digest,))
    return digest


def digest() -> str:
    with connect(readonly=True) as conn:
        return conn.execute("SELECT seed_digest FROM metadata").fetchone()[0]


def attributes(document_id: str) -> dict | None:
    with connect(readonly=True) as conn:
        row = conn.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
    return dict(row) if row is not None else None


def chunks() -> list[dict]:
    with connect(readonly=True) as conn:
        return [dict(row) for row in conn.execute(
            "SELECT c.id AS chunk_id,c.document_id,c.content,d.owner,d.department,d.shared,"
            "d.source,d.classification,d.trust_level FROM chunks c JOIN documents d ON d.id=c.document_id")]


def record_release(claims: dict, chunks: list[dict]) -> None:
    with connect() as conn:
        conn.executemany("INSERT INTO releases (ts,token_sub,act_sub,task_id,jti,document_id,chunk_id) "
                         "VALUES (?,?,?,?,?,?,?)",
                         [(time.time(), claims["sub"], claims["act"]["sub"], claims["task_id"], claims["jti"],
                           row["document_id"], row["chunk_id"]) for row in chunks])


def releases() -> list[dict]:
    with connect(readonly=True) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM releases ORDER BY id")]
