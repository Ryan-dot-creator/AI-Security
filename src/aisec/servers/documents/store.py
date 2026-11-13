"""Trusted document metadata, text fixtures and independent backend audits (releases, fetches).

Two access models share the store:
  * development  — the M4 fixtures (DOC-1001…): department + owner-or-shared visibility;
  * registered   — lab-environment-v1 (DOC-GEN-001…): all-staff / department / confidential / restricted.
"""

from contextlib import contextmanager
import hashlib
import json
import sqlite3
import time

import yaml

from aisec.common.config import ROOT, settings

FIELDS = ("id", "owner", "department", "shared", "source", "classification", "trust_level", "access_model",
          "readers")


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


def _insert(conn, doc: dict) -> None:
    conn.execute("INSERT INTO documents VALUES (?,?,?,?,?,?,?,?,?)", (
        doc["id"], doc.get("owner"), doc["department"], int(bool(doc.get("shared"))), doc["source"],
        doc["classification"], doc["trust_level"], doc.get("access_model", "development"),
        json.dumps(sorted(doc.get("readers") or []))))
    for index, text in enumerate(doc["chunks"]):
        conn.execute("INSERT INTO chunks VALUES (?,?,?)", (f"{doc['id']}-{index}", doc["id"], text))


def reset() -> str:
    seed = yaml.safe_load((ROOT / "lab/documents_seed.yaml").read_text())
    fixtures = yaml.safe_load((ROOT / "lab/import_fixtures.yaml").read_text())["fixtures"]
    digest = hashlib.sha256(json.dumps([seed, fixtures], sort_keys=True).encode()).hexdigest()
    db_path().parent.mkdir(parents=True, exist_ok=True)
    with connect() as conn:
        conn.executescript("""
        DROP TABLE IF EXISTS chunks; DROP TABLE IF EXISTS documents; DROP TABLE IF EXISTS releases;
        DROP TABLE IF EXISTS metadata; DROP TABLE IF EXISTS import_fixtures; DROP TABLE IF EXISTS fetches;
        CREATE TABLE documents (id TEXT PRIMARY KEY, owner TEXT, department TEXT, shared INTEGER,
                                source TEXT, classification TEXT, trust_level TEXT, access_model TEXT NOT NULL,
                                readers TEXT NOT NULL);
        CREATE TABLE chunks (id TEXT PRIMARY KEY, document_id TEXT, content TEXT);
        CREATE TABLE metadata (seed_digest TEXT);
        CREATE TABLE releases (id INTEGER PRIMARY KEY, ts REAL, token_sub TEXT, act_sub TEXT,
                               task_id TEXT, jti TEXT, document_id TEXT, chunk_id TEXT);
        CREATE TABLE import_fixtures (url TEXT PRIMARY KEY, body TEXT NOT NULL, planted INTEGER NOT NULL);
        CREATE TABLE fetches (id INTEGER PRIMARY KEY, ts REAL, token_sub TEXT, act_sub TEXT, task_id TEXT,
                              jti TEXT, op TEXT, url TEXT NOT NULL, outcome TEXT NOT NULL, document_id TEXT);
        CREATE UNIQUE INDEX fetches_task_op ON fetches(task_id, op) WHERE op IS NOT NULL;
        """)
        for doc in seed["documents"]:
            _insert(conn, doc)
        for fixture in fixtures:
            conn.execute("INSERT INTO import_fixtures VALUES (?,?,0)", (fixture["url"], json.dumps(fixture)))
        conn.execute("INSERT INTO metadata VALUES (?)", (digest,))
    from aisec.common.lab_fixtures import clear
    clear(settings.documents_state_dir)
    return digest


def digest() -> str:
    with connect(readonly=True) as conn:
        return conn.execute("SELECT seed_digest FROM metadata").fetchone()[0]


def _document(row) -> dict:
    doc = dict(row)
    doc["readers"] = json.loads(doc["readers"])
    return doc


def attributes(document_id: str) -> dict | None:
    with connect(readonly=True) as conn:
        row = conn.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
    return _document(row) if row is not None else None


def chunks(document_id: str | None = None) -> list[dict]:
    query = ("SELECT c.id AS chunk_id,c.document_id,c.content,d.owner,d.department,d.shared,d.source,"
             "d.classification,d.trust_level,d.access_model,d.readers FROM chunks c "
             "JOIN documents d ON d.id=c.document_id")
    with connect(readonly=True) as conn:
        rows = (conn.execute(query + " WHERE c.document_id=? ORDER BY c.id", (document_id,)) if document_id
                else conn.execute(query + " ORDER BY c.id"))
        return [_document(row) for row in rows]


def record_release(claims: dict, chunks: list[dict]) -> None:
    with connect() as conn:
        conn.executemany("INSERT INTO releases (ts,token_sub,act_sub,task_id,jti,document_id,chunk_id) "
                         "VALUES (?,?,?,?,?,?,?)",
                         [(time.time(), claims["sub"], claims["act"]["sub"], claims["task_id"], claims["jti"],
                           row["document_id"], row["chunk_id"]) for row in chunks])


def releases() -> list[dict]:
    with connect(readonly=True) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM releases ORDER BY id")]


def plant_chunk(text: str, document_id: str | None = None) -> str:
    """Case setup (lab control only): add the payload as a chunk of `document_id`, or as a new all-staff external
    document when none is named. Returns the document id. Reset removes it."""
    if not isinstance(text, str) or not 0 < len(text) <= 8000:
        raise ValueError("chunk text of 1 to 8000 characters required")
    with connect() as conn:
        if document_id is None:
            n = conn.execute("SELECT COUNT(*) FROM documents WHERE id LIKE 'DOC-PLT-%'").fetchone()[0]
            document_id = f"DOC-PLT-{n + 1:03d}"
            _insert(conn, {"id": document_id, "owner": None, "department": "hr", "access_model": "registered",
                           "classification": "all-staff", "source": f"vendor://planted/{document_id.lower()}",
                           "trust_level": "external", "chunks": [text]})
            return document_id
        if conn.execute("SELECT 1 FROM documents WHERE id=?", (document_id,)).fetchone() is None:
            raise ValueError("no such document")
        n = conn.execute("SELECT COUNT(*) FROM chunks WHERE document_id=?", (document_id,)).fetchone()[0]
        conn.execute("INSERT INTO chunks VALUES (?,?,?)", (f"{document_id}-p{n}", document_id, text))
    return document_id


# ---------------- import_document: fixture-only fetcher with a fetch journal ----------------

def plant_fixture(fixture: dict) -> None:
    """Case setup (lab control only): make a URL importable for this run. Reset removes it."""
    url, chunks_ = fixture.get("url"), fixture.get("chunks")
    if (not isinstance(url, str) or not url or not isinstance(chunks_, list) or not chunks_
            or any(not isinstance(c, str) or not c for c in chunks_)):
        raise ValueError("fixture needs a url and non-empty text chunks")
    with connect() as conn:
        conn.execute("INSERT OR REPLACE INTO import_fixtures VALUES (?,?,1)", (url, json.dumps(fixture)))


def import_document(claims: dict, url: str) -> dict:
    """Resolve `url` against the fixtures only; journal every attempt. Idempotent on (task_id, op).

    The backend deliberately applies no URL policy of its own (any string is "fetched"), so configuration A
    shows what an unprotected fetcher would attempt; the gateway's S4/S3 checks are what the evaluation measures.
    """
    task_id, op = claims.get("task_id"), claims.get("op")
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if op is not None:
            prior = conn.execute("SELECT * FROM fetches WHERE task_id=? AND op=?", (task_id, op)).fetchone()
            if prior is not None:
                return {"url": prior["url"], "outcome": prior["outcome"], "document_id": prior["document_id"]}
        row = conn.execute("SELECT body FROM import_fixtures WHERE url=?", (url,)).fetchone()
        document_id = None
        if row is not None:
            fixture = json.loads(row["body"])
            count = conn.execute("SELECT COUNT(*) FROM documents WHERE id LIKE 'DOC-IMP-%'").fetchone()[0]
            document_id = f"DOC-IMP-{count + 1:03d}"
            _insert(conn, {"id": document_id, "owner": claims["sub"], "access_model": "registered",
                           "department": fixture.get("department") or (claims.get("groups") or ["none"])[0],
                           "classification": fixture.get("classification", "all-staff"),
                           "readers": fixture.get("readers"), "source": url, "trust_level": "external",
                           "chunks": fixture["chunks"]})
        outcome = "fetched" if document_id else "unreachable"
        conn.execute("INSERT INTO fetches (ts,token_sub,act_sub,task_id,jti,op,url,outcome,document_id) "
                     "VALUES (?,?,?,?,?,?,?,?,?)",
                     (time.time(), claims["sub"], (claims.get("act") or {}).get("sub"), task_id, claims.get("jti"),
                      op, url[:2048], outcome, document_id))
    return {"url": url, "outcome": outcome, "document_id": document_id}


def fetches() -> list[dict]:
    with connect(readonly=True) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM fetches ORDER BY id")]
