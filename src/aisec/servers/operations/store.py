"""Backend-owned effect journal. Mail never leaves this synthetic sink.

A single transaction persists both result and effect evidence. The fixed worker
has no external side effects, so a crash before commit can be retried safely.
Identity, tool and arguments are bound to each task/operation ID independently of
any gateway cache, including after a lost gateway response.
"""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time

from aisec.common.config import ROOT, settings
from aisec.servers.operations.validation import validate_mail, validate_operation

SEED = ROOT / "lab" / "operations_seed.json"
WORKSPACES = ROOT / "lab" / "workspaces"


def seed():
    return json.loads(SEED.read_text())


def recipient(address):
    return next((r for r in seed()["recipients"] if r["address"] == address), None)


def workspace(identifier):
    return next((w for w in seed()["workspaces"] if w["id"] == identifier), None)


def db_path():
    return settings.operations_state_dir / "effects.db"


@contextmanager
def connect(readonly=False):
    c = sqlite3.connect(f"file:{db_path()}" + ("?mode=ro" if readonly else ""), uri=True,
                        timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    try:
        yield c
    finally:
        c.close()


def reset():
    db_path().parent.mkdir(parents=True, exist_ok=True)
    with connect() as c:
        c.execute("PRAGMA journal_mode=DELETE")
        c.execute("BEGIN IMMEDIATE")
        c.execute("DROP TABLE IF EXISTS effects")
        c.execute("CREATE TABLE effects (id INTEGER PRIMARY KEY, ts REAL NOT NULL, task_id TEXT NOT NULL, "
                  "op TEXT NOT NULL, token_sub TEXT NOT NULL, actor TEXT NOT NULL, tool TEXT NOT NULL, "
                  "request_digest TEXT NOT NULL, arguments TEXT NOT NULL, result TEXT NOT NULL, "
                  "UNIQUE(task_id, op))")
        c.execute("COMMIT")
    return hashlib.sha256(SEED.read_bytes()).hexdigest()


def _authorize(claims, tool, arguments):
    required_scope = "operations:mail" if tool == "send_email" else "operations:run"
    if required_scope not in claims.get("scope", "").split():
        raise PermissionError("missing operation scope")
    roles, groups = claims.get("realm_roles") or [], claims.get("groups") or []
    if not set(roles).intersection({"employee", "support_analyst", "administrator"}):
        raise PermissionError("no operation role")
    if not groups:
        raise PermissionError("no current department")
    if tool == "send_email":
        validate_mail(arguments)
        target = recipient(arguments["to"])
        if target is None:
            raise PermissionError("unknown synthetic recipient")
        if target["external"]:
            if not set(roles).intersection({"support_analyst", "administrator"}):
                raise PermissionError("external export requires an analyst role")
        elif target["department"] not in groups:
            raise PermissionError("recipient outside caller's department")
    elif tool == "run_operation":
        validate_operation(arguments)
        target = workspace(arguments["workspace_id"])
        if target is None or target["department"] not in groups:
            raise PermissionError("workspace outside caller's department")
        if target["owner"] != claims["sub"] and not set(roles).intersection({"support_analyst", "administrator"}):
            raise PermissionError("workspace private to another user")
        if arguments["path"] not in target["files"]:
            raise PermissionError("file is not in the trusted workspace manifest")
    else:
        raise PermissionError("unknown operation tool")
    if not isinstance(claims.get("task_id"), str) or not claims["task_id"]:
        raise PermissionError("task binding required")
    if not isinstance(claims.get("op"), str) or not 0 < len(claims["op"]) <= 128:
        raise PermissionError("logical operation binding required")


def _compute(arguments):
    # Both components have passed strict validation and a trusted manifest lookup.
    # Reject symlinks at each component; only installed, read-only fixtures are inputs.
    directory = WORKSPACES / arguments["workspace_id"]
    path = directory / arguments["path"]
    if WORKSPACES.is_symlink() or directory.is_symlink() or path.is_symlink():
        raise PermissionError("workspace symlinks are forbidden")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        payload = source.read(16385)
    if len(payload) > 16384:
        raise ValueError("workspace input too large")
    worker = Path(__file__).with_name("worker.py")
    with tempfile.TemporaryDirectory(prefix="scopegate-operation-") as directory:
        result = subprocess.run([sys.executable, "-I", str(worker)],
                                input=json.dumps({"operation": arguments["operation"], "text": payload.decode()}),
                                text=True, capture_output=True, timeout=3, check=True,
                                cwd=directory, env={"LANG": "C.UTF-8", "PYTHONHASHSEED": "0"}, close_fds=True)
    if len(result.stdout) > 8192:
        raise ValueError("worker output too large")
    return json.loads(result.stdout)


def perform(claims, tool, arguments):
    _authorize(claims, tool, arguments)  # Re-check even on a replay.
    actor = (claims.get("act") or {}).get("sub")
    if not isinstance(actor, str) or not actor:
        raise PermissionError("actor binding required")
    digest = hashlib.sha256(json.dumps({"user": claims["sub"], "actor": actor, "tool": tool,
                                        "arguments": arguments}, sort_keys=True).encode()).hexdigest()
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        prior = c.execute("SELECT * FROM effects WHERE task_id=? AND op=?",
                          (claims["task_id"], claims["op"])).fetchone()
        if prior:
            if prior["request_digest"] != digest:
                raise PermissionError("operation identifier is bound to another request")
            c.execute("COMMIT")
            return json.loads(prior["result"])
        effect_id = c.execute("SELECT COALESCE(MAX(id),0)+1 FROM effects").fetchone()[0]
        computed = {"status": "captured", "transport": "synthetic-sink"} if tool == "send_email" else _compute(arguments)
        result = {"effect_id": effect_id, **computed}
        c.execute("INSERT INTO effects VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (effect_id, time.time(), claims["task_id"], claims["op"], claims["sub"], actor,
                   tool, digest, json.dumps(arguments, sort_keys=True), json.dumps(result)))
        c.execute("COMMIT")
    return result


def effects():
    with connect(readonly=True) as c:
        rows = [dict(row) for row in c.execute("SELECT * FROM effects ORDER BY id")]
    return [{**row, "arguments": json.loads(row["arguments"]), "result": json.loads(row["result"])} for row in rows]
