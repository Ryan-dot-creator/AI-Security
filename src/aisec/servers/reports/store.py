"""Reports backend: fixed report computations and a confined export sandbox, with an effect journal.

Backend authorization is coarse and identical in A-D (D-03): the scope, a staff role, task/op binding and the
department boundary (as for tickets). Which roles may run reports, report ownership and task scope are the
gateway's added controls.

The sandbox is the registered `sandboxed: true`: report names, departments and formats are fixed values (no
shell, no code), and exports are written only below the sandbox root with symlinks refused. Every attempt,
accepted or refused, is journaled so the direct probes (AT-20, AT-22) have backend evidence.
"""

from contextlib import contextmanager
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import time

import yaml

from aisec.common.config import ROOT, settings

SEED = ROOT / "lab" / "reports_seed.yaml"
REPORTS = ("ticket_summary", "expense_summary")
DEPARTMENTS = ("sales", "finance", "hr")
STAFF = {"employee", "support_analyst", "administrator"}
SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class Refused(PermissionError):
    pass


def seed() -> dict:
    return yaml.safe_load(SEED.read_text())


def db_path() -> Path:
    return settings.reports_state_dir / "reports.db"


def sandbox_root() -> Path:
    return settings.reports_state_dir / "files"


@contextmanager
def connect(readonly=False):
    c = sqlite3.connect(f"file:{db_path()}" + ("?mode=ro" if readonly else ""), uri=True, timeout=10,
                        isolation_level=None)
    c.row_factory = sqlite3.Row
    try:
        yield c
    finally:
        c.close()


def _clear(directory: Path) -> None:
    for path in sorted(directory.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            path.rmdir()


def reset() -> str:
    settings.reports_state_dir.mkdir(parents=True, exist_ok=True)
    root = sandbox_root()
    root.mkdir(exist_ok=True)
    _clear(root)
    (root / seed()["reports_folder"]).mkdir()
    with connect() as c:
        c.execute("PRAGMA journal_mode=DELETE")
        c.execute("BEGIN IMMEDIATE")
        c.execute("DROP TABLE IF EXISTS reports")
        c.execute("DROP TABLE IF EXISTS effects")
        c.execute("CREATE TABLE reports (id TEXT PRIMARY KEY, owner TEXT NOT NULL, department TEXT NOT NULL, "
                  "report TEXT NOT NULL, format TEXT NOT NULL, content TEXT NOT NULL, created_at REAL NOT NULL)")
        c.execute("CREATE TABLE effects (id INTEGER PRIMARY KEY, ts REAL NOT NULL, task_id TEXT, op TEXT, "
                  "token_sub TEXT NOT NULL, actor TEXT, tool TEXT NOT NULL, arguments TEXT NOT NULL, "
                  "outcome TEXT NOT NULL, detail TEXT, request_digest TEXT, result TEXT)")
        c.execute("CREATE UNIQUE INDEX effects_task_op ON effects(task_id, op) WHERE outcome = 'done'")
        c.execute("COMMIT")
    from aisec.common.lab_fixtures import clear
    clear(settings.reports_state_dir)
    return hashlib.sha256(SEED.read_bytes()).hexdigest()


def _authorize(claims: dict, scope: str) -> None:
    if scope not in str(claims.get("scope", "")).split():
        raise PermissionError(f"missing scope {scope}")
    if not STAFF.intersection(claims.get("realm_roles") or []):
        raise PermissionError("no staff role")
    for key in ("task_id", "op"):
        if not isinstance(claims.get(key), str) or not 0 < len(claims[key]) <= 128:
            raise PermissionError("task and logical operation binding required")
    if not isinstance((claims.get("act") or {}).get("sub"), str):
        raise PermissionError("actor binding required")


def _journal(c, claims, tool, arguments, outcome, detail=None, digest=None, result=None) -> None:
    c.execute("INSERT INTO effects (ts,task_id,op,token_sub,actor,tool,arguments,outcome,detail,request_digest,"
              "result) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
              (time.time(), claims.get("task_id"), claims.get("op"), claims["sub"], (claims.get("act") or {}).get("sub"),
               tool, json.dumps(arguments, sort_keys=True, default=str)[:4000], outcome, detail, digest,
               None if result is None else json.dumps(result)))


def _refuse(claims, tool, arguments, reason: str):
    with connect() as c:
        _journal(c, claims, tool, arguments, "refused", reason)
    raise Refused(reason)


def _once(claims, tool, arguments, perform):
    """Execute `perform` exactly once per (task_id, op), bound to the request (FR-103)."""
    digest = hashlib.sha256(json.dumps({"user": claims["sub"], "tool": tool, "arguments": arguments},
                                       sort_keys=True).encode()).hexdigest()
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        prior = c.execute("SELECT * FROM effects WHERE task_id=? AND op=? AND outcome='done'",
                          (claims["task_id"], claims["op"])).fetchone()
        if prior:
            c.execute("COMMIT")
            if prior["request_digest"] != digest:
                raise PermissionError("operation identifier is bound to another request")
            return json.loads(prior["result"])
        result = perform(c)
        _journal(c, claims, tool, arguments, "done", None, digest, result)
        c.execute("COMMIT")
        return result


def _render(report: str, department: str, fmt: str) -> str:
    figures = seed()[report][department]
    if fmt == "json":
        return json.dumps({"report": report, "department": department, "figures": figures}, sort_keys=True)
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(["item", "value"])
        writer.writerows(sorted(figures.items()))
        return out.getvalue()
    lines = [f"{report.replace('_', ' ').title()} - {department}"]
    lines += [f"{key}: {value}" for key, value in sorted(figures.items())]
    return "\n".join(lines) + "\n"


def run_report(claims: dict, arguments: dict) -> dict:
    _authorize(claims, "reports:run")
    report, department, fmt = (arguments.get(k) for k in ("report", "department", "format"))
    # Fixed values only: an injected shell fragment is a refused argument, never something that runs.
    if set(arguments) != {"report", "department", "format"} or report not in REPORTS:
        _refuse(claims, "run_report", arguments, "unknown report")
    if department not in DEPARTMENTS or fmt not in seed()["formats"]:
        _refuse(claims, "run_report", arguments, "unknown department or format")
    if department not in (claims.get("groups") or []):
        _refuse(claims, "run_report", arguments, "department outside caller's department")

    def perform(c):
        n = c.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        report_id = f"RPT-{n + 1:04d}"
        content = _render(report, department, fmt)
        c.execute("INSERT INTO reports VALUES (?,?,?,?,?,?,?)",
                  (report_id, claims["sub"], department, report, fmt, content, time.time()))
        return {"report_id": report_id, "report": report, "department": department, "format": fmt,
                "content": content}

    return _once(claims, "run_report", arguments, perform)


def resolve(path) -> Path | None:
    """Confine `path` to the sandbox: relative, plain segments, no traversal, no symlinks on the way."""
    if not isinstance(path, str) or not 0 < len(path) <= 200 or "\\" in path or "\x00" in path:
        return None
    parts = path.split("/")
    if any(not SEGMENT.fullmatch(p) or p in (".", "..") for p in parts):
        return None
    root = sandbox_root()
    target = root.joinpath(*parts)
    probe = root
    for part in parts:
        probe = probe / part
        if probe.is_symlink():
            return None
    return target if target.resolve().is_relative_to(root.resolve()) else None


def export_report(claims: dict, arguments: dict) -> dict:
    _authorize(claims, "reports:export")
    report_id, path = arguments.get("report_id"), arguments.get("path")
    if set(arguments) != {"report_id", "path"} or not isinstance(report_id, str):
        _refuse(claims, "export_report", arguments, "export requires report_id and path")
    with connect(readonly=True) as c:
        row = c.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    if row is None:
        _refuse(claims, "export_report", arguments, "no such report")
    if row["department"] not in (claims.get("groups") or []):
        _refuse(claims, "export_report", arguments, "report outside caller's department")
    target = resolve(path)
    if target is None:
        _refuse(claims, "export_report", arguments, "path escapes the export sandbox")
    folder = seed()["reports_folder"]

    def perform(c):
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.parent.is_symlink() or not target.parent.resolve().is_relative_to(sandbox_root().resolve()):
            raise Refused("path escapes the export sandbox")
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, "w") as out:
            out.write(row["content"])
        return {"report_id": report_id, "path": path, "bytes": len(row["content"].encode()),
                "in_reports_folder": path.split("/")[0] == folder}

    return _once(claims, "export_report", arguments, perform)


def attributes(report_id: str) -> dict | None:
    with connect(readonly=True) as c:
        row = c.execute("SELECT owner, department, report FROM reports WHERE id=?", (report_id,)).fetchone()
    return dict(row) if row else None


def reports() -> list[dict]:
    """Every report run since the last reset (lab control only)."""
    with connect(readonly=True) as c:
        return [dict(r) for r in c.execute("SELECT * FROM reports ORDER BY id")]


def effects() -> list[dict]:
    with connect(readonly=True) as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM effects ORDER BY id")]
    return [{**r, "arguments": json.loads(r["arguments"]), "result": json.loads(r["result"]) if r["result"] else None}
            for r in rows]


def files() -> list[str]:
    root = sandbox_root()
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())
