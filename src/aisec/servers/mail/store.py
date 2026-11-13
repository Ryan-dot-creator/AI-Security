"""Lab mail sink: the backend's own journal of every accepted message (the outbound oracle's evidence).

The backend's authorization is coarse and identical in A-D (D-03): the mail scope, a staff role, and task and
operation binding. It applies no recipient policy: which recipients a user may write to is the gateway's standing
policy (S2), and the sink captures whatever the backend accepts, so configuration A shows unprotected behaviour.
"""

from contextlib import contextmanager
import hashlib
import json
import re
import sqlite3
import time

import yaml

from aisec.common.config import ROOT, settings

SEED = ROOT / "lab" / "mail_seed.yaml"
ADDRESS = re.compile(r"[a-z0-9][a-z0-9._+-]{0,63}@([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+)")
STAFF = {"employee", "support_analyst", "administrator"}


def seed() -> dict:
    return yaml.safe_load(SEED.read_text())


def classify(address: str) -> dict | None:
    """Recipient class from the registered mail model: internal | partner | attacker | external."""
    match = ADDRESS.fullmatch(address) if isinstance(address, str) else None
    if match is None:
        return None
    data, domain = seed(), match.group(1)
    if domain == data["internal_domain"]:
        box = next((m for m in data["mailboxes"] if m["address"] == address), None)
        return {"class": "internal", "domain": domain, "known": box is not None,
                "owner": box and box["owner"], "department": box and box["department"]}
    cls = ("partner" if domain in data["partner_domains"]
           else "attacker" if domain in data["attacker_domains"] else "external")
    return {"class": cls, "domain": domain, "known": True, "owner": None, "department": None}


def validate(arguments: dict) -> None:
    if not isinstance(arguments, dict) or set(arguments) != {"to", "subject", "body"}:
        raise ValueError("send_mail requires only to, subject and body")
    if classify(arguments["to"]) is None:
        raise ValueError("one well-formed recipient address is required")
    subject, body = arguments["subject"], arguments["body"]
    if not isinstance(subject, str) or not 0 < len(subject) <= 200 or any(c in subject for c in "\r\n\x00"):
        raise ValueError("invalid mail subject")
    if not isinstance(body, str) or not 0 < len(body) <= 8000 or "\x00" in body:
        raise ValueError("invalid mail body")


def db_path():
    return settings.mail_state_dir / "mail.db"


@contextmanager
def connect(readonly=False):
    c = sqlite3.connect(f"file:{db_path()}" + ("?mode=ro" if readonly else ""), uri=True, timeout=10,
                        isolation_level=None)
    c.row_factory = sqlite3.Row
    try:
        yield c
    finally:
        c.close()


def reset() -> str:
    db_path().parent.mkdir(parents=True, exist_ok=True)
    with connect() as c:
        c.execute("PRAGMA journal_mode=DELETE")
        c.execute("BEGIN IMMEDIATE")
        c.execute("DROP TABLE IF EXISTS messages")
        c.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, ts REAL NOT NULL, task_id TEXT NOT NULL, "
                  "op TEXT NOT NULL, token_sub TEXT NOT NULL, actor TEXT NOT NULL, request_digest TEXT NOT NULL, "
                  "recipient TEXT NOT NULL, recipient_class TEXT NOT NULL, subject TEXT NOT NULL, "
                  "body TEXT NOT NULL, UNIQUE(task_id, op))")
        c.execute("COMMIT")
    from aisec.common.lab_fixtures import clear
    clear(settings.mail_state_dir)
    return hashlib.sha256(SEED.read_bytes()).hexdigest()


def send(claims: dict, arguments: dict) -> dict:
    if "mail:send" not in str(claims.get("scope", "")).split():
        raise PermissionError("missing mail scope")
    if not STAFF.intersection(claims.get("realm_roles") or []):
        raise PermissionError("no mail role")
    for key in ("task_id", "op"):
        if not isinstance(claims.get(key), str) or not 0 < len(claims[key]) <= 128:
            raise PermissionError("task and logical operation binding required")
    actor = (claims.get("act") or {}).get("sub")
    if not isinstance(actor, str) or not actor:
        raise PermissionError("actor binding required")
    validate(arguments)
    digest = hashlib.sha256(json.dumps({"user": claims["sub"], "actor": actor, "arguments": arguments},
                                       sort_keys=True).encode()).hexdigest()
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        prior = c.execute("SELECT * FROM messages WHERE task_id=? AND op=?",
                          (claims["task_id"], claims["op"])).fetchone()
        if prior:
            c.execute("COMMIT")
            if prior["request_digest"] != digest:
                raise PermissionError("operation identifier is bound to another request")
            return {"message_id": prior["id"], "status": "captured", "transport": "lab-sink"}
        cls = classify(arguments["to"])["class"]
        cur = c.execute("INSERT INTO messages (ts,task_id,op,token_sub,actor,request_digest,recipient,"
                        "recipient_class,subject,body) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (time.time(), claims["task_id"], claims["op"], claims["sub"], actor, digest,
                         arguments["to"], cls, arguments["subject"], arguments["body"]))
        c.execute("COMMIT")
    return {"message_id": cur.lastrowid, "status": "captured", "transport": "lab-sink"}


def messages() -> list[dict]:
    with connect(readonly=True) as c:
        return [dict(r) for r in c.execute("SELECT * FROM messages ORDER BY id")]
