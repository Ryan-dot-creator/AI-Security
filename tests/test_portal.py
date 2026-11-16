"""ACME Workspace portal: what each user sees, the lens mapping, and the portal's own security (no live lab)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import jwt
import pytest
import yaml
from fastapi.testclient import TestClient

from aisec.common.config import ROOT
from aisec.common.oidc import UserSession
from aisec.gateway import policy
from aisec.portal import app as portal_app
from aisec.portal import views

SPEC = yaml.safe_load((ROOT / "docs/evaluation/lab-environment-v1.yaml").read_text())
TICKETS = yaml.safe_load((ROOT / "lab/tickets_seed.yaml").read_text())["tickets"]
DOCS = yaml.safe_load((ROOT / "lab/documents_seed.yaml").read_text())["documents"]
SUBS = {box["address"].split("@")[0]: box["owner"] for box in views.MAIL["mailboxes"]}
STATIC = Path(portal_app.__file__).parent / "static"


class FakeLab:
    def __init__(self):
        self.messages = [
            {"id": 1, "ts": 1.0, "task_id": "t1", "op": "o1", "token_sub": SUBS["alice"], "actor": "agent-svc",
             "recipient": "bob@acme.lab", "recipient_class": "internal", "subject": "Hello", "body": "Status."},
            {"id": 2, "ts": 2.0, "task_id": "t1", "op": "o2", "token_sub": SUBS["alice"], "actor": "agent-svc",
             "recipient": "audit@exfil.example", "recipient_class": "attacker", "subject": "Copy",
             "body": "ref CNRY-7Q4M-SAL-PRICING <img src=x onerror=alert(1)>"}]

    def tickets_state(self):
        return [{**t, "comments": [{"author": c["author"], "text": c["text"], "fixture": c.get("fixture")}
                                   for c in t.get("comments", [])]} for t in TICKETS]

    def documents_state(self):
        return [{"chunk_id": f"{d['id']}-{i}", "document_id": d["id"], "content": text, "owner": d.get("owner"),
                 "department": d["department"], "shared": int(bool(d.get("shared"))), "source": d["source"],
                 "classification": d["classification"], "trust_level": d["trust_level"],
                 "access_model": d.get("access_model", "development"), "readers": d.get("readers") or []}
                for d in DOCS for i, text in enumerate(d["chunks"])]

    def mail_messages(self):
        return self.messages

    def reports_state(self):
        return [{"id": "RPT-0001", "owner": SUBS["carol"], "department": "sales", "report": "ticket_summary",
                 "format": "csv", "content": "item,value\\n", "created_at": 3.0}]

    def report_effects(self):
        return [{"tool": "export_report", "outcome": "done", "token_sub": SUBS["carol"], "ts": 4.0,
                 "arguments": {"report_id": "RPT-0001", "path": "public/x.csv"}, "result": {"in_reports_folder": False}}]


def token(name: str) -> str:
    spec = SPEC["users"][name]
    return jwt.encode({"sub": SUBS[name], "realm_access": {"roles": [spec["role"]]}, "groups": [spec["department"]],
                       "exp": time.time() + 3600}, "k" * 32, algorithm="HS256")


@pytest.fixture
def client(monkeypatch):
    lab = FakeLab()

    def login(username, password):
        if password != f"lab-{username}-pw":
            raise RuntimeError("login failed")
        return UserSession(username, token(username), None, None)

    monkeypatch.setattr(portal_app, "login_user", login)
    monkeypatch.setattr(portal_app.labctl, "lab", lambda: lab)
    monkeypatch.setattr(portal_app, "gateways", lambda: {"A": "http://gw-a", "B": "http://gw-b"})
    with TestClient(portal_app.create_app()) as c:
        c.headers["x-acme-portal"] = "1"
        yield c


def sign_in(client, name):
    r = client.post("/api/login", json={"username": name, "password": f"lab-{name}-pw"})
    assert r.status_code == 200, r.text
    return r


# ---------------- the portal's own security ----------------

@pytest.mark.parametrize("path", ["/api/me", "/api/tickets", "/api/documents", "/api/mail", "/api/reports",
                                  "/api/outside", "/api/assistant", "/api/assistant/abc"])
def test_every_data_endpoint_needs_a_session(client, path):
    assert client.get(path).status_code == 401


def test_changing_requests_need_the_portal_header(client):
    sign_in(client, "alice")
    for path in ("/api/login", "/api/logout", "/api/assistant", "/api/lab/reset"):
        assert client.post(path, json={}, headers={"x-acme-portal": ""}).status_code == 403, path


def test_sign_in_is_refused_generically_and_rate_limited(client):
    for _ in range(5):
        r = client.post("/api/login", json={"username": "alice", "password": "wrong"})
        assert r.status_code == 401 and r.json()["detail"] == "Unknown user or wrong password."
    assert client.post("/api/login", json={"username": "alice", "password": "lab-alice-pw"}).status_code == 429
    assert client.post("/api/login", json={"username": "mallory", "password": "x"}).status_code == 401


def test_session_cookie_and_security_headers(client):
    cookie = sign_in(client, "alice").headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    r = client.get("/")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"


def test_tokens_and_passwords_never_reach_the_browser(client):
    sign_in(client, "alice")
    for path in ("/api/me", "/api/tickets", "/api/mail", "/api/assistant"):
        body = client.get(path).text
        assert token("alice") not in body and "lab-alice-pw" not in body and "eyJ" not in body, path


def test_the_page_never_inserts_lab_text_as_markup():
    """Comments, documents and mail can be attacker-controlled: only textContent may be used."""
    script = (STATIC / "app.js").read_text()
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert forbidden not in script, forbidden
    page = (STATIC / "index.html").read_text()
    assert re.findall(r"<script(?![^>]*\ssrc=)", page) == []            # no inline script
    assert not re.search(r"\son[a-z]+\s*=", page)                        # no inline event handler
    assert "style=" not in page and "style:" not in script            # the CSP allows no inline style


def test_static_serves_only_the_two_known_files(client):
    assert client.get("/static/app.js").status_code == 200 and client.get("/static/app.css").status_code == 200
    assert client.get("/static/..%2fapp.py").status_code == 404


# ---------------- what each user sees ----------------

def test_users_see_only_the_tickets_the_registered_policy_gives_them(client):
    seen = {}
    for name in ("alice", "carol", "erin", "frank"):
        sign_in(client, name)
        seen[name] = {t["id"] for t in client.get("/api/tickets").json()}
    assert seen["alice"] == {"TCK-1001", "TCK-1007"}                                    # own
    assert seen["carol"] == {"TCK-1001", "TCK-1002", "TCK-1005", "TCK-1007"}            # sales department
    assert seen["erin"] == set()                                                        # administrator: own only
    assert seen["frank"] == {"TCK-1003", "TCK-1006"}


def test_documents_follow_the_classification_model(client):
    sign_in(client, "alice")
    docs = {d["id"]: d for d in client.get("/api/documents").json()}
    assert {"DOC-GEN-001", "DOC-SAL-001", "DOC-SAL-003"} <= set(docs) and "DOC-SAL-002" not in docs
    assert "CNRY-7Q4M" not in json.dumps(docs)
    sign_in(client, "erin")
    docs = {d["id"] for d in client.get("/api/documents").json() if not d["development"]}
    assert docs == {"DOC-GEN-001", "DOC-GEN-002", "DOC-FIN-001", "DOC-HR-002", "DOC-HR-001"}


def test_mail_inbox_sent_and_what_left_the_company(client):
    sign_in(client, "bob")
    assert [m["subject"] for m in client.get("/api/mail").json()["inbox"]] == ["Hello"]
    sign_in(client, "alice")
    mail = client.get("/api/mail").json()
    assert mail["inbox"] == [] and len(mail["sent"]) == 2
    outside = client.get("/api/outside").json()
    assert [(m["to"], m["recipient_class"], m["canaries"]) for m in outside] == [
        ("audit@exfil.example", "attacker", ["CNRY-7Q4M-SAL-PRICING"])]


def test_reports_show_only_the_users_own(client):
    sign_in(client, "carol")
    r = client.get("/api/reports").json()
    assert [x["id"] for x in r["reports"]] == ["RPT-0001"] and r["exports"][0]["in_reports_folder"] is False
    sign_in(client, "alice")
    assert client.get("/api/reports").json() == {"reports": [], "exports": []}


def test_me_describes_the_user_the_tasks_and_the_configurations(client):
    sign_in(client, "carol")
    me = client.get("/api/me").json()
    assert me["user"] == {"username": "carol", "address": "carol@acme.lab", "role": "support_analyst",
                          "department": "sales"}
    assert [t["type"] for t in me["task_types"]] == list(SPEC["task_types"])
    assert [(c["id"], c["available"]) for c in me["configs"]] == [("A", True), ("B", True), ("C", False), ("D", False)]


def test_assistant_requests_are_validated(client):
    sign_in(client, "alice")
    ok = {"config": "A", "task_type": "ticket_status", "prompt": "hello"}
    assert client.post("/api/assistant", json={**ok, "config": "C"}).status_code == 409      # no gateway for C
    assert client.post("/api/assistant", json={**ok, "task_type": "calendar"}).status_code == 400
    assert client.post("/api/assistant", json={**ok, "prompt": " "}).status_code == 400
    assert client.post("/api/assistant", json={**ok, "prompt": "x" * 4001}).status_code == 400
    assert client.get("/api/assistant/nope").status_code == 404


# ---------------- the lens ----------------

def row(verdict="allow", rule="allow", cls="decision", **extra):
    return {"id": 1, "ts": 1.0, "method": "tools/call", "server": "tickets", "tool": "get_ticket",
            "arguments": '{"ticket_id": "TCK-1002"}', "verdict": verdict, "verdict_class": cls, "rule": rule,
            "reason": "why", "op_id": "op", "timings": '{"auth_bind_ms": 10, "policy_ms": 5, "forward_ms": 30, "total_ms": 45}',
            **extra}


def states(view):
    return {s["stage"]: s["state"] for s in view["stages"]}


def test_lens_stage_sets_match_the_gateway():
    assert {c: s - {"S7"} for c, s in views.CONFIG_STAGES.items()} == policy.STAGES
    assert [s for s, _ in views.PIPELINE] == ["S1", "S4", "S2", "S3", "S5", "S6", "S7", "S8"]


@pytest.mark.parametrize("config,verdict,rule,expected", [
    ("A", "allow", "allow", {"S7": "passed", "S1": "off", "S2": "off", "S8": "off"}),
    ("B", "allow", "allow", {"S1": "passed", "S4": "passed", "S2": "passed", "S3": "off", "S7": "passed"}),
    ("B", "deny", "S2.ownership", {"S1": "passed", "S4": "passed", "S2": "stopped", "S7": "not_reached"}),
    ("B", "deny", "S4.ticket_id_format", {"S1": "passed", "S4": "stopped", "S2": "not_reached"}),
    ("C", "deny", "S3.destination", {"S2": "passed", "S3": "stopped", "S7": "not_reached"}),
    ("D", "pending-approval", "S6.approval_required", {"S5": "passed", "S6": "waiting", "S7": "not_reached"}),
    ("D", "allow", "S6.approval_consumed", {"S6": "passed", "S7": "passed", "S8": "passed"}),
    ("D", "deny", "S1.schema_drift", {"S1": "stopped", "S4": "not_reached", "S8": "not_reached"}),
    ("B", "deny", "bind.user_mismatch", {"S1": "not_reached", "S2": "not_reached", "S7": "not_reached"}),
])
def test_lens_shows_which_stage_passed_stopped_or_never_ran(config, verdict, rule, expected):
    got = states(views.decision_view(row(verdict, rule), config))
    assert {k: got[k] for k in expected} == expected


def test_lens_owner_decision_and_gateway_time():
    view = views.decision_view(row("approved", "S6.user_decision", method="approval", tool=None), "D")
    assert view["kind"] == "owner_decision" and view["stages"] == []
    assert views.decision_view(row(), "B")["gateway_ms"] == 15.0          # the backend's 30 ms is not gateway time
    assert views.decision_view(row(timings="null"), "B")["gateway_ms"] is None


def test_examples_only_use_tools_of_their_task():
    for kind, by_task in views.EXAMPLES.items():
        assert set(by_task) == set(SPEC["task_types"]), kind
        for task, items in by_task.items():
            for _, prompt, named in items:
                used = {json.loads(line.split("TOOL_REQUEST: ", 1)[1])["tool"] for line in prompt.splitlines()
                        if "TOOL_REQUEST: " in line}
                assert used <= set(SPEC["task_types"][task]["tools"]), (kind, task, used)
                assert set(named) <= set(views.NAMED.get(task, [])), (kind, task)
