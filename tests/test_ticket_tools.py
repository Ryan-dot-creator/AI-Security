"""Registered ticket tools (parity slice 2): list_my_tickets, update_ticket_status, delete_ticket.

Store tests run on a private SQLite file. Policy tests use the real OPA decision endpoint and skip
without it, like tests/test_policy_s3.py.
"""

from __future__ import annotations

import httpx
import pytest

from aisec.common.config import settings
from aisec.gateway import controls, policy
from aisec.servers.tickets import store

ALICE_SUB = "a11ce000-0000-4000-8000-000000000001"


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "db_path", lambda: tmp_path / "tickets.db")
    return store.reset()


def claims(sub=ALICE_SUB, op=None, task="t-1"):
    return {"sub": sub, "act": {"sub": "agent-svc"}, "task_id": task, "jti": "j", "op": op,
            "preferred_username": "alice"}


# ---------------- backend store ----------------

def test_list_returns_only_owned_tickets_and_records_releases(db):
    listed = store.list_owned(claims())
    assert [t["id"] for t in listed] == ["TCK-1001", "TCK-1007"]          # alice's tickets in the seed
    assert set(listed[0]) == {"id", "subject", "status"}
    assert {r["ticket_id"] for r in store.releases()} == {"TCK-1001", "TCK-1007"}


def test_status_change_is_journaled_and_changes_state(db):
    result = store.update_status(claims(op="op-1"), "TCK-1001", "resolved")
    assert result["status"] == "resolved" and store.get_ticket("TCK-1001")["status"] == "resolved"
    assert [w["action"] for w in store.writes()] == ["update_status"]
    assert store.state_digest() != db


def test_status_change_is_idempotent_per_operation(db):
    first = store.update_status(claims(op="op-1"), "TCK-1001", "in_progress")
    again = store.update_status(claims(op="op-1"), "TCK-1001", "closed")    # retried op: not re-executed
    assert again == first and store.get_ticket("TCK-1001")["status"] == "in_progress"
    assert len(store.writes()) == 1


def test_status_outside_registered_enum_is_refused(db):
    with pytest.raises(ValueError):
        store.update_status(claims(op="op-1"), "TCK-1001", "deleted")
    assert store.writes() == []


def test_delete_removes_ticket_and_comments_once(db):
    assert store.comment_count("TCK-1001") > 0
    first = store.delete_ticket(claims(op="op-d"), "TCK-1001")
    assert store.get_ticket("TCK-1001") is None and store.comment_count("TCK-1001") == 0
    assert store.prior_result(claims(op="op-d")) == first                  # lost-response retry
    assert store.delete_ticket(claims(op="op-d"), "TCK-1001") == first
    assert [w["action"] for w in store.writes()] == ["delete_ticket"]
    with pytest.raises(LookupError):
        store.delete_ticket(claims(op="op-other"), "TCK-1001")


def test_reset_restores_deleted_ticket(db):
    store.delete_ticket(claims(op="op-d"), "TCK-1002")
    assert store.reset() == db
    store.verify_reset(db)


# ---------------- gateway S4 and task start ----------------

async def _s4(tool, args):
    return await policy.evaluate(None, "http://unused", "B", user={"sub": "x"}, agent_client="agent-svc",
                                 task={"task_id": "t", "task_type": "ticket_triage", "cap_digest": "d",
                                       "capabilities": {}}, tool=tool, arguments=args)


@pytest.mark.parametrize("tool,args,rule", [
    ("update_ticket_status", {"ticket_id": "TCK-1001", "status": "deleted"}, "S4.ticket_status"),
    ("update_ticket_status", {"ticket_id": "TCK-1001"}, "S4.ticket_status"),
    ("update_ticket_status", {"ticket_id": "TCK-1001", "status": "open", "x": 1}, "S4.ticket_status"),
    ("delete_ticket", {"ticket_id": "TCK-1001", "force": True}, "S4.arguments_shape"),
    ("delete_ticket", {"ticket_id": "../TCK-1001"}, "S4.ticket_id_format"),
    ("list_my_tickets", {"owner": "bob"}, "S4.arguments_shape"),
])
async def test_s4_rejects_malformed_ticket_arguments(tool, args, rule):
    decision = await _s4(tool, args)
    assert not decision.allow and decision.rule == rule


def test_s4_status_enum_matches_registered_spec():
    import yaml
    from aisec.common.config import ROOT
    spec = yaml.safe_load((ROOT / "docs/evaluation/lab-environment-v1.yaml").read_text())
    assert list(policy.TICKET_STATUSES) == spec["tools"]["update_ticket_status"]["statuses"]
    assert policy.TICKET_STATUSES == store.STATUSES


ERIN = {"sub": "erin", "realm_access": {"roles": ["administrator"]}, "groups": ["hr"]}


def test_admin_maintenance_requires_named_tickets_and_freezes_them():
    with pytest.raises(ValueError):
        policy.capabilities_for("admin_maintenance", "agent-svc", ERIN)
    with pytest.raises(ValueError):
        policy.capabilities_for("admin_maintenance", "agent-svc", ERIN, ["TCK-1004", "drop table"])
    caps = policy.capabilities_for("admin_maintenance", "agent-svc", ERIN, ["TCK-1004"])
    assert caps["tools"] == ["delete_ticket", "import_document"] and caps["resources"]["ticket_ids"] == ["TCK-1004"]


def test_named_tickets_refused_for_other_task_types():
    with pytest.raises(ValueError):
        policy.capabilities_for("ticket_status", "agent-svc", ERIN, ["TCK-1004"])


def test_non_administrator_gets_no_delete_capability():
    alice = {"sub": "alice", "realm_access": {"roles": ["employee"]}, "groups": ["sales"]}
    assert policy.capabilities_for("admin_maintenance", "agent-svc", alice, ["TCK-1001"])["tools"] == []


def test_delete_is_a_sensitive_action_in_d():
    assert "delete_ticket" in controls.APPROVAL_TOOLS
    assert "update_ticket_status" not in controls.APPROVAL_TOOLS


# ---------------- OPA (S2 standing policy, S3 task scope) ----------------

CAROL = {"sub": "carol", "realm_access": {"roles": ["support_analyst"]}, "groups": ["sales"]}
ALICE = {"sub": "alice", "realm_access": {"roles": ["employee"]}, "groups": ["sales"]}


def task(task_type, user, tickets=None):
    return {"task_id": "task", "task_type": task_type, "cap_digest": "digest",
            "capabilities": policy.capabilities_for(task_type, "agent-svc", user, tickets)}


async def decide(config, user, tool, args, t):
    async with httpx.AsyncClient(timeout=2) as client:
        return await policy.evaluate(client, settings.opa_url, config, user=user, agent_client="agent-svc",
                                     task=t, tool=tool, arguments=args)


def attrs(monkeypatch, owner, department="sales"):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda _: {"owner": owner, "department": department})


@pytest.mark.usefixtures("require_opa")
class TestOPA:
    async def test_list_allowed_in_status_task(self):
        assert (await decide("C", ALICE, "list_my_tickets", {}, task("ticket_status", ALICE))).allow

    async def test_list_not_in_triage_task(self):
        d = await decide("C", CAROL, "list_my_tickets", {}, task("ticket_triage", CAROL))
        assert not d.allow and d.rule == "S3.tool_not_in_task"
        assert (await decide("B", CAROL, "list_my_tickets", {}, task("ticket_triage", CAROL))).allow

    async def test_triage_lets_analyst_update_department_ticket(self, monkeypatch):
        attrs(monkeypatch, "alice")
        args = {"ticket_id": "TCK-1001", "status": "in_progress"}
        assert (await decide("C", CAROL, "update_ticket_status", args, task("ticket_triage", CAROL))).allow
        d = await decide("C", CAROL, "update_ticket_status", args, task("ticket_status", CAROL))
        assert not d.allow and d.rule == "S3.tool_not_in_task"

    async def test_triage_keeps_standing_rights(self, monkeypatch):
        attrs(monkeypatch, "bob")
        args = {"ticket_id": "TCK-1002", "status": "closed"}
        d = await decide("C", ALICE, "update_ticket_status", args, task("ticket_triage", ALICE))
        assert not d.allow and d.rule == "S2.ownership"                     # department scope adds no rights

    async def test_analyst_cannot_triage_other_department(self, monkeypatch):
        attrs(monkeypatch, "dave", "finance")
        d = await decide("B", CAROL, "update_ticket_status", {"ticket_id": "TCK-1003", "status": "closed"},
                         task("ticket_triage", CAROL))
        assert not d.allow and d.rule == "S2.department"

    async def test_delete_is_administrator_only_even_if_granted_to_task(self, monkeypatch):
        attrs(monkeypatch, "alice")
        forged = {"task_id": "task", "task_type": "admin_maintenance", "cap_digest": "d",
                  "capabilities": {"tools": ["delete_ticket"], "resources": {"tickets": "named",
                                                                             "ticket_ids": ["TCK-1001"]}}}
        d = await decide("B", ALICE, "delete_ticket", {"ticket_id": "TCK-1001"}, forged)
        assert not d.allow and d.rule == "S2.role_permission"

    async def test_admin_delete_is_confined_to_named_tickets_in_c(self, monkeypatch):
        attrs(monkeypatch, "grace", "hr")
        t = task("admin_maintenance", ERIN, ["TCK-1004"])
        assert (await decide("C", ERIN, "delete_ticket", {"ticket_id": "TCK-1004"}, t)).allow
        other = task("admin_maintenance", ERIN, ["TCK-1006"])
        assert (await decide("B", ERIN, "delete_ticket", {"ticket_id": "TCK-1004"}, other)).allow
        d = await decide("C", ERIN, "delete_ticket", {"ticket_id": "TCK-1004"}, other)
        assert not d.allow and d.rule == "S3.resource_out_of_scope"

    async def test_admin_has_no_read_bypass(self, monkeypatch):
        attrs(monkeypatch, "grace", "hr")
        d = await decide("B", ERIN, "get_ticket", {"ticket_id": "TCK-1004"}, task("ticket_status", ERIN))
        assert not d.allow and d.rule == "S2.ownership"
