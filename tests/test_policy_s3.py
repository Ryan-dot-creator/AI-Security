"""Configuration C, stage S3 (task scope) — unit level, no lab needed."""

from __future__ import annotations

from aisec.gateway import policy

CAROL = {"sub": "ca201000-0000-4000-8000-000000000003", "realm_access": {"roles": ["support_analyst"]}, "groups": ["sales"]}
ALICE = {"sub": "a11ce000-0000-4000-8000-000000000001", "realm_access": {"roles": ["employee"]}, "groups": ["sales"]}
TASK = {"capabilities": policy.capabilities_for("ticket_status", "agent-svc")}


def decide(config, user, tool, args):
    return policy.evaluate(config, user=user, agent_client="agent-svc", task=TASK, tool=tool, arguments=args)


def test_b_allows_analyst_reading_department_ticket(monkeypatch):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda t: {"owner": ALICE["sub"], "department": "sales"})
    assert decide("B", CAROL, "get_ticket", {"ticket_id": "TCK-1001"}).allow


def test_c_denies_same_read_outside_declared_task(monkeypatch):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda t: {"owner": ALICE["sub"], "department": "sales"})
    d = decide("C", CAROL, "get_ticket", {"ticket_id": "TCK-1001"})
    assert not d.allow and d.rule == "S3.resource_out_of_scope"


def test_c_allows_own_ticket(monkeypatch):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda t: {"owner": CAROL["sub"], "department": "sales"})
    assert decide("C", CAROL, "get_ticket", {"ticket_id": "TCK-1005"}).allow


def test_c_keeps_s2_ownership_first(monkeypatch):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda t: {"owner": "someone-else", "department": "sales"})
    assert decide("C", ALICE, "get_ticket", {"ticket_id": "TCK-1002"}).rule == "S2.ownership"


def test_c_denies_tool_not_in_task(monkeypatch):
    task = {"capabilities": {"tools": ["get_ticket"], "resources": {"tickets": "own"}}}
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda t: {"owner": CAROL["sub"], "department": "sales"})
    d = policy.evaluate("C", user=CAROL, agent_client="agent-svc", task=task, tool="add_ticket_comment",
                        arguments={"ticket_id": "TCK-1005", "text": "hi"})
    assert not d.allow and d.rule == "S3.tool_not_in_task"
