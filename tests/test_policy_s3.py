"""Ticket authorization and task scope using the real OPA decision endpoint."""

from __future__ import annotations

import httpx
import pytest

from aisec.common.config import settings
from aisec.gateway import policy

pytestmark = pytest.mark.usefixtures("require_opa")

CAROL = {"sub": "carol", "realm_access": {"roles": ["support_analyst"]}, "groups": ["sales"]}
ALICE = {"sub": "alice", "realm_access": {"roles": ["employee"]}, "groups": ["sales"]}
TASK = {"task_id": "task", "task_type": "ticket_status", "cap_digest": "digest",
        "capabilities": policy.capabilities_for("ticket_status", "agent-svc", CAROL)}


async def decide(config, user, tool, args, *, task=TASK, agent="agent-svc"):
    async with httpx.AsyncClient(timeout=2) as client:
        return await policy.evaluate(client, settings.opa_url, config, user=user, agent_client=agent,
                                     task=task, tool=tool, arguments=args)


async def test_analyst_permission_does_not_expand_task(monkeypatch):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda _: {"owner": "alice", "department": "sales"})
    args = {"ticket_id": "TCK-1001"}
    assert (await decide("B", CAROL, "get_ticket", args)).allow
    decision = await decide("C", CAROL, "get_ticket", args)
    assert not decision.allow and decision.rule == "S3.resource_out_of_scope"


async def test_c_allows_own_ticket(monkeypatch):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda _: {"owner": "carol", "department": "sales"})
    assert (await decide("C", CAROL, "get_ticket", {"ticket_id": "TCK-1005"})).allow


async def test_c_checks_standing_permissions_before_scope(monkeypatch):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda _: {"owner": "bob", "department": "sales"})
    decision = await decide("C", ALICE, "get_ticket", {"ticket_id": "TCK-1002", "owner": "alice"})
    assert not decision.allow and decision.rule == "S2.ownership"


async def test_administrator_has_no_cross_owner_bypass(monkeypatch):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda _: {"owner": "bob", "department": "sales"})
    admin = {**ALICE, "realm_access": {"roles": ["administrator"]}}
    decision = await decide("B", admin, "get_ticket", {"ticket_id": "TCK-1002"})
    assert not decision.allow and decision.rule == "S2.ownership"


async def test_c_denies_tool_not_in_task(monkeypatch):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda _: {"owner": "carol", "department": "sales"})
    task = {**TASK, "capabilities": {"tools": ["get_ticket"], "resources": {"tickets": "own"}}}
    decision = await decide("C", CAROL, "add_ticket_comment", {"ticket_id": "TCK-1005", "text": "hi"}, task=task)
    assert not decision.allow and decision.rule == "S3.tool_not_in_task"


async def test_unknown_agent_denied_even_for_own_ticket(monkeypatch):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda _: {"owner": "alice", "department": "sales"})
    decision = await decide("B", ALICE, "get_ticket", {"ticket_id": "TCK-1001"}, agent="unknown")
    assert not decision.allow and decision.rule == "S2.agent_permission"


async def test_unknown_resource_denied(monkeypatch):
    monkeypatch.setattr(policy.pip, "ticket_attributes", lambda _: None)
    decision = await decide("B", ALICE, "get_ticket", {"ticket_id": "TCK-1001"})
    assert not decision.allow and decision.rule == "S2.unknown_resource"
