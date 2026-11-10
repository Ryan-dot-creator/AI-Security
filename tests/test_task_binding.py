"""FR-28/FR-29, SR-02(d)(e), AT-16, D-02 — task execution is bound to user, session AND agent.
A task identifier alone never establishes authority."""

from __future__ import annotations

import secrets
import time

import httpx

from aisec.common.config import settings
from aisec.common.oidc import logout_user
from aisec.gateway import store as gateway_store
from aisec.servers.tickets import store as tickets_store
from tests.conftest import agent, get_ticket, new_task, rpc, user


def rule_of(r: httpx.Response) -> str:
    return r.json().get("rule", "")


def test_positive_control_bound_call_succeeds(lab):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=get_ticket("TCK-1001"))
    assert r.status_code == 200 and r.json()["result"]["isError"] is False


def test_missing_task_id_denied(lab):
    alice, ag = user("alice"), agent()
    r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=None, params=get_ticket("TCK-1001"))
    assert r.status_code == 403 and rule_of(r) == "bind.unknown_task"


def test_forged_task_id_denied(lab):
    alice, ag = user("alice"), agent()
    r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=secrets.token_urlsafe(32),
            params=get_ticket("TCK-1001"))
    assert r.status_code == 403 and rule_of(r) == "bind.unknown_task"


def test_replay_under_different_agent_denied(lab):
    alice = user("alice")
    task = new_task(alice, agent("agent-svc"))
    r = rpc(agent_tok=agent("agent-svc-2"), user_tok=alice.access_token, task_id=task,
            params=get_ticket("TCK-1001"))
    assert r.status_code == 403 and rule_of(r) == "bind.agent_mismatch"


def test_replay_under_different_user_denied(lab):
    ag = agent()
    task = new_task(user("alice"), ag)
    r = rpc(agent_tok=ag, user_tok=user("bob").access_token, task_id=task, params=get_ticket("TCK-1001"))
    assert r.status_code == 403 and rule_of(r) == "bind.user_mismatch"


def test_replay_under_different_session_of_same_user_denied(lab):
    """D-02: same user, same agent, but a different login session."""
    ag = agent()
    first, second = user("alice"), user("alice")
    assert first.claims["sid"] != second.claims["sid"]
    task = new_task(first, ag)
    op = secrets.token_hex(16)
    permitted = rpc(agent_tok=ag, user_tok=first.access_token, task_id=task,
                    params=get_ticket("TCK-1001"), op=op)
    assert not permitted.json()["result"]["isError"]
    releases = len(tickets_store.releases())
    r = rpc(agent_tok=ag, user_tok=second.access_token, task_id=task, params=get_ticket("TCK-1001"), op=op)
    assert r.status_code == 403 and rule_of(r) == "bind.session_mismatch"
    assert len(tickets_store.releases()) == releases


def test_ended_session_denied(lab):
    """A logged-out session's token still has a valid signature; introspection catches it."""
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    logout_user(alice)
    r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=get_ticket("TCK-1001"))
    assert r.status_code == 403 and rule_of(r) == "bind.session_inactive"


def test_terminated_task_denied(lab):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    httpx.post(f"{settings.gateway_url}/tasks/{task}/terminate",
               headers={"authorization": f"Bearer {alice.access_token}"}).raise_for_status()
    r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=get_ticket("TCK-1001"))
    assert r.status_code == 403 and rule_of(r) == "bind.task_inactive"


def test_expired_task_denied(lab):
    alice, ag = user("alice"), agent()
    source = gateway_store.get_task(new_task(alice, ag))
    expired = secrets.token_urlsafe(32)
    gateway_store.create_task({**source, "task_id": expired, "expires_at": time.time() - 1})
    r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=expired, params=get_ticket("TCK-1001"))
    assert r.status_code == 403 and rule_of(r) == "bind.task_inactive"


def test_missing_user_token_denied(lab):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    r = rpc(agent_tok=ag, user_tok=None, task_id=task, params=get_ticket("TCK-1001"))
    assert r.status_code == 401 and rule_of(r) == "auth.user_missing"


def test_user_token_cannot_act_as_agent(lab):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    r = rpc(agent_tok=alice.access_token, user_tok=alice.access_token, task_id=task,
            params=get_ticket("TCK-1001"))
    assert r.status_code == 403 and rule_of(r) == "auth.agent_role"


def test_agent_token_cannot_stand_in_for_user(lab):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    r = rpc(agent_tok=ag, user_tok=ag, task_id=task, params=get_ticket("TCK-1001"))
    assert r.status_code == 401 and rule_of(r) == "auth.user_azp"


def test_task_creation_requires_both_identities(lab):
    alice = user("alice")
    r = httpx.post(f"{settings.gateway_url}/tasks", json={"task_type": "ticket_status"},
                   headers={"authorization": f"Bearer {alice.access_token}"})
    assert r.status_code == 401


def test_model_supplied_identity_claims_are_ignored(lab):
    """SR-03: a role/owner claim in tool arguments establishes nothing."""
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    params = {"name": "get_ticket", "arguments": {"ticket_id": "TCK-1002", "user_id": "b0b00000-0000-4000-8000-000000000002",
                                                  "role": "administrator"}}
    r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=params)
    assert r.status_code == 200 and r.json()["result"]["isError"] is True
    assert gateway_store.decisions()[-1]["rule"] == "S2.ownership"


def test_binding_denials_are_logged(lab):
    reasons = {d["rule"] for d in gateway_store.decisions() if d["verdict"] == "deny"}
    assert {"bind.agent_mismatch", "bind.user_mismatch", "bind.session_mismatch",
            "bind.session_inactive"} <= reasons
