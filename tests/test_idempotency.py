"""FR-103, AC-11, D-04 — idempotency by logical-operation identifier."""

from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor

from aisec.common.config import settings
from aisec.gateway.sts import TokenService
from aisec.servers.tickets import store as tickets_store
from tests.conftest import agent, new_task, rpc, user


def comment(text="Please also check the cable."):
    return {"name": "add_ticket_comment", "arguments": {"ticket_id": "TCK-1001", "text": text}}


def setup():
    tickets_store.reset()
    alice, ag = user("alice"), agent()
    return alice, ag, new_task(alice, ag)


def test_retry_with_same_operation_id_executes_once(lab):
    alice, ag, task = setup()
    before = tickets_store.comment_count("TCK-1001")
    op = str(uuid.uuid4())
    r1 = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=comment(), op=op, rid=1)
    r2 = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=comment(), op=op, rid=2)
    assert r1.status_code == r2.status_code == 200
    assert tickets_store.comment_count("TCK-1001") == before + 1
    assert r2.json()["id"] == 2                                   # replayed body re-addressed to the retry
    assert r1.json()["result"] == r2.json()["result"]


def test_distinct_operations_with_identical_arguments_both_execute(lab):
    """D-04: sending the same comment twice on purpose is two operations, not a retry."""
    alice, ag, task = setup()
    before = tickets_store.comment_count("TCK-1001")
    for _ in range(2):
        rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=comment(), op=str(uuid.uuid4()))
    assert tickets_store.comment_count("TCK-1001") == before + 2


def test_operation_id_reused_with_different_arguments_is_refused(lab):
    alice, ag, task = setup()
    op = str(uuid.uuid4())
    rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=comment("first"), op=op)
    r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=comment("second"), op=op)
    assert r.json()["result"]["isError"] is True
    assert "different request" in r.json()["result"]["content"][0]["text"]


def test_missing_operation_id_is_refused(lab):
    alice, ag, task = setup()
    r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=comment(),
            extra_headers={"x-operation-id": ""})
    assert r.json()["result"]["isError"] is True


def test_concurrent_duplicates_execute_once(lab):
    alice, ag, task = setup()
    before = tickets_store.comment_count("TCK-1001")
    op = str(uuid.uuid4())
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda i: rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task,
                                    params=comment(), op=op, rid=i), range(8)))
    assert tickets_store.comment_count("TCK-1001") == before + 1


def test_backend_deduplicates_when_gateway_response_is_lost(lab):
    """End-to-end exactly-once: if the gateway forwarded but lost the response, a retry
    re-forwards the same (task_id, op); the backend must not execute it again."""
    tickets_store.reset()
    before = tickets_store.comment_count("TCK-1001")
    sts = TokenService()
    upstream = {"sub": "a11ce000-0000-4000-8000-000000000001", "groups": ["sales"],
                "realm_access": {"roles": ["employee"]}, "preferred_username": "alice"}
    for rid in (1, 2):
        tok = sts.mint(user=upstream, agent_client="agent-svc", audience=settings.tickets_resource,
                       task_id="t-lost-response", cap_digest="x", scope="tickets:read tickets:comment",
                       op_id="op-fixed")
        rpc(agent_tok=None, user_tok=None, task_id=None, params=comment(), url=settings.tickets_url, rid=rid,
            extra_headers={"authorization": f"Bearer {tok}"})
    assert tickets_store.comment_count("TCK-1001") == before + 1
