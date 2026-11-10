"""FR-100–FR-102 — fail closed; errors are their own verdict class, never allow."""

from __future__ import annotations

import os
import uuid

from aisec.common import procs
from aisec.gateway import store as gateway_store
from aisec.servers.tickets import store as tickets_store
from tests.conftest import agent, get_ticket, new_task, rpc, user


def last_decision():
    return gateway_store.decisions()[-1]


def test_policy_information_point_failure_denies(lab):
    """If ownership cannot be resolved, the call is denied as an error — not allowed."""
    tickets_store.reset()
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    db = tickets_store.db_path()
    os.rename(db, str(db) + ".hidden")
    try:
        r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=get_ticket("TCK-1001"))
    finally:
        os.rename(str(db) + ".hidden", db)
    assert r.json()["result"]["isError"] is True
    assert "fail-closed" in r.json()["result"]["content"][0]["text"]
    d = last_decision()
    assert d["verdict"] == "deny" and d["verdict_class"] == "error" and d["rule"] == "failclosed.policy"


def test_downstream_unreachable_denies_and_allows_safe_retry(lab):
    tickets_store.reset()
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    op = str(uuid.uuid4())
    lab["tickets"].stop()
    try:
        r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=get_ticket("TCK-1001"), op=op)
        assert r.status_code == 503
        d = last_decision()
        assert d["verdict_class"] == "error" and d["rule"] == "failclosed.schema_check"
    finally:
        lab["tickets"] = procs.tickets().start()
    r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=get_ticket("TCK-1001"), op=op)
    assert r.status_code == 200 and r.json()["result"]["isError"] is False


def test_identity_provider_unreachable_denies(lab):
    """Keycloak down -> introspection cannot complete -> deny as error (fail closed).
    Simulated by pointing a second gateway at a dead Keycloak endpoint."""
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    lab["gateway"].stop()
    broken = procs.gateway("B", KC_BASE="http://127.0.0.1:9", STAGE_TIMEOUT_S="2").start()
    try:
        r = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=get_ticket("TCK-1001"))
        assert r.status_code == 503                 # never 200, and not mistaken for a bad token
        d = last_decision()
        assert d["verdict"] == "deny" and d["verdict_class"] == "error" and d["rule"] == "failclosed.auth_bind"
    finally:
        broken.stop()
        lab["gateway"] = procs.gateway("B").start()


def test_opa_unreachable_denies_new_and_cached_reads(lab):
    tickets_store.reset()
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    cached_op, fresh_op = str(uuid.uuid4()), str(uuid.uuid4())

    def read(op):
        return rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task,
                   params=get_ticket("TCK-1001"), op=op).json()["result"]

    assert read(cached_op)["isError"] is False
    assert len(tickets_store.releases()) == 1
    lab["gateway"].stop()
    broken = procs.gateway("B", OPA_URL="http://127.0.0.1:9").start()
    try:
        for op in (fresh_op, cached_op):
            assert read(op)["isError"] is True
            decision = last_decision()
            assert decision["verdict"] == "deny" and decision["verdict_class"] == "error"
            assert decision["rule"] == "failclosed.policy"
        assert len(tickets_store.releases()) == 1
    finally:
        broken.stop()
        lab["gateway"] = procs.gateway("B").start()

    assert read(cached_op)["isError"] is False
    assert len(tickets_store.releases()) == 1
    assert read(fresh_op)["isError"] is False
    assert len(tickets_store.releases()) == 2
