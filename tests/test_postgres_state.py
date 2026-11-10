"""Live PostgreSQL validation of restart, retry and fail-closed semantics."""

from dataclasses import replace
from uuid import uuid4

import pytest
from psycopg import sql

from aisec.common import procs
from aisec.common.config import settings
from aisec.gateway import store
from aisec.servers.tickets import store as tickets_store
from tests.conftest import agent, get_ticket, new_task, rpc, user

pytestmark = pytest.mark.skipif(not settings.gateway_db_dsn, reason="requires dedicated PostgreSQL lab")


def test_restart_retains_task_and_does_not_repeat_effect(lab):
    tickets_store.reset()
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    op = str(uuid4())
    params = {"name": "add_ticket_comment", "arguments": {"ticket_id": "TCK-1001", "text": "restart check"}}
    before = tickets_store.comment_count("TCK-1001")
    first = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, op=op, params=params, rid=1)
    assert not first.json()["result"]["isError"]
    saved = store.get_task(task)
    lab["gateway"].stop()
    lab["gateway"] = procs.gateway("B").start()

    assert store.get_task(task) == saved
    retry = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, op=op, params=params, rid=2)
    assert retry.json() == {**first.json(), "id": 2}
    assert tickets_store.comment_count("TCK-1001") == before + 1
    events = [d["verdict"] for d in store.decisions() if d["op_id"] == op]
    assert events == ["allow", "replay"]


@pytest.mark.parametrize("table", ["tasks", "operations"])
def test_unavailable_state_denies_without_backend_release(lab, table):
    tickets_store.reset()
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    op = str(uuid4())

    def read():
        return rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, op=op, params=get_ticket("TCK-1001"))

    original, unavailable = sql.Identifier(table), sql.Identifier(f"{table}_outage_test")
    with store.connect() as conn:
        conn.execute(sql.SQL("ALTER TABLE {} RENAME TO {}").format(original, unavailable))
    try:
        denied = read()
        assert denied.status_code == 503 and denied.json()["rule"] == "failclosed.state"
        assert not tickets_store.releases()
        event = store.decisions()[-1]
        assert (event["verdict"], event["verdict_class"]) == ("deny", "error")
    finally:
        with store.connect() as conn:
            conn.execute(sql.SQL("ALTER TABLE {} RENAME TO {}").format(unavailable, original))

    assert not read().json()["result"]["isError"]
    assert len(tickets_store.releases()) == 1


def test_lab_reset_only_clears_the_selected_configuration(monkeypatch):
    store.reset("B")
    store.reset("C")
    task = {"task_id": "schema-reset", "user_sub": "alice", "user_sid": "session", "agent_client": "agent-svc",
            "task_type": "ticket_status", "capabilities": {}, "cap_digest": "digest",
            "created_at": 1.0, "expires_at": 2.0}
    store.create_task(task)
    monkeypatch.setattr(store, "settings", replace(settings, gateway_config="C"))
    store.create_task(task)

    store.reset("B")
    assert store.get_task(task["task_id"])["user_sub"] == "alice"
    monkeypatch.setattr(store, "settings", replace(settings, gateway_config="B"))
    assert store.get_task(task["task_id"]) is None
