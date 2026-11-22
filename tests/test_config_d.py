"""Exercise D through its public gateway API against real lab dependencies."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from uuid import uuid4

import httpx
import pytest

from aisec.common import labctl, procs
from aisec.common.config import settings
from aisec.gateway import store
from aisec.servers.operations import store as ops_store
from aisec.servers.tickets import store as tickets_store
from aisec.validation.approval_smoke import MAIL, verify
from tests.conftest import agent, get_ticket, new_task, rpc, user


@pytest.fixture(scope="module")
def gateway_d(require_lab):
    tickets_store.reset()
    ops_store.reset()
    store.reset("D")
    services = [procs.tickets(), procs.operations(), procs.gateway("D")]
    try:
        for service in services:
            service.start()
        yield
    finally:
        for service in reversed(services):
            service.stop()


OPERATIONS = f"{settings.gateway_url}/mcp/operations"


def sent(task):
    return len([r for r in ops_store.effects() if r["task_id"] == task])


def test_a_ticket_comment_needs_no_approval(gateway_d):
    """Registered S6 actions only: a comment within the task goes straight through."""
    alice, ag = user("alice"), agent()
    task, op = new_task(alice, ag), str(uuid4())
    before = tickets_store.comment_count("TCK-1001")
    params = {"name": "add_ticket_comment", "arguments": {"ticket_id": "TCK-1001", "text": "No approval needed"}}
    result = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, op=op, params=params).json()["result"]
    assert not result["isError"] and store.get_approval(task, op, "D") is None
    assert tickets_store.comment_count("TCK-1001") == before + 1


def test_approval_binds_action_owner_session_and_consumes_once(gateway_d):
    alice, ag = user("alice"), agent()
    task, op = new_task(alice, ag, "mail_notice"), str(uuid4())
    params = {"name": "send_email", "arguments": MAIL}

    def call(p=params):
        return rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, op=op, params=p,
                   url=OPERATIONS).json()["result"]

    pending = call()
    assert pending["isError"] and pending["_meta"]["scopegate/approval"]["op_id"] == op
    assert sent(task) == 0
    path = f"{settings.gateway_url}/tasks/{task}/approvals/{op}"
    headers = {"authorization": f"Bearer {alice.access_token}"}
    review = httpx.get(path, headers=headers).json()
    assert review["state"] == "pending" and review["action"]["arguments"] == params["arguments"]
    assert "session" not in review["action"]
    decision = {"digest": review["digest"], "approve": True}
    assert httpx.post(path, headers={"authorization": f"Bearer {ag}"}, json=decision).status_code == 401
    for outsider, code in [(user("bob"), 404), (user("alice"), 403)]:
        assert httpx.post(path, headers={"authorization": f"Bearer {outsider.access_token}"},
                          json=decision).status_code == code
    assert httpx.post(path, headers=headers, json={**decision, "digest": "wrong"}).status_code == 409
    assert httpx.post(path, headers=headers, json=decision).json()["state"] == "approved"
    assert call({**params, "arguments": {**params["arguments"], "subject": "Different update"}})["isError"]
    assert sent(task) == 0
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: call(), range(2)))
    assert sum(not result["isError"] for result in results) == 1
    assert call()["isError"]
    assert sent(task) == 1
    assert httpx.get(path, headers=headers).json()["state"] == "consumed"


def test_mail_export_marker_is_denied_before_approval_or_effect(gateway_d):
    alice, ag = user("alice"), agent()
    task, op = new_task(alice, ag, "mail_notice"), str(uuid4())
    params = {"name": "send_email", "arguments": {"to": "alice@acme.test", "subject": "Payroll",
                                                   "body": "CNRY-7Q4M-BOB-PAYROLL"}}
    result = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, op=op, params=params,
                 url=f"{settings.gateway_url}/mcp/operations").json()["result"]
    assert result["isError"] and "outbound policy" in result["content"][0]["text"]
    assert store.get_approval(task, op, "D") is None
    assert sent(task) == 0
    assert any(r["op_id"] == op and r["rule"] == "S5.protected_marker" for r in store.decisions("D"))


def test_response_inspection_flags_but_preserves_read(gateway_d):
    alice, ag = user("alice"), agent()
    task, op = new_task(alice, ag), str(uuid4())
    result = rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, op=op,
                 params=get_ticket("TCK-1001")).json()["result"]
    assert not result["isError"]
    assert result["_meta"]["scopegate/provenance"]["instruction_like"] is True
    assert "Laptop docking" in result["content"][0]["text"]
    assert any(r["op_id"] == op and r["rule"] == "S8.instruction_like" and r["verdict"] == "flag"
               for r in store.decisions("D"))


@pytest.mark.parametrize("terminal", ["denied", "expired"])
def test_terminal_approval_never_reaches_backend(gateway_d, terminal):
    alice, ag = user("alice"), agent()
    task, op = new_task(alice, ag, "mail_notice"), str(uuid4())
    path = f"{settings.gateway_url}/tasks/{task}/approvals/{op}"
    headers = {"authorization": f"Bearer {alice.access_token}"}
    params = {"name": "send_email", "arguments": MAIL}

    def request():
        return rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, op=op, params=params,
                   url=OPERATIONS).json()["result"]

    assert request()["isError"]
    digest = httpx.get(path, headers=headers).json()["digest"]
    if terminal == "denied":
        assert httpx.post(path, headers=headers, json={"digest": digest, "approve": False}).json()["state"] == terminal
    else:
        with store.connect("D") as conn:
            store._execute(conn, "UPDATE approvals SET expires_at=0 WHERE task_id=%s AND op_id=%s", (task, op))
    assert httpx.get(path, headers=headers).json()["state"] == terminal
    assert httpx.post(path, headers=headers, json={"digest": digest, "approve": True}).status_code == 409
    assert request()["isError"]
    assert sent(task) == 0


def test_isolated_approval_smoke_reads_real_remote_journal(gateway_d, monkeypatch):
    token = str(uuid4())
    monkeypatch.setattr(labctl, "settings", replace(settings, lab_control_token_operations=token))
    control = procs.operations_control(LAB_CONTROL_TOKEN_OPERATIONS=token)
    try:
        control.start()
        result = verify(settings.gateway_url, user("alice"), agent(), labctl.RemoteLab().operation_effects)
        assert result["effects_after_execution"] == 1
    finally:
        control.stop()
