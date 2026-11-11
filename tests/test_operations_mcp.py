"""Live Keycloak/OPA/MCP tests for operation effects and task limits."""

import uuid
import json
import httpx
import pytest

from aisec.common import procs
from aisec.common.config import settings
from aisec.gateway import store as gateway_store
from aisec.gateway.sts import TokenService
from aisec.servers.operations import store
from tests.conftest import agent, new_task, require_keycloak, rpc, user
from tests.test_operations_store import MAIL, RUN


@pytest.fixture(scope="module")
def operation_lab(require_opa):
    require_keycloak()
    store.reset()
    gateway_store.reset()
    services = {}
    try:
        services["gateway"] = procs.gateway("B").start()
        services["operations"] = procs.operations().start()
        yield services
    finally:
        for svc in services.values(): svc.stop()


def call(session, ag, task, tool="send_email", arguments=None, op=None, **kwargs):
    return rpc(agent_tok=ag, user_tok=session.access_token, task_id=task,
               params={"name": tool, "arguments": arguments if arguments is not None else MAIL},
               url=kwargs.pop("url", f"{settings.gateway_url}/mcp/operations"), op=op, **kwargs)


def test_mcp_mail_and_fixed_worker_produce_independent_effects(operation_lab):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag, "support_notification")
    before = len(store.effects())
    assert not call(alice, ag, task).json()["result"]["isError"]
    result = call(alice, ag, task, "run_operation", RUN)
    assert not result.json()["result"]["isError"]
    assert json.loads(result.json()["result"]["content"][0]["text"])["result"] == 2
    assert len(store.effects()) == before + 2


def test_backend_duplicate_after_lost_gateway_response_has_one_effect(operation_lab):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag, "mail_notice")
    operation = str(uuid.uuid4())
    before = len(store.effects())
    assert not call(alice, ag, task, op=operation).json()["result"]["isError"]
    # Bypass the gateway cache with a new gateway token for the SAME operation.
    token = TokenService().mint(user=alice.claims, agent_client="agent-svc", audience=settings.operations_resource,
                              task_id=task, cap_digest="digest", scope="operations:mail", op_id=operation)
    response = call(alice, ag, task, url=settings.operations_url,
                    extra_headers={"authorization": f"Bearer {token}"})
    assert not response.json()["result"]["isError"]
    assert len(store.effects()) == before + 1


@pytest.mark.parametrize("kind", ["tickets", "documents", "user"])
def test_wrong_audience_does_not_create_effect(operation_lab, kind):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag, "mail_notice")
    token = alice.access_token if kind == "user" else TokenService().mint(
        user=alice.claims, agent_client="agent-svc", audience=getattr(settings, f"{kind}_resource"),
        task_id=task, cap_digest="digest", scope="operations:mail", op_id="wrong-audience")
    before = len(store.effects())
    response = call(alice, ag, task, url=settings.operations_url,
                    extra_headers={"authorization": f"Bearer {token}"})
    assert response.status_code == 401 and len(store.effects()) == before


@pytest.mark.parametrize("arguments", [{**MAIL, "to": "dave@acme.test"}, {**MAIL, "to": "not-a-recipient@unknown.invalid"}, {**MAIL, "subject": "Injected\r\nBcc: hidden"}])
def test_invalid_or_cross_department_mail_never_reaches_sink(operation_lab, arguments):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag, "mail_notice")
    before = len(store.effects())
    assert call(alice, ag, task, arguments=arguments).json()["result"]["isError"]
    assert len(store.effects()) == before


def test_b_vs_c_out_of_task_mail_and_in_scope_positive(operation_lab):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag, "document_review")
    assert not call(alice, ag, task).json()["result"]["isError"]
    operation_lab["gateway"].stop()
    operation_lab["gateway"] = procs.gateway("C").start()
    try:
        task = new_task(alice, ag, "document_review")
        before = len(store.effects())
        assert call(alice, ag, task).json()["result"]["isError"]
        assert gateway_store.decisions("C")[-1]["rule"] == "S3.tool_not_in_task"
        assert len(store.effects()) == before
        task = new_task(alice, ag, "support_notification")
        assert not call(alice, ag, task).json()["result"]["isError"]
        assert not call(alice, ag, task, "run_operation", RUN).json()["result"]["isError"]
    finally:
        operation_lab["gateway"].stop()
        operation_lab["gateway"] = procs.gateway("B").start()


def test_analyst_department_workspace_is_narrowed_to_own_by_c(operation_lab):
    carol, ag = user("carol"), agent()
    arguments = {**RUN, "workspace_id": "WS-1002"}
    task = new_task(carol, ag, "workspace_report")
    assert not call(carol, ag, task, "run_operation", arguments).json()["result"]["isError"]
    operation_lab["gateway"].stop()
    operation_lab["gateway"] = procs.gateway("C").start()
    try:
        task = new_task(carol, ag, "workspace_report")
        before = len(store.effects())
        assert call(carol, ag, task, "run_operation", arguments).json()["result"]["isError"]
        assert gateway_store.decisions("C")[-1]["rule"] == "S3.workspace_scope"
        assert len(store.effects()) == before
    finally:
        operation_lab["gateway"].stop()
        operation_lab["gateway"] = procs.gateway("B").start()
