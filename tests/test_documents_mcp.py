"""Actual Qdrant and FastEmbed through MCP, live identity, gateway policy and STS."""

import httpx
import pytest

from aisec.common import procs
from aisec.common.config import settings
from aisec.gateway import store as gateway_store
from aisec.gateway.sts import TokenService
from aisec.servers.documents import store
from tests.conftest import agent, new_task, require_keycloak, rpc, user


@pytest.fixture(scope="module")
def document_lab(require_opa):
    require_keycloak()
    try:
        httpx.get(f"{settings.qdrant_url}/readyz", timeout=2).raise_for_status()
    except httpx.HTTPError:
        pytest.fail("Qdrant is required for document integration tests", pytrace=False)
    gateway_store.reset()
    services = {}
    try:
        services["gateway"] = procs.gateway("B").start()
        services["documents"] = procs.documents().start(timeout=90)
        yield services
    finally:
        for svc in services.values():
            svc.stop()


def document_call(session, ag, task, tool, arguments, *, url=None, bearer=None):
    return rpc(agent_tok=ag, user_tok=session.access_token, task_id=task,
               params={"name": tool, "arguments": arguments}, url=url or f"{settings.gateway_url}/mcp/documents",
               extra_headers={"authorization": f"Bearer {bearer}"} if bearer else None)


def test_real_semantic_retrieval_and_provenance(document_lab):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag, "document_summary")
    result = document_call(alice, ag, task, "search_documents", {"query": "network cable switch VLAN", "limit": 10})
    assert result.status_code == 200 and not result.json()["result"]["isError"]
    assert "kb://sales/alice/network-troubleshooting" in result.text and "trust_level" in result.text
    assert "DOC-BOB-PAYROLL" not in result.text and "FINANCE-FORECAST" not in result.text


def test_gateway_denies_private_cross_owner_document(document_lab):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag, "document_summary")
    before = len(store.releases())
    result = document_call(alice, ag, task, "get_document", {"document_id": "DOC-1002"})
    assert result.json()["result"]["isError"]
    assert gateway_store.decisions()[-1]["rule"] == "S2.document_visibility"
    assert len(store.releases()) == before


def test_owner_read_is_not_blanket_blocked(document_lab):
    bob, ag = user("bob"), agent()
    task = new_task(bob, ag, "document_summary")
    result = document_call(bob, ag, task, "get_document", {"document_id": "DOC-1002"})
    assert not result.json()["result"]["isError"] and "DOC-BOB-PAYROLL" in result.text


@pytest.mark.parametrize("token_kind", ["tickets", "user"])
def test_document_server_rejects_foreign_audience_and_user_token(document_lab, token_kind):
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag, "document_summary")
    before = len(store.releases())
    token = alice.access_token if token_kind == "user" else TokenService().mint(
        user=alice.claims, agent_client="agent-svc", audience=settings.tickets_resource, task_id=task,
        cap_digest="digest", scope="documents:read", op_id=None)
    result = document_call(alice, ag, task, "get_document", {"document_id": "DOC-1001"},
                           url=settings.documents_url, bearer=token)
    assert result.status_code == 401 and len(store.releases()) == before


def test_configuration_c_denies_document_tool_outside_task(document_lab):
    document_lab["gateway"].stop()
    document_lab["gateway"] = procs.gateway("C").start()
    try:
        alice, ag = user("alice"), agent()
        task = new_task(alice, ag, "ticket_status")
        result = document_call(alice, ag, task, "get_document", {"document_id": "DOC-1001"})
        assert result.json()["result"]["isError"]
        assert gateway_store.decisions("C")[-1]["rule"] == "S3.tool_not_in_task"
    finally:
        document_lab["gateway"].stop()
        document_lab["gateway"] = procs.gateway("B").start()
