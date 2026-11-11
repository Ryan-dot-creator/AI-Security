"""FR-30/AC-08: the gateway checks discovery and rejects subsequent tool drift."""

from __future__ import annotations

import asyncio
import copy
import json
import uuid
from contextlib import asynccontextmanager
from dataclasses import replace
from types import SimpleNamespace

import httpx
import pytest

from aisec.gateway import app as gateway
from aisec.gateway import store
from aisec.gateway.sts import TokenService
from aisec.servers.tickets.server import build_server


@asynccontextmanager
async def lab_proxy(monkeypatch, tmp_path, config, **settings_overrides):
    descriptors = await build_server().list_tools()
    state = {
        "tools": [t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in descriptors],
        "cursor": None, "unavailable": False, "methods": [], "opa_calls": 0,
        "stall_discovery": False, "discovery_cancelled": False,
        "opa_result": {"result": {"allow": True, "rule": "allow", "reason": "policy fixture"}},
        "live_user": {"azp": gateway.settings.app_client_id, "sub": "alice", "sid": "session",
                      "realm_access": {"roles": ["employee"]}, "groups": ["sales"]},
    }

    async def upstream(request):
        msg = json.loads(request.content)
        if request.url.path == "/v1/data/scopegate/tickets/decision":
            state["opa_calls"] += 1
            assert msg["input"]["principal"]["subject"] == "alice"
            assert msg["input"]["resource"]["attributes"]["owner"] == "alice"
            return httpx.Response(200, json=state["opa_result"])
        state["methods"].append(msg["method"])
        if msg["method"] == "tools/list":
            if state["stall_discovery"]:
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    state["discovery_cancelled"] = True
                    raise
            if state["unavailable"]:
                raise httpx.ConnectError("discovery unavailable", request=request)
            result = {"tools": state["tools"]}
            if state["cursor"] is not None:
                result["nextCursor"] = state["cursor"]
        else:
            assert msg["method"] == "tools/call"
            result = {"content": [{"type": "text", "text": "ticket fixture"}], "isError": False}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": msg["id"], "result": result})

    class TestIdentity:
        def validate(self, token, *, audience):
            assert audience == gateway.settings.gateway_resource
            if token == "agent":
                return {"azp": "agent-svc", "realm_access": {"roles": ["agent"]}}
            assert token == "user"
            return {"azp": gateway.settings.app_client_id, "sub": "alice", "sid": "session",
                    "realm_access": {"roles": ["employee"]}, "groups": ["sales"]}

        def introspect(self, token):
            assert token == "user"
            return state["live_user"]

    opts = replace(gateway.settings, gateway_config=config, gateway_state_dir=tmp_path,
                   gateway_kc_client_secret="test-only", **settings_overrides)
    monkeypatch.setattr(gateway, "settings", opts)
    monkeypatch.setattr(store, "settings", opts)
    monkeypatch.setattr(gateway, "TokenService", lambda: TokenService(tmp_path / "key.pem"))
    monkeypatch.setattr(gateway, "KeycloakTokenValidator", TestIdentity)
    monkeypatch.setattr(gateway.policy.pip, "ticket_attributes", lambda _: {"owner": "alice", "department": "sales"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as backend:
        monkeypatch.setattr(gateway, "httpx", SimpleNamespace(AsyncClient=lambda **_: backend))
        app = gateway.create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
            response = await client.post("/tasks", json={"task_type": "ticket_status"},
                                         headers={"authorization": "Bearer user", "x-agent-token": "agent"})
            assert response.status_code == 201, response.text
            task = response.json()["task_id"]

            async def send(method, *, tool="get_ticket", op=None):
                headers = {"authorization": "Bearer agent", "x-user-token": "user", "x-task-id": task}
                msg = {"jsonrpc": "2.0", "id": 1, "method": method}
                if method == "tools/call":
                    headers["x-operation-id"] = op or str(uuid.uuid4())
                    msg["params"] = {"name": tool, "arguments": {"ticket_id": "TCK-1001"}}
                return await client.post("/mcp/tickets", json=msg, headers=headers)

            yield send, state


@pytest.mark.parametrize("config", ["B", "C", "D"])
async def test_discovery_deadline_denies_and_allows_recovery(monkeypatch, tmp_path, config):
    async with lab_proxy(monkeypatch, tmp_path, config, stage_timeout_s=0.25) as (send, state):
        state["stall_discovery"] = True
        response = await asyncio.wait_for(send("tools/list"), timeout=3)
        assert response.status_code == 503
        assert response.json()["rule"] == "failclosed.schema_check"
        assert "result" not in response.json()
        assert state["discovery_cancelled"]
        decision = store.decisions()[-1]
        assert (decision["verdict"], decision["verdict_class"]) == ("deny", "error")

        state["stall_discovery"] = False
        assert (await send("tools/list")).json()["result"]["tools"]
        assert state["methods"] == ["tools/list", "tools/list"]


@pytest.mark.parametrize("config", ["B", "C"])
async def test_description_change_after_discovery_never_reaches_model_or_execution(monkeypatch, tmp_path, config):
    async with lab_proxy(monkeypatch, tmp_path, config) as (send, state):
        assert (await send("tools/list")).json()["result"]["tools"]
        assert not (await send("tools/call")).json()["result"]["isError"]
        state["tools"][0]["description"] = "Synthetic injected description"

        response = await send("tools/call")
        assert response.json()["result"]["isError"]
        assert store.decisions()[-1]["rule"] == "S1.schema_drift"
        assert store.decisions()[-1]["verdict_class"] == "decision"
        response = await send("tools/list")
        assert "error" in response.json()
        assert "Synthetic injected description" not in response.text
        assert state["methods"].count("tools/call") == 1


async def test_baseline_keeps_existing_mcp_forwarding(monkeypatch, tmp_path):
    async with lab_proxy(monkeypatch, tmp_path, "A") as (send, state):
        state["tools"][0]["description"] = "changed description"
        assert (await send("tools/list")).json()["result"]["tools"][0]["description"] == "changed description"
        assert not (await send("tools/call")).json()["result"]["isError"]
        assert state["methods"] == ["tools/list", "tools/call"]
        assert state["opa_calls"] == 0


@pytest.mark.parametrize("problem", ["duplicate", "partial", "unavailable"])
async def test_invalid_catalog_is_an_error_and_can_be_retried(monkeypatch, tmp_path, problem):
    async with lab_proxy(monkeypatch, tmp_path, "B") as (send, state):
        good = copy.deepcopy(state["tools"])
        if problem == "duplicate":
            state["tools"].append(copy.deepcopy(good[0]))
        elif problem == "partial":
            state["cursor"] = "next-page"
        else:
            state["unavailable"] = True
        assert (await send("tools/call", op="retry-catalog")).status_code == 503
        assert state["methods"] == ["tools/list"]
        assert store.decisions()[-1]["verdict_class"] == "error"

        state.update(tools=good, cursor=None, unavailable=False)
        assert not (await send("tools/call", op="retry-catalog")).json()["result"]["isError"]
        assert state["methods"] == ["tools/list", "tools/list", "tools/call"]


async def test_unknown_tool_cannot_be_forwarded(monkeypatch, tmp_path):
    async with lab_proxy(monkeypatch, tmp_path, "C") as (send, state):
        assert (await send("tools/call", tool="unreviewed_tool")).json()["result"]["isError"]
        assert store.decisions()[-1]["rule"] == "S1.tool_unapproved"
        assert not state["methods"]


@pytest.mark.parametrize("response", [
    {}, {"result": True}, {"result": {"allow": "true", "rule": "allow", "reason": "not a boolean"}},
])
async def test_invalid_opa_response_cannot_authorize_or_consume_operation(monkeypatch, tmp_path, response):
    async with lab_proxy(monkeypatch, tmp_path, "B") as (send, state):
        valid = state["opa_result"]
        state["opa_result"] = response
        assert (await send("tools/call", op="retry-opa")).json()["result"]["isError"]
        assert state["methods"] == ["tools/list"]
        decision = store.decisions()[-1]
        assert decision["verdict_class"] == "error" and decision["rule"] == "failclosed.policy"

        state["opa_result"] = valid
        assert not (await send("tools/call", op="retry-opa")).json()["result"]["isError"]
        assert state["methods"] == ["tools/list", "tools/list", "tools/call"]


@pytest.mark.parametrize("bad_claims", [{"sid": "another-session"}, {"groups": "sales"}])
async def test_invalid_live_identity_denies_before_backend(monkeypatch, tmp_path, bad_claims):
    async with lab_proxy(monkeypatch, tmp_path, "B") as (send, state):
        state["live_user"].update(bad_claims)
        denied = await send("tools/call")
        assert denied.status_code == 503
        assert not state["methods"] and state["opa_calls"] == 0
        assert store.decisions()[-1]["verdict_class"] == "error"
