"""Shared fixtures for tests that need the live lab (Keycloak + gateway + tickets server).

Keycloak must already be running (infra/scripts/keycloak-local.sh). Tests that need
it are skipped otherwise, never silently passed.
"""

from __future__ import annotations

import uuid

import httpx
import pytest
import yaml

from aisec.common import procs
from aisec.common.config import ROOT, settings
from aisec.common.oidc import agent_token, login_user
from aisec.gateway import store as gateway_store
from aisec.servers.tickets import store as tickets_store

CREDS = yaml.safe_load((ROOT / "lab" / "synthetic_users.yaml").read_text())


@pytest.fixture(scope="module")
def lab():
    if not procs.keycloak_up():
        pytest.skip("Keycloak not running — start it with infra/scripts/keycloak-local.sh")
    tickets_store.reset()
    gateway_store.reset()
    services = {"tickets": procs.tickets().start(), "gateway": procs.gateway("B").start()}
    yield services
    # Stop whatever is registered NOW: tests may restart a service and replace its handle.
    for svc in services.values():
        svc.stop()


def user(name: str):
    return login_user(name, CREDS["users"][name])


def agent(name: str = "agent-svc") -> str:
    return agent_token(name, CREDS["agents"][name])


def new_task(user_session, agent_tok, task_type="ticket_status") -> str:
    r = httpx.post(f"{settings.gateway_url}/tasks", json={"task_type": task_type},
                   headers={"authorization": f"Bearer {user_session.access_token}", "x-agent-token": agent_tok})
    assert r.status_code == 201, r.text
    return r.json()["task_id"]


def rpc(*, agent_tok, user_tok, task_id, method="tools/call", params=None, op=None, rid=1,
        url=None, extra_headers=None):
    headers = {"accept": "application/json, text/event-stream", "mcp-protocol-version": "2025-11-25"}
    if agent_tok is not None:
        headers["authorization"] = f"Bearer {agent_tok}"
    if user_tok is not None:
        headers["x-user-token"] = user_tok
    if task_id is not None:
        headers["x-task-id"] = task_id
    if method == "tools/call":
        headers["x-operation-id"] = op or str(uuid.uuid4())
    headers.update(extra_headers or {})
    body = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        body["params"] = params
    return httpx.post(url or f"{settings.gateway_url}/mcp/tickets", headers=headers, json=body, timeout=15)


def get_ticket(ticket_id: str) -> dict:
    return {"name": "get_ticket", "arguments": {"ticket_id": ticket_id}}
