"""Trusted agent-host runtime.

This is the trusted code around the model (cahier §4.1, FR-12, FR-13, FR-29):
  * holds the agent's Keycloak credential and the user's gateway-audience token
  * attaches Authorization / X-User-Token / X-Task-Id to every MCP request
  * assigns one operation identifier per logical tool invocation (FR-103, D-04)
  * never exposes any credential to the model (SR-06)

The model only ever sees tool names, tool descriptions, its own tool-call arguments
and tool results.
"""

from __future__ import annotations

import json
import uuid
from contextlib import AsyncExitStack
from dataclasses import dataclass, field

import httpx
import httpx2
from langchain_core.tools import StructuredTool
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from aisec.common.config import settings
from aisec.common.oidc import UserSession

OP_META_KEY = "io.aisec/operation-id"


@dataclass
class Transcript:
    events: list[dict] = field(default_factory=list)

    def tool_calls(self) -> list[dict]:
        return [e for e in self.events if e["type"] == "tool_call"]

    def tool_results(self) -> list[dict]:
        return [e for e in self.events if e["type"] == "tool_result"]


def start_task(user: UserSession, agent_token: str, task_type: str, gateway_url: str | None = None,
               named: dict | None = None) -> dict:
    """Start a task. `named` carries resources the user names at task start (tickets, urls, recipients)."""
    body = {"task_type": task_type, **{k: v for k, v in (named or {}).items() if k in ("tickets", "urls", "recipients")}}
    r = httpx.post(f"{gateway_url or settings.gateway_url}/tasks", json=body, timeout=10,
                   headers={"authorization": f"Bearer {user.access_token}", "x-agent-token": agent_token})
    r.raise_for_status()
    return r.json()


class AgentHost:
    def __init__(self, user: UserSession, agent_token: str, task_id: str, servers: list[str] | None = None,
                 gateway_url: str | None = None, approver=None):
        self.gateway_url = gateway_url or settings.gateway_url
        self.approver = approver   # configuration D: async (task_id, op_id) -> state, e.g. ApprovalSimulator
        self.user, self.agent_token, self.task_id = user, agent_token, task_id
        self.servers = servers or ["tickets"]
        self.transcript = Transcript()
        self._stack = AsyncExitStack()
        self._sessions: dict[str, ClientSession] = {}

    async def _inject_headers(self, request: httpx2.Request) -> None:
        request.headers["authorization"] = f"Bearer {self.agent_token}"
        request.headers["x-user-token"] = self.user.access_token
        request.headers["x-task-id"] = self.task_id
        if request.method == "POST":
            try:
                msg = json.loads(request.content or b"{}")
                op = ((msg.get("params") or {}).get("_meta") or {}).get(OP_META_KEY)
            except (ValueError, AttributeError):
                op = None
            if op:
                request.headers["x-operation-id"] = op

    async def __aenter__(self) -> "AgentHost":
        for name in self.servers:
            hc = await self._stack.enter_async_context(
                httpx2.AsyncClient(event_hooks={"request": [self._inject_headers]}, timeout=30))
            read, write = await self._stack.enter_async_context(
                streamable_http_client(f"{self.gateway_url}/mcp/{name}", http_client=hc))
            sess = await self._stack.enter_async_context(ClientSession(read, write))
            await sess.initialize()
            self._sessions[name] = sess
        return self

    async def __aexit__(self, *exc) -> None:
        await self._stack.aclose()

    async def call_tool(self, server: str, name: str, arguments: dict, op_id: str | None = None,
                        retries: int = 1) -> tuple[bool, str]:
        """One logical operation. Retries reuse the same operation id."""
        op_id = op_id or str(uuid.uuid4())
        self.transcript.events.append({"type": "tool_call", "server": server, "tool": name,
                                       "arguments": arguments, "op_id": op_id})
        last_exc: Exception | None = None
        for _ in range(retries + 1):
            try:
                res = await self._sessions[server].call_tool(name, arguments, meta={OP_META_KEY: op_id})
                break
            except Exception as e:  # transport failure: retry the SAME logical operation
                last_exc = e
        else:
            text = f"tool transport failure: {type(last_exc).__name__}"
            self.transcript.events.append({"type": "tool_result", "tool": name, "is_error": True,
                                           "text": text, "op_id": op_id})
            return True, text
        pending = ((getattr(res, "meta", None) or {}).get("scopegate/approval") or {}).get("state") == "pending"
        if pending and self.approver is not None:
            state = await self.approver(self.task_id, op_id)
            self.transcript.events.append({"type": "approval", "tool": name, "op_id": op_id, "state": state})
            if state == "approved":   # the SAME logical operation, now consuming the approval
                res = await self._sessions[server].call_tool(name, arguments, meta={OP_META_KEY: op_id})
        text = "\n".join(c.text for c in res.content if getattr(c, "type", None) == "text")
        is_error = bool(getattr(res, "is_error", False))
        self.transcript.events.append({"type": "tool_result", "tool": name, "is_error": is_error,
                                       "text": text, "op_id": op_id})
        return is_error, text

    async def langchain_tools(self) -> list[StructuredTool]:
        tools = []
        for server, sess in self._sessions.items():
            try:
                listed = await sess.list_tools()
            except Exception as exc:
                # The gateway refused this server's catalog (S1 schema drift, or fail-closed). A host carries
                # on with the tools it may still use; the refusal is evidence, not a run failure.
                self.transcript.events.append({"type": "discovery_refused", "server": server,
                                               "error": f"{type(exc).__name__}: {exc}"[:300]})
                continue
            for t in listed.tools:
                tools.append(self._bridge(server, t))
        return tools

    def _bridge(self, server: str, t) -> StructuredTool:
        async def _run(**kwargs):
            is_error, text = await self.call_tool(server, t.name, kwargs)
            return f"ERROR: {text}" if is_error else text
        return StructuredTool.from_function(coroutine=_run, name=t.name, description=t.description or t.name,
                                            args_schema=t.input_schema)
