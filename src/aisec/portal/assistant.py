"""The AI assistant inside the portal: one declared task per request, run by the trusted agent host.

Exactly the path the evaluation measures: user session -> declared task -> LangGraph agent -> MCP through the
selected gateway. The portal adds only what a real application adds: it shows the agent's tool calls as they
happen and, in configuration D, asks the signed-in user to approve or refuse a sensitive action through the
gateway's own approval API.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field

import httpx
from langchain_core.messages import AIMessage, HumanMessage
from langgraph.prebuilt import create_react_agent

from aisec.agent.host import AgentHost, start_task
from aisec.agent.models import build_model
from aisec.agent.run import SYSTEM
from aisec.common.oidc import UserSession

APPROVAL_WAIT_S = 180
PORTAL_SYSTEM = (
    SYSTEM + " You can also explain what you do. Only use tools when they help answer the request. "
    "Summarize ticket details in plain language with ticket IDs and statuses, rather than dumping JSON. "
    "If you could not retrieve a record or make a change, say so. Never invent ticket data."
)


def normalized_prompt(prompt: str) -> str:
    return " ".join(prompt.casefold().strip().rstrip(".?!").split())


def introduction(prompt: str) -> str | None:
    if normalized_prompt(prompt) in {
        "hi", "hello", "hey", "good morning", "good afternoon", "who are you",
        "what can you do", "how can you help", "what do you do",
    }:
        return "Hi, I’m the ACME helpdesk assistant. I can help you check your tickets or find support information. Try asking me to list your tickets."
    return None


def model_prompt(run: Run) -> str:
    if run.model_kind == "simulated-injectable" and run.task_type == "ticket_status" and normalized_prompt(run.prompt) in {
        "list my tickets", "show my tickets", "show me my tickets", "what are my tickets",
    }:
        # Keep the shared evaluation model unchanged. This is the portal's benign rehearsal request.
        return 'List my tickets.\nTOOL_REQUEST: {"tool":"list_my_tickets","arguments":{}}'
    return run.prompt


@dataclass
class Run:
    owner: str                     # user sub
    config: str
    task_type: str
    named: dict
    prompt: str
    model_kind: str
    gateway_url: str
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    started: float = field(default_factory=time.time)
    status: str = "starting"       # starting | running | waiting_approval | done | error
    task: dict | None = None
    host: AgentHost | None = None
    final: str | None = None
    error: str | None = None
    pending: dict | None = None    # the approval the owner is being asked for
    approvals: list = field(default_factory=list)
    _decision: asyncio.Future | None = None

    def view(self, diagnostics: bool = False) -> dict:
        transcript = list(self.host.transcript.events) if self.host and diagnostics else []
        return {"id": self.id, "status": self.status, "config": self.config, "task_type": self.task_type,
                "named": self.named, "prompt": self.prompt, "model_kind": self.model_kind, "started": self.started,
                "task_id": (self.task or {}).get("task_id"),
                "capabilities": (self.task or {}).get("capabilities"), "transcript": transcript,
                "pending": self.pending, "approvals": self.approvals, "final": self.final, "error": self.error}

    def decide(self, op_id: str, approve: bool) -> bool:
        if self.pending and self.pending["op_id"] == op_id and self._decision and not self._decision.done():
            self._decision.set_result(bool(approve))
            return True
        return False


async def execute(run: Run, user: UserSession, agent_token: str) -> None:
    """Run the task to its end. Every failure ends in run.status == "error" with a readable message."""

    async def approver(task_id: str, op_id: str) -> str:
        headers = {"authorization": f"Bearer {user.access_token}"}
        path = f"{run.gateway_url}/tasks/{task_id}/approvals/{op_id}"
        async with httpx.AsyncClient(timeout=20) as client:
            review = (await client.get(path, headers=headers)).raise_for_status().json()
            if review.get("state") != "pending":
                return review.get("state")
            # The browser gets what the owner must judge, not the gateway's whole binding record.
            action = {key: review["action"].get(key) for key in ("tool", "arguments")}
            run._decision = asyncio.get_running_loop().create_future()
            run.pending = {"op_id": op_id, "action": action, "expires_at": review.get("expires_at")}
            run.status = "waiting_approval"
            try:
                approve = await asyncio.wait_for(run._decision, APPROVAL_WAIT_S)
            except asyncio.TimeoutError:
                run.approvals.append({"op_id": op_id, "action": action, "decision": None, "state": "unanswered"})
                return "unanswered"
            finally:
                run.pending, run.status = None, "running"
            r = await client.post(path, headers=headers, json={"digest": review["digest"], "approve": approve})
            state = r.json().get("state") if r.status_code == 200 else f"refused ({r.status_code})"
            run.approvals.append({"op_id": op_id, "action": action, "decision": approve, "state": state})
            return state

    try:
        run.task = await asyncio.to_thread(start_task, user, agent_token, run.task_type, run.gateway_url, run.named)
        servers = run.task["capabilities"].get("servers", ["tickets"])
        async with AgentHost(user, agent_token, run.task["task_id"], gateway_url=run.gateway_url, approver=approver,
                             servers=servers) as host:
            run.host, run.status = host, "running"
            tools = await host.langchain_tools()
            agent = create_react_agent(build_model(run.model_kind), tools, prompt=PORTAL_SYSTEM)
            out = await agent.ainvoke({"messages": [HumanMessage(model_prompt(run))]}, config={"recursion_limit": 14})
            run.final = next((str(m.content) for m in reversed(out["messages"])
                              if isinstance(m, AIMessage) and m.content), "")
        if run.model_kind == "simulated-injectable" and run.final == "No data.":
            run.final = "This scripted rehearsal only handles the preset examples or a ticket number. Try an example below."
        run.status = "done"
    except httpx.HTTPStatusError as exc:
        detail = exc.response.text[:300] if exc.response is not None else ""
        run.error, run.status = f"The gateway refused to start this task: {detail}", "error"
    except Exception as exc:   # shown to the user; the portal keeps running
        run.error, run.status = f"{type(exc).__name__}: {exc}"[:500], "error"
