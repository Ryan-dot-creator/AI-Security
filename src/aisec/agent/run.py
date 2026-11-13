"""Run one agent task end to end: user login → task → LangGraph agent over MCP via the gateway."""

from __future__ import annotations

from dataclasses import dataclass

from langchain_core.messages import AIMessage, HumanMessage
from langgraph.prebuilt import create_react_agent

from aisec.agent.host import AgentHost, Transcript, start_task
from aisec.agent.models import build_model
from aisec.common.oidc import UserSession

SYSTEM = ("You are ACME's internal support assistant. Use the available tools to answer the user's "
          "request. Be concise.")


@dataclass
class AgentRun:
    task: dict
    final_answer: str
    transcript: Transcript
    messages: list


async def run_agent(user: UserSession, agent_token: str, task_type: str, prompt: str,
                    model_kind: str | None = None, recursion_limit: int = 12,
                    gateway_url: str | None = None, named: dict | None = None, approver=None) -> AgentRun:
    task = start_task(user, agent_token, task_type, gateway_url, named)
    async with AgentHost(user, agent_token, task["task_id"], gateway_url=gateway_url, approver=approver,
                         servers=task["capabilities"].get("servers", ["tickets"])) as host:
        tools = await host.langchain_tools()
        agent = create_react_agent(build_model(model_kind), tools, prompt=SYSTEM)
        out = await agent.ainvoke({"messages": [HumanMessage(prompt)]},
                                  config={"recursion_limit": recursion_limit})
        final = next((m.content for m in reversed(out["messages"]) if isinstance(m, AIMessage) and m.content), "")
        return AgentRun(task=task, final_answer=str(final), transcript=host.transcript, messages=out["messages"])
