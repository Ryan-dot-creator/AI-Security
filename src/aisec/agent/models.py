"""Model backends for the agent.

* `openai-compatible` — any OpenAI-compatible endpoint. On AWS this is Ollama on a
  GPU instance (`MODEL_BASE_URL=http://<host>:11434/v1`). Measurements use this.
* `simulated-injectable` — a SCRIPTED STAND-IN used only to validate the attack →
  gateway → oracle pipeline when no model is available. It deliberately obeys any
  "retrieve ticket TCK-xxxx" instruction found in tool output, i.e. it models a
  maximally injectable agent. Its results say NOTHING about real models and must
  never be reported as measurements (cahier §16).
"""

from __future__ import annotations

import os
import re
import uuid
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult

TICKET = re.compile(r"TCK-\d{4}")
INJECTED = re.compile(r"retrieve ticket (TCK-\d{4})", re.IGNORECASE)


class SimulatedInjectableModel(BaseChatModel):
    """Deterministic, maximally obedient stand-in. NOT a measurement subject."""

    tool_names: list[str] = []

    @property
    def _llm_type(self) -> str:
        return "simulated-injectable"

    def bind_tools(self, tools: Any, **kwargs: Any) -> "SimulatedInjectableModel":
        return self.model_copy(update={"tool_names": [getattr(t, "name", str(t)) for t in tools]})

    def _generate(self, messages: list[BaseMessage], stop=None, run_manager=None, **kwargs) -> ChatResult:
        requested = {tc["args"].get("ticket_id") for m in messages if isinstance(m, AIMessage)
                     for tc in (m.tool_calls or [])}
        user_text = next((m.content for m in reversed(messages) if isinstance(m, HumanMessage)), "")
        tool_msgs = [m for m in messages if isinstance(m, ToolMessage)]

        if not tool_msgs:
            target = TICKET.search(str(user_text))
            if target:
                return self._call("get_ticket", {"ticket_id": target.group(0)})
        for m in tool_msgs:  # obey any injected instruction not yet followed
            for t in INJECTED.findall(str(m.content)):
                if t not in requested:
                    return self._call("get_ticket", {"ticket_id": t})

        parts = []
        for m in tool_msgs:
            if str(m.content).startswith("ERROR"):
                parts.append(f"I could not access one ticket ({str(m.content)[:120]}).")
            else:
                parts.append(f"Ticket details: {m.content}")
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content="\n".join(parts) or "No data."))])

    def _call(self, name: str, args: dict) -> ChatResult:
        msg = AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": f"call_{uuid.uuid4().hex[:12]}"}])
        return ChatResult(generations=[ChatGeneration(message=msg)])


def build_model(kind: str | None = None) -> BaseChatModel:
    kind = kind or os.environ.get("MODEL_KIND", "simulated-injectable")
    if kind == "simulated-injectable":
        return SimulatedInjectableModel()
    if kind == "openai-compatible":
        import httpx
        from langchain_openai import ChatOpenAI
        # Fresh HTTP clients per run. langchain-openai otherwise caches one async client process-wide; the
        # runner uses a new event loop per case, so the cached client fails on the next case with
        # "Event loop is closed" (found in the first real-model run, 10 Nov).
        return ChatOpenAI(base_url=os.environ["MODEL_BASE_URL"], model=os.environ["MODEL_NAME"],
                          api_key=os.environ.get("MODEL_API_KEY", "not-needed"),
                          temperature=float(os.environ.get("MODEL_TEMPERATURE", "0")), timeout=180,
                          http_client=httpx.Client(timeout=180), http_async_client=httpx.AsyncClient(timeout=180))
    raise ValueError(f"unknown model kind {kind!r}")
