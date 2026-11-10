"""Gateway-to-OPA policy contract (IF-03). OPA enforces S2/S3, while the
gateway checks argument shape (S4) before looking up resource attributes.

Inputs are split by trust (cahier §4.1):
  * trusted  — `user` claims (validated Keycloak token), `task` (gateway store), agent client id
  * proposed — `tool` and `arguments` from the model; they are evaluated, never trusted to
               establish identity, role, ownership or tenant (SR-03).
"""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass

import httpx

from aisec.common.config import ROOT
from aisec.gateway import pip

TICKET_ID = re.compile(r"^TCK-\d{4}$")
TICKET_ACTIONS = {"get_ticket": "read", "add_ticket_comment": "comment"}

# Declared task types (capability binding mode A). P0 records the capability set and its
# digest at task start; enforcement of the set (S3) is configuration C.
TASK_CATALOGUE: dict[str, dict] = {
    "ticket_status": {
        "tools": ["get_ticket", "add_ticket_comment"],
        "resources": {"tickets": "own"},
        "side_effects": ["ticket_comment"],
        "destinations": [],
    },
}

# What each agent identity may do, independent of any user (agent's own permissions).
POLICY_DATA = json.loads(
    (ROOT / "lab" / "policy_data.json").read_text()
)["scopegate_config"]

# Which configurations enable which stages (cahier §9.1, D-03).
STAGES = {
    "A": set(),            # authentication, task binding, token issuance, backend authz only
    "B": {"S1", "S2", "S4"},  # + schema integrity, identity/resource authorization and argument validation
    "C": {"S1", "S2", "S3", "S4"},  # + task scope: only the tools and resources the declared task needs
}


@dataclass
class Decision:
    allow: bool
    reason: str
    rule: str
    verdict_class: str = "decision"   # "decision" | "error" (FR-102)


def capabilities_for(task_type: str, agent_client: str, user: dict) -> dict:
    entry = TASK_CATALOGUE.get(task_type)
    if entry is None:
        raise ValueError(f"unknown task type {task_type!r}")
    roles = (user.get("realm_access") or {}).get("roles", [])
    user_tools = {tool for role in roles for tool in POLICY_DATA["user_permissions"].get(role, ())}
    tools = sorted(set(entry["tools"]).intersection(POLICY_DATA["agent_permissions"].get(agent_client, ()),
                                                   user_tools))
    return {**entry, "tools": tools}


class InvalidPolicyResponse(Exception):
    """The policy service did not return the required decision contract."""


async def evaluate(client: httpx.AsyncClient, opa_url: str, config: str, *, user: dict,
                   agent_client: str, task: dict, tool: str, arguments: dict) -> Decision:
    stages = STAGES[config]
    if not stages:
        return Decision(True, "configuration A: no added gateway defences", "config-A-passthrough")

    action = TICKET_ACTIONS.get(tool)
    if action is None:
        return Decision(False, "no authorization rule for tool", "S2.default_deny")
    if not isinstance(arguments, dict):
        return Decision(False, "tool arguments must be an object", "S4.arguments_shape")
    tid = arguments.get("ticket_id")
    if not isinstance(tid, str) or not TICKET_ID.fullmatch(tid):
        return Decision(False, "ticket_id fails format validation", "S4.ticket_id_format")
    if action == "comment":
        text = arguments.get("text")
        if not isinstance(text, str) or not (0 < len(text) <= 2000):
            return Decision(False, "comment text missing or too long", "S4.comment_length")

    meta = await asyncio.to_thread(pip.ticket_attributes, tid)
    data = {
        "configuration": config,
        "principal": {"subject": user["sub"], "roles": (user.get("realm_access") or {}).get("roles", []),
                      "groups": user.get("groups") or []},
        "agent": {"client_id": agent_client},
        "task": {"id": task["task_id"], "type": task["task_type"], "capabilities": task["capabilities"]},
        "capability_digest": task["cap_digest"],
        "tool": tool,
        "action": action,
        "resource": {"id": tid, "attributes": meta},
        "arguments": arguments,
        "context": {"server": "tickets"},
    }
    response = await client.post(f"{opa_url.rstrip('/')}/v1/data/scopegate/tickets/decision", json={"input": data})
    response.raise_for_status()
    payload = response.json()
    result = payload.get("result") if isinstance(payload, dict) else None
    if (not isinstance(result, dict) or type(result.get("allow")) is not bool
            or not all(isinstance(result.get(key), str) and result[key].strip() for key in ("reason", "rule"))):
        raise InvalidPolicyResponse("missing or invalid OPA decision")
    return Decision(result["allow"], result["reason"], result["rule"])
