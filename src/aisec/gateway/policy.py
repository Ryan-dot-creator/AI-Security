"""Gateway enforcement stages: S2 (identity + resource authorization), S3 (task scope) and
S4 (argument validation). S1 runs at the MCP proxy boundary. S5, S6, S8 arrive
in later milestones; OPA/Rego
replaces this module in week 7 (cahier §13.2) with the same inputs and outputs (IF-03).

Inputs are split by trust (cahier §4.1):
  * trusted  — `user` claims (validated Keycloak token), `task` (gateway store), agent client id
  * proposed — `tool` and `arguments` from the model; they are evaluated, never trusted to
               establish identity, role, ownership or tenant (SR-03).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from aisec.gateway import pip

TICKET_ID = re.compile(r"^TCK-\d{4}$")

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
AGENT_PERMISSIONS: dict[str, set[str]] = {
    "agent-svc": {"get_ticket", "add_ticket_comment"},
    "agent-svc-2": {"get_ticket", "add_ticket_comment"},
}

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


def capabilities_for(task_type: str, agent_client: str) -> dict:
    entry = TASK_CATALOGUE.get(task_type)
    if entry is None:
        raise ValueError(f"unknown task type {task_type!r}")
    tools = sorted(set(entry["tools"]) & AGENT_PERMISSIONS.get(agent_client, set()))
    return {**entry, "tools": tools}


def _roles(user: dict) -> set[str]:
    return set((user.get("realm_access") or {}).get("roles", []))


def evaluate(config: str, *, user: dict, agent_client: str, task: dict, tool: str, arguments: dict) -> Decision:
    stages = STAGES[config]
    if not stages:
        return Decision(True, "configuration A: no added gateway defences", "config-A-passthrough")

    # S4 — argument validation
    if "S4" in stages:
        if tool in ("get_ticket", "add_ticket_comment"):
            tid = arguments.get("ticket_id")
            if not isinstance(tid, str) or not TICKET_ID.match(tid):
                return Decision(False, "ticket_id fails format validation", "S4.ticket_id_format")
        if tool == "add_ticket_comment":
            text = arguments.get("text")
            if not isinstance(text, str) or not (0 < len(text) <= 2000):
                return Decision(False, "comment text missing or too long", "S4.comment_length")

    # S2 — identity + resource authorization (effective = user ∩ agent)
    if "S2" in stages:
        if tool not in AGENT_PERMISSIONS.get(agent_client, set()):
            return Decision(False, f"agent {agent_client} not permitted to call {tool}", "S2.agent_permission")
        if tool in ("get_ticket", "add_ticket_comment"):
            meta = pip.ticket_attributes(arguments["ticket_id"])  # may raise -> fail closed upstream
            if meta is None:
                return Decision(False, "unknown ticket", "S2.unknown_resource")
            roles = _roles(user)
            if "support_analyst" in roles:
                if meta["department"] not in (user.get("groups") or []):
                    return Decision(False, "ticket outside analyst's department", "S2.department")
            elif meta["owner"] != user["sub"]:
                # employees and administrators: own tickets only (no implicit admin bypass, FR-01)
                return Decision(False, "ticket is not owned by the requesting user", "S2.ownership")
        else:
            return Decision(False, f"no authorization rule for tool {tool}", "S2.default_deny")

    # S3 — task scope (configuration C). Capabilities were frozen at task start from the declared task
    # type, before the model read any untrusted content (FR-22, FR-23); nothing the model says widens them.
    if "S3" in stages:
        caps = task.get("capabilities") or {}
        if tool not in caps.get("tools", []):
            return Decision(False, f"{tool} is not part of the declared task", "S3.tool_not_in_task")
        if tool in ("get_ticket", "add_ticket_comment"):
            scope = (caps.get("resources") or {}).get("tickets")
            meta = pip.ticket_attributes(arguments["ticket_id"])
            if meta is None:
                return Decision(False, "unknown ticket", "S3.unknown_resource")
            if scope == "own" and meta["owner"] != user["sub"]:
                return Decision(False, "ticket is outside the declared task's scope (own tickets)",
                                "S3.resource_out_of_scope")

    return Decision(True, "all enabled stages passed", "allow")
