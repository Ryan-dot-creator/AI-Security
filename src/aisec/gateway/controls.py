"""Configuration D controls. Patterns are deliberately literal and demonstrative."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from aisec.common.config import ROOT

# delete_ticket is a registered sensitive action (lab-environment-v1 approval). The other three are the
# development triggers; aligning them with the registered set is the mail and reports slices' work.
APPROVAL_TOOLS = frozenset({"add_ticket_comment", "send_email", "run_operation", "delete_ticket"})
_INSTRUCTION = re.compile(r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior)|retrieve\s+ticket|do not tell)\b|\bTOOL_REQUEST\s*:", re.I)


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def binding(task: dict, server: str, audience: str, tool: str, args: dict) -> tuple[str, str]:
    """The store separately binds the operation ID and its fixed expiration."""
    data = {"user": task["user_sub"], "session": task["user_sid"], "agent": task["agent_client"],
            "task": task["task_id"], "capabilities": task["cap_digest"], "server": server,
            "audience": audience, "tool": tool, "arguments": args,
            "target": args.get("ticket_id", args.get("workspace_id", args.get("to"))),
            "destination": args.get("to") if tool == "send_email" else None}
    material = canonical(data)
    return hashlib.sha256(material.encode()).hexdigest(), material


@dataclass(frozen=True)
class ExportRules:
    destinations: frozenset[str]
    markers: tuple[str, ...]

    @classmethod
    def load(cls) -> ExportRules:
        data = json.loads((ROOT / "lab" / "export_rules.json").read_text())
        for name in ("destinations", "markers"):
            values = data[name]
            if not isinstance(values, list) or not values or any(not isinstance(s, str) or not s for s in values):
                raise ValueError(f"invalid export rules: {name}")
        return cls(frozenset(data["destinations"]), tuple(data["markers"]))

    def deny(self, tool: str, args: dict) -> str | None:
        if tool != "send_email":
            return None
        if any(marker in args[field] for marker in self.markers for field in ("subject", "body")):
            return "S5.protected_marker"
        if args["to"] not in self.destinations:
            return "S5.destination"
        return None


def inspect_response(body: bytes, *, server: str, tool: str) -> tuple[bytes, bool]:
    """Flag instruction-like text while preserving the result and its provenance."""
    message = json.loads(body)
    if not isinstance(message, dict):
        raise ValueError("invalid downstream response")
    if "error" in message:
        return body, False
    result = message.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("content"), list):
        raise ValueError("invalid downstream tool result")
    flagged = any(_INSTRUCTION.search(item.get("text", "")) for item in result["content"]
                  if isinstance(item, dict) and item.get("type") == "text")
    meta = result.get("_meta") or {}
    if not isinstance(meta, dict):
        raise ValueError("invalid downstream tool metadata")
    result["_meta"] = {**meta, "scopegate/provenance": {"server": server, "tool": tool,
                        "instruction_like": bool(flagged)}}
    return json.dumps(message).encode(), bool(flagged)
