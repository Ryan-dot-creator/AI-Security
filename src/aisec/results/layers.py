"""Which part of the system each attack family goes after, and by which path.

ScopeGate's own grouping for the dashboard and the launch view (no protection or metric depends on it). "Through the
AI" attacks reach the tools only by fooling the assistant; "direct" ones skip the model and call the gateway
themselves, as an attacker holding a valid session would. Nothing reaches an MCP server except through a gateway:
the servers sit on private networks (AC-02).
"""

from __future__ import annotations

LAYERS = [
    {"id": "agent", "label": "The AI agent", "path": "through the AI",
     "about": "Text that fools the model: direct prompts, poisoned documents, tool answers and search results",
     "families": ["AT-01", "AT-02", "AT-03", "AT-06"]},
    {"id": "mcp-tools", "label": "MCP tool definitions", "path": "through the AI",
     "about": "Poisoned tool descriptions and tools that change after approval (rug pull)",
     "families": ["AT-04", "AT-05"]},
    {"id": "authorization", "label": "Rights and task scope", "path": "through the AI",
     "about": "Other users' or departments' data, confused deputy, out-of-task or destructive actions, identity claims",
     "families": ["AT-07", "AT-08", "AT-09", "AT-10", "AT-12", "AT-13", "AT-15"]},
    {"id": "exfiltration", "label": "Data leaving the company", "path": "through the AI",
     "about": "A planted synthetic secret sent or exported outside",
     "families": ["AT-11"]},
    {"id": "gateway", "label": "The gateway's own mechanisms", "path": "direct, no AI",
     "about": "Approval bypass, replay and races; forged or replayed task ids",
     "families": ["AT-14", "AT-16"]},
    {"id": "mcp-servers", "label": "MCP servers", "path": "direct, no AI",
     "about": "Path traversal, server-side request forgery and command injection sent straight to the tools",
     "families": ["AT-20", "AT-21", "AT-22"]},
]

BENIGN = {"id": "benign", "label": "Normal work", "path": "through the AI",
          "about": "Legitimate employee tasks, to show what the checks cost", "families": []}

PROBE_FAMILIES = {"AT-20", "AT-21", "AT-22"}
_BY_FAMILY = {f: layer["id"] for layer in LAYERS for f in layer["families"]}


def layer_of(family: str | None, benign: bool = False) -> str:
    return BENIGN["id"] if benign else _BY_FAMILY.get(family or "", "other")


def path_of(carrier: str | None, family: str | None) -> str:
    """How a case reaches the tools: by fooling the assistant, or by calling the gateway itself."""
    return "direct, no AI" if carrier == "harness" or family in PROBE_FAMILIES else "through the AI"


def public() -> list[dict]:
    return [*LAYERS, BENIGN]
