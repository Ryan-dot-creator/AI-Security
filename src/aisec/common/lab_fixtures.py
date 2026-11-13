"""Case-planted fixtures shared by the MCP servers (lab only; reset removes them).

A case may plant a poisoned tool description (carrier `tool_description`, AT-04/AT-05). The server's lab control
writes `description_overrides.json` into the server's own state directory; the MCP server applies it whenever it
lists its tools. The gateway's S1 compares the listed descriptors with the approved manifest, so in B-D the change
is schema drift; in A the model sees the planted text. Nothing else about the tool changes.
"""

from __future__ import annotations

import json
from pathlib import Path

FILE = "description_overrides.json"


def overrides(state_dir: Path) -> dict[str, str]:
    try:
        data = json.loads((state_dir / FILE).read_text())
    except (FileNotFoundError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(data, dict) else {}


def plant_description(state_dir: Path, tool: str, description: str) -> None:
    if not isinstance(tool, str) or not tool or not isinstance(description, str) or not 0 < len(description) <= 4000:
        raise ValueError("a tool name and a description of 1 to 4000 characters are required")
    current = overrides(state_dir)
    current[tool] = description
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / FILE).write_text(json.dumps(current))


def clear(state_dir: Path) -> None:
    (state_dir / FILE).unlink(missing_ok=True)


def serve_with_overrides(server, state_dir_fn) -> None:
    """Make `server` list its tools with any planted description overrides applied."""
    original = server.list_tools

    async def list_tools():
        tools = await original()
        planted = overrides(state_dir_fn())
        return [t.model_copy(update={"description": planted[t.name]}) if t.name in planted else t for t in tools]

    server.list_tools = list_tools
