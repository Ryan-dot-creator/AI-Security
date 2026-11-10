"""S1: compare live MCP tool descriptors with a trusted, reviewed manifest."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path


class InvalidCatalog(ValueError):
    """Discovery did not produce a usable, complete catalog."""


class UnapprovedSchema(ValueError):
    def __init__(self, rule: str, reason: str):
        super().__init__(reason)
        self.rule = rule


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidCatalog("duplicate JSON key")
        result[key] = value
    return result


def _invalid_constant(_: str):
    raise InvalidCatalog("non-finite JSON number")


def descriptor_hash(descriptor: dict) -> str:
    """Hash the complete descriptor; JSON key order is immaterial, wording is not."""
    payload = json.dumps(descriptor, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


class ApprovedCatalogs:
    def __init__(self, servers: dict[str, dict[str, str]]):
        self._servers = servers

    @classmethod
    def load(cls, path: Path) -> ApprovedCatalogs:
        data = json.loads(path.read_bytes(), object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
        if not isinstance(data, dict) or not data:
            raise InvalidCatalog("approval manifest must map servers to tool hashes")
        for tools in data.values():
            if not isinstance(tools, dict) or not tools or any(
                not name or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
                for name, digest in tools.items()
            ):
                raise InvalidCatalog("approval manifest contains invalid tool hashes")
        return cls(data)

    def require_approval(self, server: str, tool: str | None = None) -> None:
        if server not in self._servers:
            raise UnapprovedSchema("S1.server_unapproved", "MCP server has no approved catalog")
        if tool is not None and tool not in self._servers[server]:
            raise UnapprovedSchema("S1.tool_unapproved", "MCP tool is not in the approved catalog")

    def verify(self, server: str, body: bytes, rpc_id: str | int | None) -> None:
        self.require_approval(server)
        try:
            message = json.loads(body, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
            if (not isinstance(message, dict) or message.get("jsonrpc") != "2.0"
                    or "id" not in message or type(message["id"]) is not type(rpc_id) or message["id"] != rpc_id
                    or "error" in message):
                raise InvalidCatalog("unexpected MCP discovery response")
            result = message.get("result")
            if not isinstance(result, dict) or result.get("nextCursor") is not None:
                raise InvalidCatalog("MCP discovery must return a complete catalog in one response")
            tools = result.get("tools")
            if not isinstance(tools, list):
                raise InvalidCatalog("MCP catalog has no tools list")
            seen = {}
            for entry in tools:
                name = entry.get("name") if isinstance(entry, dict) else None
                if (not isinstance(name, str) or not name or name in seen
                        or not isinstance(entry.get("inputSchema"), dict)):
                    raise InvalidCatalog("MCP catalog contains a malformed or duplicate tool")
                seen[name] = descriptor_hash(entry)
        except (ValueError, RecursionError) as exc:
            raise InvalidCatalog("invalid or incomplete MCP catalog") from exc
        if seen != self._servers[server]:
            raise UnapprovedSchema("S1.schema_drift", "live MCP catalog differs from the approved catalog")
