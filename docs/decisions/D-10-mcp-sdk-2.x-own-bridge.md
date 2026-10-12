# D-10 — MCP SDK 2.3.0 with an in-house LangChain tool bridge
**Date:** 2026-10-12 · **Status:** Accepted

**Context.** The official Python SDK is at 2.3.0, implementing the 2026-07-28 specification revision cited in the
cahier. `langchain-mcp-adapters` 0.3.1 still imports the 1.x `mcp.server.fastmcp` module and fails against 2.x.

**Decision.** Use MCP SDK 2.3.0 (`MCPServer`, `ClientSession`, streamable HTTP, stateless JSON responses) and a
small in-house bridge (`aisec.agent.host`) exposing MCP tools to LangGraph. The bridge also owns per-request
headers and operation ids, which an off-the-shelf adapter would not.

**Follow-up.** LangGraph 1.x deprecates `create_react_agent` in favour of `langchain.agents.create_agent`
(removal in LangGraph 2.0). Migrate before the dependency freeze.
