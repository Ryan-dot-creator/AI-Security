# M3 — S1 approved MCP tool schemas

This change implements the tickets-server path for FR-30 and AC-08. Configurations
B and C use S1. Configuration A retains its existing authentication, binding and
backend authorization, with S1 disabled for the comparison.

## What is checked

The gateway loads `lab/approved_mcp_tools.json` from trusted local configuration
at startup. It contains a SHA-256 fingerprint for each approved tool, keyed by
server and tool name. Hashes cover the full MCP descriptor, including its
description and argument schema. JSON object key order and tool list order do
not affect the comparison.

1. On `tools/list`, the gateway verifies the exact response before returning it
   to the agent. An added, missing or changed tool blocks the catalog. Protected
   discovery must receive the complete response within `STAGE_TIMEOUT_S`;
   a timeout returns HTTP 503 and is recorded as a schema-check error.
2. On `tools/call`, it checks the tool name and obtains a fresh catalog before
   reserving or forwarding the operation. An approval from earlier discovery
   does not permit a tool call after a schema change.
3. Audit records distinguish an unapproved tool or drift (`S1.*`, decision)
   from incomplete, invalid or unavailable discovery
   (`failclosed.schema_check`, error). Discovery errors cannot produce a
   tool side effect and do not consume the operation ID.

The initial fingerprints come from the checked-out tickets server using the
project's pinned MCP SDK, without contacting a deployed service:

```bash
.venv/bin/python - <<'PY'
import asyncio
import json
from aisec.gateway.schema_integrity import descriptor_hash
from aisec.servers.tickets.server import build_server

tools = asyncio.run(build_server().list_tools())
print(json.dumps({"tickets": {
    tool.name: descriptor_hash(tool.model_dump(mode="json", by_alias=True, exclude_none=True))
    for tool in tools
}}, indent=2, sort_keys=True))
PY
```

When a change is intended, review the trusted server source and the resulting
manifest diff together. Never repin from the running server to clear a denial.
Deploy the reviewed manifest with the gateway; `APPROVED_MCP_TOOLS_FILE` can
point to a different trusted file. Add a reviewed entry before enabling S1 for
another MCP server.

## Verification and limits

`tests/test_schema_integrity.py` exercises the HTTP proxy with controlled MCP
catalog responses, including a description change after successful discovery.
It checks that a rejected call never reaches the backend, that a poisoned
catalog is not returned, that the A baseline remains a passthrough for schema
checks, and that incomplete or unavailable discovery is an error.

Run the focused tests with `.venv/bin/python -m pytest -q tests/test_schema_integrity.py`.
With local Keycloak 26.8.0 running, use
`AISEC_REQUIRE_LAB=1 .venv/bin/python -m pytest -rs` for the full suite.

The current lab uses a single-page JSON tool catalog; a paginated response is
rejected as incomplete. The live recheck adds one MCP request per protected call;
record `schema_ms` with the gateway timings during the final benchmark. Discovery
and execution are separate requests, so this check does not attest to server
code or guarantee an atomic check-and-call against a compromised server. Report
schema drift separately from oracle-confirmed attack effects (EV-38).
