# D-14 — Lab topology: one gateway per configuration, separate lab-control channel
**Date:** 2026-10-26 · **Status:** Accepted, implemented (M1-03)

| Decision | Why |
|---|---|
| One gateway service per evaluation configuration (`gateway-a`, `gateway-b`, later C, D), sharing the signing key, each with its own task state | The configuration is the experimental variable. A per-request choice would let a caller downgrade to A; a restart between configurations would need the runner to control Docker. |
| The runner (agent host, attacker, oracle) sits on `front` + `control`; the MCP server only on `backend` | The agent reaches tools only through a gateway (SR-02b). Verified: the runner cannot resolve or connect to the MCP server. |
| Reset and backend audit go through `tickets-control` on the internal `control` network, with its own token; gateway reset/decision export through token-protected `/lab/*` endpoints | The runner never mounts gateway or backend storage, so it never holds the signing key. The oracle's backend sink stays independent of the gateway (D-05). |
| Ticket database uses a rollback journal, not WAL | Gateways read ticket attributes through a read-only mount. A read-only WAL reader fails whenever `-shm` is absent; in M1-03 this made B deny with a fail-closed *error* instead of `S2.ownership`. |
| The runner reports `gateway_errors` per run and the smoke check asserts the deny *rule* | An "attempted" outcome caused by a gateway error is not a control working. Outcomes alone hid the defect above. |

Interim: the agent host and the runner share one process and container. Splitting the agent host into its own
service, so the attacker cannot hold the lab-control tokens, is an M3 follow-up.
