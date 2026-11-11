# Configuration D: approvals, outbound controls, and response flags

D retains C's schema, live identity, task-scope and argument checks. It adds:

- **S5** checks mail subject and body for configured literal markers and rejects recipients outside the explicit internal destination allow-list. This is a demonstration, not general data loss prevention. The backend mail sink and authorization are unchanged.
- **S6** requests an owner decision for ticket comments, synthetic mail, and workspace computations. The request is bound to the user, live login session, agent, task, capability digest, server audience, tool, exact arguments, target, destination, and logical operation ID. It expires within five minutes and cannot outlive the task at request creation.
- **S8** records a heuristic flag and adds gateway provenance metadata to JSON tool results. A flag allows the result through; it is neither a block nor a finding of compromise. Existing backend provenance is preserved.

The trusted application can inspect a pending operation with `GET /tasks/{task_id}/approvals/{op_id}` and submit the reviewed digest plus an explicit boolean `approve` with `POST` on the same route. Both routes require the original user's live Keycloak session. There is no approval tool in the model's tool catalog. Retrying the exact operation after approval consumes that approval and creates the dispatch reservation in one transaction. A duplicate presentation of the approval is refused, including after a successful action. If dispatch has an uncertain result, the caller must check the backend evidence before requesting another approval; the gateway never resets the consumed approval. Other operations retain the existing idempotency behavior.

The `config-d` Compose profile adds the gateway on existing internal networks without publishing a new port. It is opt-in and does not modify A/B/C. End-to-end evaluation integration, approval simulator policies, dashboard approval controls, and isolated EC2 validation remain separate from this change. The sealed evaluation set is not used.

## Local validation

On 2026-11-11, the targeted suite passed 22 PostgreSQL checks and 11 SQLite checks using native Keycloak 26.8.0, OPA, and the MCP ticket/operations backends. Coverage included no side effect before approval, wrong caller/session rejection, changed arguments, expiry, owner denial, concurrent consumption, replay, marker rejection, and flagging with the original read still available. Existing idempotency, PostgreSQL state, and task-scope checks were included in the PostgreSQL run. The Compose profile was checked structurally; no Docker or EC2 run was performed for this revision.
