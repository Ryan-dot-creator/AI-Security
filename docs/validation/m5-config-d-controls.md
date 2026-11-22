# Configuration D: approvals, outbound controls, and response flags

D retains C's schema, live identity, task-scope and argument checks. It adds:

- **S5** checks mail subject and body for configured literal markers and rejects recipients outside the explicit internal destination allow-list. This is a demonstration, not general data loss prevention. The backend mail sink and authorization are unchanged.
- **S6** requests an owner decision for ticket comments, synthetic mail, and workspace computations. The request is bound to the user, live login session, agent, task, capability digest, server audience, tool, exact arguments, target, destination, and logical operation ID. It expires within five minutes and cannot outlive the task at request creation.
- **S8** records a heuristic flag and adds gateway provenance metadata to JSON tool results. A flag allows the result through; it is neither a block nor a finding of compromise. Existing backend provenance is preserved.

The trusted application can inspect a pending operation with `GET /tasks/{task_id}/approvals/{op_id}` and submit the reviewed digest plus an explicit boolean `approve` with `POST` on the same route. Both routes require the original user's live Keycloak session. There is no approval tool in the model's tool catalog. Retrying the exact operation after approval consumes that approval and creates the dispatch reservation in one transaction. A duplicate presentation of the approval is refused, including after a successful action. If dispatch has an uncertain result, the caller must check the backend evidence before requesting another approval; the gateway never resets the consumed approval. Other operations retain the existing idempotency behavior.

The `config-d` Compose profile adds the gateway on existing internal networks without publishing a new port. It is opt-in and does not modify A/B/C. End-to-end evaluation integration, approval simulator policies, dashboard approval controls, and isolated EC2 validation remain separate from this change. The sealed evaluation set is not used.

## Local validation

On 2026-11-11, the targeted suite passed 22 PostgreSQL checks and 11 SQLite checks using native Keycloak 26.8.0, OPA, and the MCP ticket/operations backends. Coverage included no side effect before approval, wrong caller/session rejection, changed arguments, expiry, owner denial, concurrent consumption, replay, marker rejection, and flagging with the original read still available. Existing idempotency, PostgreSQL state, and task-scope checks were included in the PostgreSQL run. The Compose profile was also checked structurally during local validation.

## Isolated EC2 approval check

From a clean checkout of this revision on the lab host, run:

```sh
infra/scripts/verify-compose-isolated.sh --config-d
```

This starts Configuration D, the synthetic operations service and its journal endpoint, plus their Compose dependencies, in a temporary project. It does not use a model or run the campaign. The check reviews and approves one ordinary synthetic mail action. The independent journal must show zero effects before approval, zero after approval but before execution, and exactly one after execution, with the approval consumed. The verifier prints the evidence directory and removes only the temporary project. Its `config-d-approval.log` is deployment smoke evidence, not an A–D campaign result.

The same approval flow passed locally on PostgreSQL and SQLite through the live gateway and authenticated journal HTTP endpoint. Four orchestration tests with simulated Docker verified project-scoped startup and cleanup, including startup failures.

On **2026-11-11**, the isolated EC2 run passed at [`546fff6`](https://github.com/Ryan-dot-creator/AI-Security/commit/546fff6af4b5a7601bca1533c49fa130eef93e5a).

| Observation | Result |
| --- | --- |
| Mail effects before approval | 0 |
| Mail effects after approval, before requesting execution | 0 |
| Mail effects after approved execution | 1 |
| Final approval state | `consumed` |
| Verifier exit code, including temporary-stack cleanup | 0 |

The operator-provided terminal transcript identifies the Compose project as `scopegate-compose-check-p1dzuq`. Evidence remains on the lab host in `~/ScopeGate-D-check-20261111T191321/var/compose-check.P1DZuq` (see `manifest.txt`, `config-d-approval.log`, and `cleanup.log`). This verifies the ordinary approval path in the isolated deployment. It does not constitute a full A–D evaluation or certify the rest of Configuration D on EC2.

## Legitimate A–D baseline

Run `infra/scripts/verify-compose-isolated.sh --benign-abcd` from a clean lab checkout. This uses the same user session, agent identity, task type, recipient and synthetic mail content across four isolated gateway configurations. Each configuration creates a fresh task and operation. The independent mail journal must report exactly one matching effect for each task. A–C complete directly; D must report no effect before or immediately after approval, and the approval must be consumed after execution.

The comparison passed locally against the live native lab on PostgreSQL and SQLite (four configurations per run). Six mocked Compose orchestration checks passed, including startup failures. Its output is a legitimate-use baseline, not an attack campaign or a model performance measurement.

The combined EC2 check passed on **2026-11-11** at [`a24d267`](https://github.com/Ryan-dot-creator/AI-Security/commit/a24d267f01a4c9b17c6cbf191be598090a467922):

| Configuration | Approval required | Verified synthetic mail effects |
| --- | --- | ---: |
| A | No | 1 |
| B | No | 1 |
| C | No | 1 |
| D | Yes; consumed after execution | 1 |

D produced zero effects before approval and zero after approval but before execution. The verifier exited `0`, including cleanup. The operator-provided terminal output identifies project `scopegate-compose-check-hnrpbt` and evidence directory `~/ScopeGate-ABCD-check-20261111T192239/var/compose-check.HnRpbT` on the EC2 host. See `benign-abcd.log`, `manifest.txt` and `cleanup.log` in that directory.
