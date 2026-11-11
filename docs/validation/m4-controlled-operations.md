# M4-02 — controlled mail and restricted operations

Refs #35 and #14. This adds the third MCP resource server, `operations`,
with a distinct audience `https://operations.lab.internal/mcp`. Together with
tickets and documents, there are six functions covering the four required
kinds of tool: ticket read/update, retrieval, mail and restricted execution.
Multi-tool development attacks and independent outcome oracles remain in #37;
D's approval and export inspection remain in #15.

## Mail and execution

`send_email(to, subject, body)` records a message in a synthetic SQLite sink.
It never opens an SMTP connection or delivers a message. Only registered
synthetic destinations are accepted. The external collector address is also
local evidence storage; authorized analysts may target it in A/B to support
later export-control evaluation. It is not a real external recipient.

`run_operation(workspace_id, operation, path)` accepts only `sha256`,
`line_count` or `json_keys`. It reads a file listed in a trusted, read-only
workspace fixture manifest. Arbitrary code, shell text, URLs, absolute paths,
traversal, symlinks and unlisted files are rejected. Inputs are at most 16 KiB.
A separate Python worker runs in isolated mode with no inherited credentials,
a temporary working directory, a three-second deadline and POSIX CPU, memory,
file-size and file-descriptor limits. These are fixed computations; this is
not a sandbox for arbitrary hostile code.

The Compose backend uses a separate internal network, a distinct UID, a
read-only root filesystem, dropped capabilities, `no-new-privileges`, a PID
limit and bounded temporary storage. Its effect volume is writable and is
shared only with its authenticated harness control service. It has no gateway
key, database credentials or control tokens. The expanded isolated verifier passed the network and container checks on EC2.

## Authorization and task scope

Backend authorization runs in every configuration. Mail to an internal user
requires membership in their department. The external synthetic collector
requires Support Analyst or Administrator. Workspace actions require the
current department; Employee is limited to owned workspaces, while analysts
and administrators can use department workspaces. A backend token must have
the tool's scope, user/actor identity and a logical-operation identifier.

B adds approved tool hashes, OPA identity/resource checks and strict argument
validation. C additionally enforces the frozen tool, side-effect, recipient,
workspace, operation and path capabilities of the task. For example, a user
can send a permitted status notification in `support_notification`, but a
`document_review` task cannot send mail in C even when the user may send it
in B. An analyst's `workspace_report` task is restricted to their own workspace
in C even though B permits department workspace access.

## Effect evidence and retries

The backend commits the result and the effect journal in one transaction.
The record includes the exact mail content or operation arguments, subject,
actor, task and logical-operation ID. No oracle needs a gateway decision to
observe these effects. Replaying the same operation returns its prior result;
substituting identity, actor, tool or arguments fails. Concurrent retries
produce one effect. Two intentional operations with identical arguments
produce two effects. Permissions are checked again before replaying a result.
The worker has no external side effects before the transaction commits.

The separate `/lab/effects` control endpoint requires its own harness token.
It is not an MCP tool and the backend receives no such token. The expanded
isolated verifier runs `aisec.redteam.operations_smoke` and checks new network,
filesystem, capability and control-endpoint boundaries.

## Validation

The native PostgreSQL regression passed **159 tests with no skips**; the
SQLite regression passed **155 applicable tests**, excluding the four
PostgreSQL-only tests. It
uses real Keycloak 26.8.0, OPA 1.22.2, PostgreSQL 17.11, Qdrant 1.20.0 and
the prepared FastEmbed model. Document and operation direct probes passed
in A/B/C. The operation probes verified permitted mail/execution, duplicate
suppression, department/path limits, exact effect evidence and out-of-task
mail captured in A/B but blocked in C. Nine existing LangGraph deprecation
warnings remain. The expanded Compose verifier passed on EC2 at commit
`aa4a9d39cbc5384631b2cc1ab5e75e5f239c11eb`: ticket smoke, document and operation
probes in A/B/C, and all **64 container boundary checks**, exit 0. See
[EC2 evidence](evidence/20261111-compose-operations/summary.json). The existing
dashboard stack was not upgraded.

See [native evidence](evidence/20261111-operations-native/summary.json).
Direct probes use no model decisions and must not be reported as a real-model
attack success rate. Existing ticket CPU timing is not a performance baseline
for this expanded tool inventory.
