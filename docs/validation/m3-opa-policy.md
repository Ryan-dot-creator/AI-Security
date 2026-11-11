# M3 — OPA ticket authorization

Configurations B and C ask OPA for S2 (standing authorization) and,
in C, S3 (frozen task scope). Python validates the argument shape
before the read-only resource lookup. Rego authorizes using the
validated user and agent, bound task, and trusted ticket attributes.
The tool's proposed arguments cannot supply an owner or role. The
per-agent tool list is shared by task creation and OPA.

| Example | A | B | C |
| --- | --- | --- | --- |
| Bob requests his own ticket | Allowed | Allowed | Allowed |
| Alice requests Bob's same-department ticket | Backend permits | `S2.ownership` | `S2.ownership` |
| Carol requests Alice's sales ticket during a task about her own ticket | Backend permits | Allowed by analyst role | `S3.resource_out_of_scope` |

OPA failure, a timeout, and an invalid or undefined result deny the
call as `failclosed.policy` with error classification. Re-evaluation
precedes reservation and cached replies. An outage cannot return a
cached tool result, and a denied operation can be retried when
policy is available. The existing S1 catalog probe only requests
metadata; the proposed tool execution does not reach the backend on
a policy failure. Configuration A does not call OPA.

## Local validation

Use OPA **1.22.2** and Keycloak **26.8.0**. Run the two services and
then the tests:

```bash
infra/scripts/keycloak-local.sh --reset
# In a separate terminal:
infra/scripts/opa-local.sh
# In the test terminal:
opa check --strict infra/opa/tickets.rego
AISEC_REQUIRE_LAB=1 .venv/bin/python -m pytest -q -rs --tb=short
```

Result: **76 passed, no skips**. The suite verified expected B/C
decisions through real OPA, the scripted A/B/C campaign, three invalid
OPA responses, and an unreachable endpoint that denied both a new
operation and a cached read without an extra backend release. Nine
existing LangGraph deprecation warnings were reported.

Compose configures a private policy network with only OPA and
gateways B and C. The isolation script now checks that B/C reach
OPA and that the runner, ticket server, and gateway A cannot connect.
Run those checks on the Compose stack before treating container
isolation as validated. The subsequent [isolated EC2 verification](m3-task-lifecycle.md)
passed all 31 checks and the A/B/C smoke. The canonical AWS stack was not upgraded. PostgreSQL
persistence and the remaining M3 checks are separate deliverables.
