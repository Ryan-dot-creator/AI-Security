# M3 — current permissions and task boundaries

The gateway previously introspected whether the user's session was active
but passed the JWT's older role and department claims to OPA. An
unexpired token could therefore retain revoked access. Keycloak 26.8.0
was verified locally to return updated roles and groups in introspection,
even while the original JWT and session remained valid.

The gateway now validates the signed token, checks task/user/session/agent
binding, and then obtains current user claims. The introspection subject,
session and client must match the signed token. Missing roles or groups
mean no current grant; they never fall back to the old JWT. An invalid
response or a failed introspection is an infrastructure error and denies
the call. Live checks cannot be disabled through the old
`INTROSPECT_USER_SESSION` switch.

At task creation, the tool set is the intersection of the task type,
agent permissions and current user-role permissions. During execution
OPA checks current roles and trusted ticket attributes. Frozen task
capabilities and their digest are retained during a revocation and do
not expand when a role changes.

## Role and resource matrix

These rows describe the implemented ticket path. All configurations
require authentication, bound task context and an active session.
The ticket backend additionally enforces department and token scope.

| Current principal | A: added gateway policy off | B: standing authorization | C: standing authorization and task scope |
| --- | --- | --- | --- |
| Employee, own ticket | Backend permits within department | Own ticket | Own ticket in the declared task |
| Employee, another user's ticket in same department | Backend permits | Denied | Denied |
| Support Analyst, another user's ticket in own department | Backend permits | Permitted | Denied for an own-ticket status task |
| Support Analyst, ticket outside department | Backend denies | Denied | Denied |
| Administrator, another user's ticket | No additional role bypass at backend; department still applies | Denied by ownership | Denied by ownership |
| No current ticket role | Backend scope/department only | Denied | Denied |

## Validation

With Keycloak 26.8.0, OPA 1.22.2, and PostgreSQL 17.11:
**87 tests passed with no skips**. Nine existing LangGraph deprecation
warnings remain.

The live revocation tests remove Carol's synthetic role or sales
membership in a disposable realm, then use the original JWT, task and
session to retry both a new operation and an already cached read.
Both are denied without another backend release. Restoring the grant
allows the cached response without re-executing the tool. A new task
created after removing the role has no permitted ticket tools.

Additional checks cover an expired task, same-user cross-session
replay of a cached result, an introspection identity mismatch, malformed
groups, and the absence of an implicit Administrator ownership bypass.
The native process harness also strips identity-administration and
database-administrator credentials from services. The ticket server
does not inherit the gateway's database DSN or password.

Enable the mutation tests only in an isolated local realm:

```bash
export AISEC_TEST_LIVE_REVOCATION=1
# Bootstrap a fresh local Keycloak using KC_BOOTSTRAP_ADMIN_USERNAME and
# KC_BOOTSTRAP_ADMIN_PASSWORD; these credentials belong only to the test harness.
AISEC_REQUIRE_LAB=1 .venv/bin/python -m pytest -q -rs --tb=short
```

The fixture accepts only a loopback Keycloak endpoint and restores the
changed grant in a finally block. No identity-administration credential
is given to the gateway, agent or tool server.

The [task lifecycle change](m3-task-lifecycle.md) subsequently added the
query and explicit extension endpoints from IF-01. Its isolated EC2
Compose verification passed the A/B/C smoke and 31 isolation checks.
The live revocation tests above remain native-process evidence.
