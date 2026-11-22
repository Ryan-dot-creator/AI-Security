# M3 — PostgreSQL gateway state

Compose starts PostgreSQL 17.11 on an internal network shared only
with gateways A, B and C. The database uses a persistent volume and
separate schemas for each configuration. The application role is
not a superuser; the database administrator password stays in the
database container. Ticket storage and its read-only policy lookup
remain separate.

* **Restart:** task binding, expiry, operation records and the audit
  trail survive a gateway restart. A replay still goes through
  authentication and current policy before any cached reply.
* **Concurrent retry:** the database unique key on task and operation
  ID elects one request to execute. A duplicate pending request
  returns 409. A completed request can replay its cached result.
  Distinct operation IDs with identical arguments can both execute.
* **Storage errors:** if task lookup or operation reservation fails,
  the gateway returns 503 before forwarding the tool call. It records
  an error in the database if possible, otherwise in the service log.
  A lost completion record leaves a pending reservation; the gateway
  will not guess whether the backend executed it. The task expires at
  its original deadline.
* **Reset:** the authenticated lab reset clears only the selected
  gateway schema. Leave `GATEWAY_DB_DSN` unset for the existing
  local SQLite path. Compose requires a PostgreSQL connection and
  does not fall back when it is unavailable.

## Compose setup

Before the first start with PostgreSQL, add two different generated
values to the existing git-ignored `infra/compose/lab.env`:
`POSTGRES_ADMIN_PASSWORD` and `GATEWAY_DB_PASSWORD`. The bootstrap
script creates the application role on an empty data volume. A
changed environment value alone does not rotate a database password
on a volume already initialized.

The new database starts with fresh gateway state. Old SQLite tasks
and operation records are not imported. The signing volume and
saved runner evidence use separate volumes; keep those when
upgrading. Start new tasks after switching. Do not remove persistent
volumes to perform the upgrade.

## Local verification

Create a disposable database named `scopegate` and set
`POSTGRES_DB=scopegate` and a generated `GATEWAY_DB_PASSWORD`. Run
`infra/postgres/init-gateway.sh` as its administrator, using the local
`psql` connection settings. Then point `GATEWAY_DB_DSN` at
`scopegate_gateway` in that database.
Start Keycloak and OPA as in the local quick start. Run:

```bash
AISEC_REQUIRE_LAB=1 .venv/bin/python -m pytest -q -rs --tb=short
```

Verified locally with PostgreSQL 17.11, Keycloak 26.8.0, and OPA 1.22.2:
**80 tests passed, none skipped**. The SQLite regression run passed
all **76 applicable tests** with the PostgreSQL-only file excluded.
Both runs reported the same nine existing LangGraph deprecation warnings.

The PostgreSQL tests restart the gateway, check that a retry cannot
repeat a comment, check that one schema reset leaves another intact,
and temporarily make the task or operation table unavailable to
verify a 503 with no backend release. The existing suite covers
concurrent duplicates and distinct operation IDs. Run the Compose
isolation script on the container deployment to verify that agents
and tool servers cannot reach the database. Compose was checked
statically initially. The subsequent [isolated EC2 Compose run](m3-task-lifecycle.md)
passed all 31 isolation checks and the A/B/C smoke with PostgreSQL.
The canonical running EC2 lab was not upgraded.
