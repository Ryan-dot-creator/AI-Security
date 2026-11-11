# M3 — task control API and isolated container verification

## Control API

| Endpoint | Credentials | Result |
| --- | --- | --- |
| `POST /tasks` | User bearer token and `X-Agent-Token` | New task, frozen capabilities, digest and expiry |
| `GET /tasks/{id}` | Same user and login session | Task type, agent, frozen scope, digest, times and status |
| `POST /tasks/{id}/extend` | Same user, login session and original `X-Agent-Token` | Scope-preserving absolute deadline extension |
| `POST /tasks/{id}/terminate` | Same user and login session | Task marked terminated |

Every control operation checks the current Keycloak session. Query
does not return identity tokens or the session ID. Another user receives
404, another login session receives 403, and an ended session is denied.
Query reports a passed deadline as `expired`, even if the stored row
still has its original active status.

Extension accepts exactly `{"expires_at": <Unix timestamp>}`. It requires
an active, unexpired task. It rejects capability, role or resource changes.
The deadline cannot shorten the task or exceed
`created_at + TASK_MAX_LIFETIME`. The default maximum is twice the initial
`TASK_TTL` (1800 seconds for a 900-second task). Repeating the same
absolute deadline does not add more time. The atomic update also checks
status, expiry and all three bound identities, so it cannot revive a
terminated or expired task. Control outcomes are audited.

The PostgreSQL integration suite passed **102 tests, no skips**; the
SQLite regression passed **98 applicable tests** with the PostgreSQL-only
file excluded. Keycloak 26.8.0, OPA 1.22.2 and PostgreSQL 17.11 were used.
Nine existing LangGraph deprecation warnings remain. Two additional
orchestration tests passed against simulated Docker commands; those
test project/cleanup safety rather than container networking.

## Run container verification in a separate test project

After checking out this branch in a separate worktree on a Docker host:

```bash
infra/scripts/verify-compose-isolated.sh
```

The verifier chooses a fresh Compose project, image tag, credentials and
volumes. It uses only the base Compose file, publishes no host ports,
and does not start Ollama. It builds and starts the stack, runs the
scripted A/B/C smoke check and the network/credential isolation probes,
then exports run evidence before removing its test containers and volumes.
It does not use the active lab's project name, image tag or data volumes.

The script retains the tested commit, built image ID, smoke/isolation
output, runtime logs and a run archive under `var/compose-check.*/`.
It deletes the generated environment file after cleanup. Cleanup is
limited to the same test project even when startup fails. The workflow
requires Docker Compose and OpenSSL and refuses uncommitted source changes.

The [isolated EC2 container run](evidence/20261110-compose-m3/summary.json)
passed on source commit `428b5a5a4db5288dec2969db3c784970a6b7db4c`:
all nine scripted A/B/C outcomes matched, with zero gateway errors,
and all 31 network/credential isolation checks passed. The verifier
exited 0. The user ran the test in a separate Compose project; it did
not upgrade the canonical dashboard deployment. Full pytest and live
revocation tests remain native-process evidence, not container results.
