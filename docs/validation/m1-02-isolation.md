# M1-02 — Gateway secrets and state separated from the ticket server

**Date:** 2026-10-26 · **Evidence:** [`evidence/m1-02-isolation-20261026/`](evidence/m1-02-isolation-20261026/)

## The defect

The Compose file mounted one writable volume into both the gateway and the ticket server, and the gateway's
signing key lived on it. Both containers ran as the same user, and a shared `common_env` gave the ticket server
`GATEWAY_KC_CLIENT_SECRET`. A compromised tool server could read the key and mint tokens for any server, and use
the gateway's Keycloak credential. The secret also had a default value in code, so every process knew it.

## The fix

| Layer | Before | After |
|---|---|---|
| State | One `VAR_DIR` for key, gateway DB and tickets DB | `GATEWAY_STATE_DIR` (key `signing_key.pem`, `gateway.db`, mode 0700) and `TICKETS_STATE_DIR` (`tickets.db`) |
| Volumes | One shared `lab-var` | `gateway-state` (gateway only); `tickets-state` (tickets read-write, gateway read-only for ticket attributes) |
| Users | Same uid | gateway 10001, tickets 10002; gateway in group `tickets-readers` for the read-only PIP |
| Environment | Shared `common_env` anchor | One block per service; the ticket server receives no gateway variable |
| Secret source | Default in code | No default. Gateway refuses to start without it. Local runs read it from `lab/`; only the gateway process gets it (`procs` strips it from every other child) |
| Image | Copied all of `lab/`, including credentials | `.dockerignore` excludes `lab/synthetic_users.yaml`; the build asserts it is absent |
| MCP transport | SDK default allows only `localhost` Host headers | DNS-rebinding protection kept on, with the server's own name allowed |

## Verification

**From the running containers** (`infra/compose/verify_isolation.sh`): 12 passed, 0 failed.

| Check | Result |
|---|---|
| Different users (10002 vs 10001) | pass |
| Ticket env has no `GATEWAY_KC_CLIENT_SECRET`, no `GATEWAY_STATE_DIR` | pass |
| Gateway volume not mounted in ticket container | pass |
| No `signing_key.pem` / `gateway.db` anywhere on the ticket filesystem | pass |
| The secret's value appears nowhere on the ticket filesystem | pass |
| Gateway key present, mode 600, owned by gateway | pass |
| Gateway reads ticket attributes; cannot write backend data | pass |
| Ticket server fetches the gateway JWKS over the backend network; `kid` matches the gateway key | pass |

**Local process mode:** `AISEC_REQUIRE_LAB=1 pytest`: 59 passed (56 + 3 new isolation tests).
A/B runner: attack completed in A, attempted in B; benign none/none — all match expectations.

End-to-end A/B inside containers is verified in M1-03, once the runner has its own service.

## Reproduce

```bash
cd infra/compose
export GATEWAY_KC_CLIENT_SECRET=lab-ai-gateway-secret KC_ADMIN_PASSWORD=lab-admin-pw
export BUILD_CA_BUNDLE=/path/to/ca.pem      # only behind a TLS-intercepting proxy
docker compose up -d --build && sleep 45 && ./verify_isolation.sh
```
