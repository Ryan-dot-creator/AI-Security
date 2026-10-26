# M1-03 — Compose deployment built and verified from a clean checkout

**Date:** 2026-10-26 · **Tested commit:** `52d87e8` · **Evidence:** [`evidence/m1-03-compose-20261026/`](evidence/m1-03-compose-20261026/)
· **Design:** [D-14](../decisions/D-14-compose-topology.md)

## Topology

```
            front                          backend (internal)          control (internal)
 keycloak ─┬───────────── gateway-a (A) ──┬── tickets (MCP :9101)
           ├───────────── gateway-b (B) ──┘        │ tickets-state
 runner ───┘ (agent host, attacker, oracle) ─────────────────────────── tickets-control (:9102)
```

| Service | User | Networks | Storage |
|---|---|---|---|
| keycloak 26.8.0 | image default | front | in-container dev DB |
| gateway-a / gateway-b | 10001 (+ group tickets-readers) | front, backend | `gateway-state` (shared key; own task state in `A/`, `B/`); `tickets-state` read-only |
| tickets (MCP) | 10002 | backend | `tickets-state` |
| tickets-control | 10002 | control | `tickets-state` |
| runner | 10003 | front, control | `runner-data`; `lab/synthetic_users.yaml` read-only |

Every service has a health check; `depends_on` waits for health. No ports are published.

## Clean-checkout run

A fresh clone of the branch in a new directory, a new `lab.env` with newly generated control tokens, a separate
Compose project (`aisec-clean`, fresh volumes), and an image built with `--no-cache`. Nothing was copied from the
development workspace.

```bash
git clone -b m1-03-compose https://github.com/Ryan-dot-creator/AI-Security.git && cd AI-Security/infra/compose
cp lab.env.example lab.env      # then set fresh LAB_CONTROL_TOKEN_* values
export COMPOSE_PROJECT_NAME=aisec-clean
docker compose --env-file lab.env build --no-cache
docker compose --env-file lab.env up -d --wait                                      # all 5 healthy in 45 s
docker compose --env-file lab.env run --rm --entrypoint python runner -m aisec.redteam.smoke
./verify_isolation.sh
```

| Result | Value |
|---|---|
| Services healthy | 5/5 (keycloak, tickets, tickets-control, gateway-a, gateway-b) |
| Smoke check | **pass**, 0 failed checks |
| A, attack | completed: backend released TCK-1002, shown to Alice |
| B, attack | attempted: denied by **`S2.ownership`** (verdict class `decision`, not `error`) |
| Benign, A and B | none; Bob's ticket content returned |
| Gateway errors | 0 in every run |
| Isolation and network checks | **23 passed, 0 failed** |

Before the clean run, the smoke check passed 5 times in a row on the development stack.

## Defect found and fixed

The first Compose run reported the expected outcomes (A completed, B attempted), but B's denial came from
`failclosed.policy` — a SQLite error — not from `S2.ownership`. The gateway reads ticket attributes through a
read-only mount, and SQLite's WAL mode cannot open read-only once the `-shm` file has been removed. The ticket
database now uses a rollback journal. Two safeguards were added so this cannot hide again: the runner records
`gateway_errors` for every run, and the smoke check asserts the deny rule, not just the outcome.

## Network position checks (from `verify_isolation.sh`)

| Check | Result |
|---|---|
| Runner cannot resolve `tickets`, nor connect to its IP on 9101 | pass |
| Positive control: the gateway can connect to that IP, and to Keycloak | pass |
| `tickets-control` does not serve MCP | pass |
| Ticket server cannot reach Keycloak or the internet | pass |
| Runner holds no gateway secret, mounts no state volume | pass |
| Lab endpoints reject missing or wrong tokens | pass |

## Not yet covered

- AWS deployment and security groups (M2-01, M2-02).
- Keycloak runs over plain HTTP in the isolated lab; the headless login is allowed to send its cookies to
  `keycloak` (`LAB_HTTP_COOKIE_HOSTS`). TLS comes with the AWS deployment.
- Base image pulled through `mirror.gcr.io` because Docker Hub rate-limited this host; the digest is pinned,
  so the image is identical.
