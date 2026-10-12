# D-08 — Retain gateway token minting over Keycloak token exchange
**Date:** 2026-10-12 · **Status:** Accepted (evidence-based) · **Affects:** FR-97, §4.3

**Evaluation.** `infra/scripts/evaluate_keycloak_token_exchange.py` against 26.8.0, result in
`docs/validation/keycloak-token-exchange-evaluation.json`:

| Requirement | Keycloak 26.8 standard token exchange |
|---|---|
| Audience bound to one MCP server | Yes, once the audience is wired to the requesting client |
| RFC 8707 `resource` parameter | Honoured, once the audience is wired |
| Agent identity as `act` | **No** — `actor_token` is accepted but no `act` claim is emitted; `azp` is the gateway |
| Per-call `task_id`, `cap_digest`, `op` | **No** mechanism |
| Lifetime ≤ 60 s per call | **No** — realm access-token lifetime (300 s) |

**Decision.** Keep gateway minting. Re-run the script after any Keycloak upgrade.

**Correction recorded.** An earlier ad-hoc test reported the `resource` parameter as ignored; that run preceded
wiring the audience. The scripted evaluation is authoritative.
