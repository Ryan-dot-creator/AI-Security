# Token flow specification (DL-09)

Status: **validated for the P0 path** (AC-18 tests pass — `tests/test_token_conformance.py`, `tests/test_task_binding.py`).
Pinned authorization server: **Keycloak 26.8.0** (D-07, SHA-1 `0733c575b7e162a0cf3ff7e658702ac4775b3f6c`).

## Wording rule (D-06)

The gateway is **STS-modelled**: it issues downstream tokens using the RFC 8693 `act` (actor) claim shape and
RFC 8707 audience binding. It does **not** expose an RFC 8693 token-exchange *endpoint*, so it must not be
described as "RFC 8693-compliant". AC-18 covers the P0 path (tickets server) and must be re-run for every new
MCP server added.

## Identities

| Principal | Keycloak client | Grant | Identified downstream by |
|---|---|---|---|
| End user | `assistant-app` (public, PKCE S256 required) | Authorization code + PKCE | `sub` |
| Agent | `agent-svc` (confidential) | Client credentials | `act.sub` |
| Second agent (tests only) | `agent-svc-2` | Client credentials | `act.sub` |
| Gateway | `https://gateway.lab.internal` (confidential, no flows) | — (introspection only) | `iss` of downstream tokens |

The resource-owner password grant is disabled everywhere (OAuth 2.1). The red-team platform logs synthetic
users in through Keycloak's real login form (`aisec.common.oidc.login_user`).

## Audience and resource-identifier mapping

| Logical component | Canonical resource identifier | Token audience | Issuer | Network location (local) |
|---|---|---|---|---|
| Gateway | `https://gateway.lab.internal` | Upstream user and agent tokens | Keycloak `…/realms/acme` | `http://127.0.0.1:8080` |
| Gateway STS | — | — | `https://gateway.lab.internal/sts` | `…/.well-known/jwks.json` |
| Tickets MCP server | `https://tickets.lab.internal/mcp` | Downstream tokens for this server only | Gateway STS | `http://127.0.0.1:9101/mcp` |

Identifiers are logical; on AWS they map to private DNS names. All values are environment variables
(`src/aisec/common/config.py`).

## Upstream tokens (issued by Keycloak)

| Claim | User token | Agent token |
|---|---|---|
| `iss` | `http://127.0.0.1:8180/realms/acme` | same |
| `aud` | `https://gateway.lab.internal` (audience mapper) | same |
| `azp` | `assistant-app` | `agent-svc` |
| `sub` | pinned user UUID | service-account UUID |
| `sid` | Keycloak session id | — |
| `groups` | department, e.g. `["sales"]` | — |
| `realm_access.roles` | `employee` / `support_analyst` / `administrator` | `agent` |
| Signature | RS256 | RS256 |
| Lifetime | 300 s | 300 s |

## Downstream tokens (issued by the gateway STS, S7)

Minted **per call**, signed ES256 with a key that never leaves the gateway.

| Claim | Value | Requirement |
|---|---|---|
| `iss` | `https://gateway.lab.internal/sts` | FR-93 |
| `aud` | exactly one MCP server canonical URI | FR-94 |
| `sub` | the user (authority belongs to them) | §4.3 |
| `act` | `{"sub": "<agent client id>"}` | §4.3 |
| `task_id` | task the call belongs to | FR-28 |
| `cap_digest` | SHA-256 of the frozen capability set | FR-23 |
| `op` | logical-operation id (tool calls with side effects) | FR-103, D-04 |
| `scope` | server's scopes, e.g. `tickets:read tickets:comment` | backend authz |
| `groups`, `realm_roles`, `preferred_username` | copied from the **validated** upstream user token | backend authz |
| `iat`, `nbf`, `exp` | `exp − iat ≤ 60` | FR-95 |
| `jti` | unique per token | FR-95 |
| header `typ` | `at+jwt` (RFC 9068) | — |

MCP servers validate signature (gateway JWKS), `iss`, `aud`, `exp`, and the presence of `sub`, `act.sub`,
`task_id`, `jti`, `scope`. Keycloak tokens — user or agent — are rejected downstream (SR-04, SR-05).

## Per-call binding at the gateway (FR-28, FR-29, D-02)

Each MCP request carries, all attached by the trusted agent-host runtime, never by the model:

| Header | Content | Check |
|---|---|---|
| `Authorization` | agent client-credentials token | valid for gateway; role `agent` |
| `X-User-Token` | user access token | valid for gateway; `azp = assistant-app`; has `sid` |
| `X-Task-Id` | task identifier (256 bits) | exists, active, unexpired |
| `X-Operation-Id` | logical-operation id (tool calls) | required; dedup key |

Bindings enforced: task's agent = caller's agent; task's `sub` = user token `sub`; task's `sid` = user
token `sid`; session still active per **RFC 7662 introspection**. A logged-out session keeps a valid
signature; only introspection catches it (`test_ended_session_denied`).

## Keycloak 26.8.0 behaviours discovered in P0

| Behaviour | Consequence | Resolution |
|---|---|---|
| Introspection is refused unless the introspecting client is **in the token's audience** | Gateway introspection failed with `active:false` | Gateway's Keycloak client id **is** its resource identifier (D-09) |
| A client id containing `:` breaks naive HTTP Basic client authentication (RFC 6749 §2.3.1 encoding) | 401 at introspection | Gateway authenticates with `client_secret_post` (D-09) |
| Session cookies are marked `Secure` even over plain HTTP in dev mode | Non-browser clients drop them on loopback | Headless login forwards them **on loopback only**; deployed environments use TLS |
| Standard token exchange accepts `actor_token` but emits no `act` claim; no per-call custom claims; lifetime = realm setting | Cannot carry agent identity, task binding or ≤ 60 s lifetime | Gateway minting retained (D-08). Evidence: `docs/validation/keycloak-token-exchange-evaluation.json` |

Re-run `infra/scripts/evaluate_keycloak_token_exchange.py` after any Keycloak upgrade; if it reports
`can_replace_gateway_minting: true`, revisit D-08.
