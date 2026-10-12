# D-06 — STS-modelled wording until conformance is validated
**Date:** 2026-10-12 · **Status:** Accepted; AC-18 passes for the P0 path · **Affects:** §4.3, AC-18

**Decision.** The gateway is described as *STS-modelled* (RFC 8693 `act` claim shape, RFC 8707 audience
binding). It is **not** described as RFC 8693-compliant, because it does not expose a token-exchange endpoint.

**Status.** `tests/test_token_conformance.py` passes for the tickets server: wrong audience, wrong issuer,
expiry, foreign signing key, `alg: none`, each missing required claim, and Keycloak user and agent tokens are
all rejected; a correct token is accepted; tokens are per call, single-audience, ≤ 60 s. Re-run for every new
MCP server.
