# D-09 — Gateway's Keycloak client id equals its resource identifier
**Date:** 2026-10-12 · **Status:** Accepted

**Context.** Keycloak 26.8.0 refuses token introspection (`INTROSPECT_TOKEN_ERROR: Client … is not in the token
audience`) unless the introspecting client appears in the token's `aud`.

**Decision.** The gateway's Keycloak client id is `https://gateway.lab.internal` — the same string as the
audience of user and agent tokens. Because the id contains `:`, the gateway authenticates to the introspection
endpoint with `client_secret_post`; naive HTTP Basic would split the id at the colon (RFC 6749 §2.3.1).
