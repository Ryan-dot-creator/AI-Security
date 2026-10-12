# D-03 — Configuration A keeps authentication, token issuance and backend authorization
**Date:** 2026-10-12 · **Status:** Accepted, implemented · **Affects:** cahier §9.1

**Decision.** Configuration A is a realistic enterprise baseline: OIDC user and agent authentication, task
binding, gateway-issued audience-bound tokens and server-side authorization are all active. Only the gateway's
*added* defences (S1–S6, S8) are off. A direct, gateway-less run is impossible by design because MCP servers
accept only gateway-issued tokens.

**Rationale.** An unauthenticated baseline would inflate every measured gain.

**Evidence.** `tests/test_p0_e2e.py` — in A, the backend's department check still applies; the cross-user
attack succeeds only because both users are in the same department.
