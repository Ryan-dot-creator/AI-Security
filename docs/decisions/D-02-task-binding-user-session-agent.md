# D-02 — Bind task execution to user, session and agent
**Date:** 2026-10-12 · **Status:** Accepted, implemented · **Affects:** FR-28, FR-29, IF-02, SR-02(e), AT-16

**Context.** v2 bound a task only to the agent identity it was issued to. That still let the agent act for a
user after the user logged out, or from another of the user's sessions.

**Decision.** At task start the gateway records the user `sub`, the Keycloak session id `sid`, and the agent
client id. Every call must present an agent credential for that agent **and** a user token with the same `sub`
and `sid`; the session must be active per RFC 7662 introspection. The task id alone establishes nothing.

**Evidence.** `tests/test_task_binding.py`: replay under a different agent, user, and session of the same user
is denied; a logged-out session is denied even though its token signature is still valid; forged and missing
task ids are denied.
