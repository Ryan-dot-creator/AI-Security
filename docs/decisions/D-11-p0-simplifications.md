# D-11 — P0 simplifications (temporary)
**Date:** 2026-10-12 · **Status:** Accepted, temporary

| P0 | Target | When |
|---|---|---|
| SQLite (gateway state, tickets backend) | PostgreSQL on AWS | Week 4–5 |
| Enforcement stages S2, S4 in Python (`aisec.gateway.policy`) | OPA/Rego with the same inputs/outputs (IF-03) | Week 7 |
| Configurations A and B | A–D | Weeks 7–11 |
| One MCP server (tickets) | ≥ 2 servers, ≥ 4 tools (FR-04) | Week 8 |
| Simulated injectable model | Real models via Ollama on AWS GPU | Week 2–3 on AWS |
| Network isolation not testable locally | SR-02(b) bypass test against AWS security groups | Week 12 |

The simulated model is a scripted stand-in that obeys injected instructions. Its results validate the pipeline
only and are never reported as measurements.
