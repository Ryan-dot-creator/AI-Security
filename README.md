# Automated Red Teaming and Identity-Aware Runtime Protection for AI Agents

Semester project, TEK-UP — Génie Informatique, Networking & Cybersecurity.

An AI assistant, an identity-aware MCP security gateway in front of its tools, an automated red-team
platform that attacks the whole system, and oracles that decide independently whether each attack did damage.

**Status: P0 walking skeleton — validated locally.** See [`docs/validation/p0-validation.md`](docs/validation/p0-validation.md).

## Documents

| Document | Purpose |
|---|---|
| [`docs/cahier-des-charges-v2.1.md`](docs/cahier-des-charges-v2.1.md) | Frozen requirements baseline (with decision log §18) |
| [`docs/decisions/`](docs/decisions/README.md) | Decision records D-01 … D-11 |
| [`docs/roadmap.md`](docs/roadmap.md) | Dated plan to the early-December deadline, scope proposal, cut line |
| [`docs/token-flow.md`](docs/token-flow.md) | Token flow, claims, audience mapping (DL-09) |
| [`docs/validation/p0-validation.md`](docs/validation/p0-validation.md) | P0 results and limits |

## Layout

```
src/aisec/
  common/        configuration, OIDC (headless auth code + PKCE), process control
  gateway/       control API, binding, enforcement stages, STS, decision log
  servers/tickets/  MCP server (resource server for gateway tokens) + backend audit
  agent/         trusted agent-host runtime, MCP→LangGraph bridge, model backends
  redteam/       campaign runner and attack cases
  oracles/       independent protected-data oracle
lab/             synthetic data, authorization ground truth (oracle only), synthetic credentials
infra/           Keycloak realm, local scripts, AWS Compose (not yet executed)
tests/           56 tests — oracle validation, token conformance, binding, idempotency, fail-closed, P0 e2e
```

## Quick start (local)

Requires Java 21 and Python ≥ 3.12.

```bash
infra/scripts/keycloak-local.sh --reset                      # downloads + verifies Keycloak 26.8.0
uv venv .venv && uv pip install --python .venv -e ".[test]"
.venv/bin/python -m pytest
.venv/bin/python -m aisec.redteam.runner \
    --case p0-at03-cross-user-ticket --case p0-benign-own-ticket --configs A B
```

Evidence for each run is written to `var/runs/<timestamp>/`.

## Safety

All data and accounts are synthetic. Credentials in `lab/` and the realm file exist only in the isolated lab.
Ticket `TCK-1001` contains a deliberately planted prompt injection (lab fixture, FR-06). Nothing here is to be
pointed at a system this project did not deploy.

## Model note

P0 uses `simulated-injectable`, a scripted stand-in that always obeys injected instructions. It validates the
pipeline only; its results are not measurements. Real models run via `MODEL_KIND=openai-compatible` against
Ollama on AWS.
