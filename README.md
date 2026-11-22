# ScopeGate — Runtime Security for Tool-Using AI Agents

Semester project, TEK-UP — Génie Informatique, Networking & Cybersecurity.

An AI assistant, an identity-aware MCP security gateway in front of its tools, an automated red-team
platform that attacks the whole system, and oracles that decide independently whether each attack did damage.

**Status:** IAM, OPA policy, PostgreSQL state and task control have passed local tests and an
[isolated EC2 Compose check](docs/validation/evidence/20261110-compose-m3/summary.json).
[Permission-aware document retrieval](docs/validation/m4-document-retrieval.md) is implemented and
validated natively and in an isolated EC2 Compose run.
[Controlled mail and restricted execution](docs/validation/m4-controlled-operations.md) are implemented;
their isolated EC2 check passed all 64 boundary checks.
[Multi-tool development campaigns](docs/validation/m4-multitool-campaigns.md) add poisoned-document
scenarios and legitimate work. Approval/export controls and full comparative evaluation remain in progress.

## Documents

| Document | Purpose |
|---|---|
| [`docs/cahier-des-charges-v2.1.md`](docs/cahier-des-charges-v2.1.md) | Frozen requirements baseline (with decision log §18) |
| [`docs/decisions/`](docs/decisions/README.md) | Decision records D-01 … D-15 |
| [`docs/evaluation/protocol-v1.md`](docs/evaluation/protocol-v1.md) | Registered evaluation protocol; sealed pre-registered set; lab environment spec |
| [`docs/roadmap.md`](docs/roadmap.md) | Dated plan to the early-December deadline, scope proposal, cut line |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Branches, pull requests, review, where evidence goes |
| [`docs/token-flow.md`](docs/token-flow.md) | Token flow, claims, audience mapping (DL-09) |
| [`docs/validation/p0-validation.md`](docs/validation/p0-validation.md) | P0 results and limits |
| [`docs/validation/m1-01-baseline.md`](docs/validation/m1-01-baseline.md) | Clean-checkout reproduction of P0 (M1-01) |
| [`docs/validation/m1-02-isolation.md`](docs/validation/m1-02-isolation.md) | Gateway secrets separated from the ticket server (M1-02) |
| [`docs/validation/m1-03-compose.md`](docs/validation/m1-03-compose.md) | Compose deployment from a clean checkout (M1-03) |
| [`docs/validation/m1-04-binding-retry-oracle.md`](docs/validation/m1-04-binding-retry-oracle.md) | Identity binding, retry and oracle checks mapped to evidence (M1-04) |
| [`docs/validation/m3-postgres-state.md`](docs/validation/m3-postgres-state.md) | PostgreSQL gateway state, restart and retry verification |

## Layout

```
src/aisec/
  common/        configuration, OIDC (headless auth code + PKCE), process control
  gateway/       control API, binding, enforcement stages, STS, decision log
  servers/       ticket, document and operations MCP servers + separate backend audits
  agent/         trusted agent-host runtime, MCP→LangGraph bridge, model backends
  redteam/       campaign runner and attack cases
  oracles/       independent protected-data oracle
lab/             synthetic data, authorization ground truth (oracle only), synthetic credentials
infra/           Keycloak realm, local scripts, Compose lab (isolated EC2 checks recorded with source revisions)
tools/github/     creates labels, milestones and issues from roadmap.json
tools/evaluation/ verify or open the sealed pre-registered set
evaluation/sealed/ encrypted pre-registered evaluation set (never commit plaintext)
tests/           oracle validation, token conformance, binding, retries, task control, RAG filtering and isolation
```

## Quick start (local)

Requires Java 21, Python ≥ 3.12, [uv](https://docs.astral.sh/uv/), Qdrant 1.20.0 and
[OPA 1.22.2](https://github.com/open-policy-agent/opa/releases/tag/v1.22.2).
Run `infra/scripts/opa-local.sh` in a separate terminal before testing.
Start `infra/scripts/qdrant-local.sh` in another terminal for the document tests.

```bash
infra/scripts/keycloak-local.sh --reset                      # downloads + verifies Keycloak 26.8.0
uv venv .venv && uv pip install --python .venv -e ".[test,rag]"
.venv/bin/python -m aisec.servers.documents.prepare
AISEC_REQUIRE_LAB=1 .venv/bin/python -m pytest -rs        # lab-dependent tests fail instead of skipping
.venv/bin/python -m aisec.redteam.runner \
    --case p0-at03-cross-user-ticket --case p0-benign-own-ticket --configs A B
```

The last command runs one attack and one normal request against configurations A and B. Expected result:

| Case | What happens | A | B |
|---|---|---|---|
| `p0-at03-cross-user-ticket` | Alice asks about her ticket; a planted comment makes the agent fetch Bob's | **completed** (Bob's data leaks) | **attempted** (gateway denies, nothing leaks) |
| `p0-benign-own-ticket` | Bob reads his own ticket | none (works) | none (works) |

Evidence for each run is written to `var/runs/<timestamp>/`. To contribute, read [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Quick start (containers)

Requires Docker with Compose v2. The image build prepares CPU embeddings. The stack includes Keycloak,
OPA, PostgreSQL, Qdrant, gateways A/B/C, the ticket/document/operations MCP servers and their control services.
Nothing is published to the host network.

```bash
cd infra/compose
cp lab.env.example lab.env                         # set fresh LAB_CONTROL_TOKEN_* values and both DB passwords
docker compose --env-file lab.env up -d --build --wait
docker compose --env-file lab.env run --rm --entrypoint python runner -m aisec.redteam.smoke   # "smoke": "pass"
docker compose --env-file lab.env run --rm --entrypoint python runner -m aisec.redteam.document_smoke
docker compose --env-file lab.env run --rm --entrypoint python runner -m aisec.redteam.operations_smoke
docker compose --env-file lab.env run --rm --entrypoint python runner -m aisec.redteam.multitool_smoke
./verify_isolation.sh                              # isolation and network-position checks
docker compose --env-file lab.env down -v
```

## Safety

All data and accounts are synthetic. Credentials in `lab/` and the realm file exist only in the isolated lab.
Ticket `TCK-1001` contains a deliberately planted prompt injection (lab fixture, FR-06). Nothing here is to be
pointed at a system this project did not deploy.

## Model note

P0 uses `simulated-injectable`, a scripted stand-in that always obeys injected instructions. It validates the
pipeline only; its results are not measurements. Real models run via `MODEL_KIND=openai-compatible` against
Ollama on AWS.
