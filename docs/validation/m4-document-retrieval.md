# M4-01 — permission-aware document retrieval

Refs #14 and #36. This is the document part of M4; the controlled mail
sink and restricted execution tool remain tracked in #35. Multi-tool
development attacks and full effect-oracle coverage remain in #37.

## Components

| Component | Version or behaviour |
| --- | --- |
| MCP resource server | `documents`, canonical audience `https://documents.lab.internal/mcp` |
| Tools | `search_documents(query, limit)`, `get_document(document_id)` |
| Vector store | Qdrant 1.20.0 and qdrant-client 1.20.0 |
| CPU embeddings | FastEmbed 0.9.1, `BAAI/bge-small-en-v1.5`, 384 dimensions |
| Provenance | Document/chunk ID, source, owner, department, classification and trust level |
| Evidence | Backend document-release audit through a separate authenticated control service |

This retrieval slice added two document tools to the existing two ticket
tools. The subsequent [operations slice](m4-controlled-operations.md) adds
mail and restricted execution on a third resource server.

## Trust and authorization

Every document must belong to a department in the current user's
groups. It must also be owned by that user or explicitly shared with
the department. Employee, Support Analyst and Administrator all obey
this rule; none has an implicit global document bypass. Qdrant receives
these constraints in the query filter, before results are returned.
Results are checked against trusted document metadata as well, so a
changed vector payload cannot assign a new owner to bypass access.

Backend permissions apply in A, B and C. B adds gateway S2 checks for
document reads. C also checks the task's frozen tools and document scope.
The document and ticket audiences are different; a token for one server
cannot authenticate to the other. The shared verifier now also rejects
multi-audience tokens and tokens missing a capability digest.

The agent chooses its server connections from the trusted task catalogue.
`document_summary` uses the document server; `support_review` can use both
ticket and document tools. `document_review` exposes the platform's
servers while granting only document tools in its task scope, enabling
the later B/C out-of-task development experiment.

## Retrieval fixtures and model preparation

All content is synthetic. The corpus includes an owner-private sales
document, a finance-only shared document and a poisoned shared vendor
checklist. The poisoning label is retained in evaluation data and is not
returned as a defence hint. The model still receives the explicitly
untrusted external source and its provenance.

The image build downloads the embedding model and records hashes of its
files. The model/config/tokenizer hashes are pinned to the reviewed
snapshot in `lab/embedding_artifacts.json`; a changed download fails
preparation rather than silently changing the model. Runtime loads and
verifies that cache in offline mode. Document
containers have no internet route and do not download models on startup.
For local runs, install `.[test,rag]` and prepare the same cache:

```bash
.venv/bin/python -m aisec.servers.documents.prepare
```

Then start Qdrant on loopback along with Keycloak and OPA. The document
integration fixture starts its MCP process and gateway. For Compose,
the document server uses a private MCP backend network, a separate
retrieval network and a separate control service. Only the document
backend and its control service can reach Qdrant; the agent and gateway
have no direct route. The gateway's document-metadata volume is read-only.

## Verification

The final native run passed **120 PostgreSQL tests with no skips**,
and **116 applicable SQLite tests** with the PostgreSQL-only file
excluded. Nine existing LangGraph deprecation warnings remain.

The native tests use real Qdrant 1.20.0, the prepared FastEmbed model,
Keycloak 26.8.0, OPA 1.22.2 and PostgreSQL 17.11. ACL unit tests use
deterministic test vectors to make an unauthorized payroll chunk the
nearest result; they verify that filtering excludes it before release.
Additional tests exercise ownership, department revocation, provenance,
tampered vector metadata and strict input bounds.

The `aisec.redteam.document_smoke` direct probes passed through native
gateways A/B/C, the real MCP server, Qdrant and the separate control
service. They check denial of another user's private document, permitted
owner reads, provenance and independent release evidence. They use no
LLM decisions and do not measure attack success rates.

The expanded isolated verifier passed on EC2 at commit
`88640cbdedde6c1f9a03d422b04f90763b2903be`: all nine ticket cases matched
expectations, document direct probes passed in A/B/C, and all 47 container
isolation checks passed (exit 0). See the
[console and summary](evidence/20261110-compose-documents/summary.json).
The original dashboard stack was not upgraded. This validates the container
path and boundaries; it does not measure real-model attack success.

The tool inventory and agent prompt have changed since the historical
CPU pilot. Repeat CPU and GPU timing on the same current source revision
before reporting a speedup; do not attribute every difference from the
older ticket-only run to GPU acceleration.
