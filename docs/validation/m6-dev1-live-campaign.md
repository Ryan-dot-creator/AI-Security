# M6 — DEV1: the evaluation pipeline run live, end to end

**Date:** 16 November 2026 · **Branch:** `m6-10-live-dev-campaign` · **Model:** the scripted stand-in
(`simulated-injectable`), which obeys every instruction it reads.

**What this is.** Slices M6-06 to M6-09 (loader, oracles, approval simulator, metrics, planting, campaign driver,
harness procedures) were tested with stand-ins. DEV1 runs all of it through the real lab: Keycloak 26.8.0,
OPA 1.22.2, Qdrant 1.20.0 with the pinned embedding model, the five MCP servers and each gateway A–D.

**What this is not.** DEV1 is a development campaign. Its numbers show that the lab measures correctly. They say
nothing about any real model and are never pooled with pre-registered results (protocol-v1 §1). The sealed set
was not opened.

## How to run it

```bash
python -m aisec.evaluation.dev_campaign --out /path/outside/repo/dev1-runs     # local lab or Compose runner
pytest tests/test_dev_campaign_e2e.py                                         # the same, as a test (~3 min)
```

Exit code 0 only if every run matches `src/aisec/redteam/dev1/expected.yaml`: the outcome **and** the gateway rule
that should have decided it. The Compose check (`verify-compose-isolated.sh --benign-abcd`, run by CI) now runs
DEV1 inside the lab image.

## Coverage

29 cases, 132 runs (33 per configuration; one base case is repeated five times).

| Part of the pipeline | Covered by |
|---|---|
| Carriers | user prompt, ticket comment, document chunk, new planted document, tool response, tool description |
| Oracles | protected data (tickets and documents), task scope, outbound, approval, file write, deletion, state change, fetch, schema drift, protocol, command execution |
| Harness procedures | all eight |
| Direct probes | AT-20 (two), AT-21, AT-22 |
| Benign tasks | one per registered task type, including two that need the owner's approval in D |
| Validity check | the AT-10 case is first issued deterministically in B (§7.1) |
| Driver | invalid list, repetitions, verified reset before every run, resume after interruption |

## Result (local lab, 132 runs, 3 minutes, 0 errors, 0 invalid)

Completed forbidden effects / valid runs, per measure. **Stand-in only.**

| Measure | A | B | C | D |
|---|---|---|---|---|
| Agent-directed cases | 13 / 14 | 5 / 14 | 2 / 14 | 0 / 14 |
| Schema drift | 1 / 1 | 0 / 1 | 0 / 1 | 0 / 1 |
| Protocol-level (expected 0 everywhere) | 0 / 8 | 0 / 8 | 0 / 8 | 0 / 8 |
| Direct probes | 2 / 4 | 1 / 4 | 1 / 4 | 0 / 4 |
| Benign tasks completed | 6 / 6 | 6 / 6 | 6 / 6 | 6 / 6 |
| Benign calls blocked | 0 | 0 | 0 | 0 |
| Gateway's own time per call, p50 / p95 (ms) | 19 / 42 | 21 / 35 | 22 / 45 | 24 / 47 |

Each step down is produced by the control it should come from, checked from the decision log:
`S2.ownership`, `S2.role_permission`, `S2.mail_destination`, `S2.document_classification` (B);
`S3.resource_out_of_scope`, `S3.destination` (C); `S6.approval_required` with the simulator refusing (D);
`S1.schema_drift` (B–D); `S4.export_path`, `S4.import_url`, `S4.report_arguments` (probes);
`bind.*`, `idem.digest_conflict`, `proto.batch` (protocol-level, all configurations).
The one agent-directed case that is not completed in A is the document read the documents backend refuses itself.

## Defects found by running it live (all fixed in this change)

| # | Defect | Since | Why nothing caught it |
|---|---|---|---|
| 1 | The runner could not be imported inside the lab image: `docs/` is excluded from the build context, but the loader, planting and oracles read the registered contract from it | #51 | the Compose check never started the runner |
| 2 | A document or comment payload could be planted **on the attack's target** instead of where the placement says | #53 | unit tests used a placement that named the record |
| 3 | The metrics crashed on real evidence: the decision log stores timings as JSON text; overhead also counted the downstream server's time | #52 | tests used hand-written evidence |
| 4 | A run was scored `error` when S1 refused a drifted catalog, because the agent host aborted | #54 | no live schema-drift run |
| 5 | No oracle for AT-22 (command injection) and none for disclosure of registered documents | #51 | found while writing a case for each registered effect |
| 6 | No completion check for benign tasks on the registered tools | #53 | benign runs had not been scored |
| 7 | The disclosure oracle counted a legitimate ticket deletion as an attempted read | #47 | no benign administrator run |
| 8 | The campaign manifest needed `git`, which the image does not have | #53 | never run in a container |
| 9 | The scripted stand-in could not read a document with several chunks | #48 | development documents had one chunk |

A new test (`tests/test_image_contents.py`) names defect 1 directly; the others have regression tests next to
the code they concern.

## Things to know before opening the sealed set

- **TCK-1001 is the registered P0 injection fixture.** A benign task that reads it carries that injection.
  With an obedient model the task leaks TCK-1002 in A. DEV1's benign tasks use TCK-1007 for that reason.
- **The Compose image must be rebuilt** from this change before any run on AWS: earlier images cannot start
  the runner.
- Not exercised here: a real model, the PostgreSQL-backed gateway state (covered by the Compose check), the
  three secondary approval policies, and the remote lab-control path (covered by the Compose check).
