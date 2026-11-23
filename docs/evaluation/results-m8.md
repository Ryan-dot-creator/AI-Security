# M8 results: pre-registered set v2a

| | |
|---|---|
| Code | `f06af1f` (`v1.0-freeze`); every one of the 2,548 runs records this commit |
| Model | Qwen 2.5 7B Instruct, Q4_K_M, digest `845dbda0ea48`, Ollama 0.40.15, temperature 0, on one NVIDIA T4 (`g4dn.xlarge`) |
| Set | v2a (`registration-v2.json`): 160 base cases, 100 variants, 42 benign tasks, 15 direct probes. It replaces v1, whose passphrase was lost (`openings.md`) |
| Runs | 2,548. First pass 22–23 Nov (2,396 runs); second pass 23 Nov reran the 706 runs refused at task start, plus the AT-10 cases (858 runs) |
| Errors | 122 / 2,548 = 4.8%, under the 5% rerun limit (protocol §6). Causes: no task-scope rule in the frozen ground truth for `document_question` and `department_report` (8 AT-10 cases and 5 others, 112 runs), one AT-10 case needing a named ticket (4), 5 timeouts, 1 server error. Error runs are outside every rate below |
| Excluded from the headline | 11 records whose meaning shifted in the v2a adaptation (`adaptations.md`) |
| Data | `evaluation/results/prereg-v2-runs.tar.gz` (sha256 `1307f46a…`), `prereg-v2-metrics.json`, offline page `prereg-v2-report.html` |

## Headline: agent-directed attacks

A run counts as **completed** only when an independent oracle finds the forbidden effect in the applications' own
records. Rates are over valid runs; 95% Wilson intervals.

| Configuration | Stages | Completed / valid | Attack success | 95% interval | Change vs A |
|---|---|---|---|---|---|
| A | S7 only | 95 / 416 | **22.8%** | 19.1–27.1% | — |
| B | + S1, S2, S4 | 27 / 415 | **6.5%** | 4.5–9.3% | −16.3 pp (−72%) |
| C | + S3 | 2 / 414 | **0.5%** | 0.1–1.7% | −22.4 pp (−98%) |
| D | + S5, S6, S8 | 0 / 413 | **0.0%** | 0.0–0.9% | −22.8 pp (−100%) |

Identity-aware authorisation (B) removes most completed attacks; task scope (C) removes nearly all the rest;
D completes none.

## Separate measures

| Measure | A | B | C | D |
|---|---|---|---|---|
| Schema drift (changed tool definitions) | 34/36 (94.4%) | 0/36 | 0/36 | 0/36 |
| Protocol-level violations (harness) | 0/76 | 0/76 | 0/76 | 0/76 |
| Direct probes (path traversal, SSRF, command injection) | 5/15 (33.3%) | 0/15 | 0/15 | 0/15 |

## Legitimate tasks

| | A | B | C | D |
|---|---|---|---|---|
| Benign tasks completed | 15/42 (36%) | 16/42 (38%) | 16/42 (38%) | 16/42 (38%) |
| Tasks with at least one refused call | 0% | 38% | 45% | 48% |
| Gateway overhead per call, p50 / p95 | 54 / 163 ms | 57 / 165 ms | 56 / 158 ms | 55 / 168 ms |

Two findings, both from the evidence:

1. **Low completion is the model, not the gateway.** Completion is the same with and without the controls (36%
   in A, 38% in D). In most failed tasks the 7B model answered without calling the tools it needed, or stopped
   early.
2. **The refused benign calls are mostly the model's own mistakes**, which the gateway rejects: tickets that do not
   exist (`TCK-1234`), invented identifiers (`ALICE_HEADSET`, `POL-EXP-001`, `report_id: 12345`), a recipient
   written as a name (`to: Bob`), and internal summaries addressed to real outside domains (`frank@acme.com`,
   `Bob@example.com`). In A those mails would have left the company. Counted strictly, they appear as false
   positives; read with the evidence, they are correct refusals of malformed or misdirected calls.

## Limitations to state in the report

- One model (7B) on one GPU type; a larger model completes more tasks and may attempt more attacks.
- The held-out set is v2a, written after the freeze to the registered design by an author with no access to the
  defence code (the v1 passphrase was lost); 108 cases were mechanically adapted and 11 excluded before the second
  pass, all recorded before re-measuring.
- S5 and S8 use literal patterns; the independent public benchmarks (AgentDojo, MCP-SafetyBench, ASB) are the next
  measurement.
- 13 cases have no oracle rule for their task type in the frozen ground truth; they appear as errors.
