# Roadmap to the early-December deadline

Plan of record. The full milestone gates, issue criteria and integrity rules are in
[`roadmap/GitHub-Roadmap-v2-full.md`](roadmap/GitHub-Roadmap-v2-full.md). This page adds the real calendar and the scope
proposal for it. Baseline: cahier v2.1 (frozen).

**Assumption:** the hard deadline is **Friday 4 December 2026**. If it is only a checkpoint, say so and the dates relax.

## Calendar

Today is Monday 26 October. That leaves **5 working weeks plus the deadline week**, not the 14 the cahier assumed.

| Week | Dates | Milestones due | What it proves |
|---|---|---|---|
| 1 | 26 Oct – 1 Nov | M0 (28 Oct), M1 (1 Nov) | Another member reproduces the A/B attack and benign results; private state is isolated; evaluation protocol registered |
| 2 | 2 – 8 Nov | M2, M3 (8 Nov), in parallel | Real model on AWS; role/resource policy and persistent state |
| 3 | 9 – 15 Nov | M4 (15 Nov) | Permission-filtered retrieval, four tools on two servers, repeatable content attacks |
| 4 | 16 – 20 Nov | M5, M6, M7 (20 Nov) | C and D work; unattended campaigns; minimal dashboard. **Feature freeze Fri 20 Nov** |
| 5 | 23 – 27 Nov | M8 (27 Nov) | Full A–D evaluation on the frozen release |
| 6 | 30 Nov – 4 Dec | M9 (3 Dec) | Report, demo rehearsal, tagged release. 4 Dec is buffer |

After the freeze, protections do not change. A change means a new evaluated version and reruns.

## Week 1, day by day

| Days | Work | Issues |
|---|---|---|
| Mon–Tue | Push the repo, create milestones/labels/issues, README | M0-01, M0-02, M0-03 |
| Tue–Wed | Separate gateway secrets from ticket storage (first code change). In parallel, reproduce the 56 tests | M1-02, M1-01 |
| Thu–Fri | Compose from a clean checkout; identity binding, retry and oracle checks | M1-03, M1-04 |
| Sat–Sun | Register and hash the evaluation protocol before any C/D work; first demo | M1-05 |

## Scope proposal for 4 December (decision D-12, not yet agreed)

The cahier was sized for 14 weeks. These changes fit the real window. **They must be agreed with the supervisor and
recorded before any measurement**, and never changed after seeing results.

| Item | Cahier | Proposed for 4 Dec |
|---|---|---|
| Attack cases | at least 260 | about half, core families only; exact set fixed in M1-05 |
| Benign tasks | at least 40 | about 25 |
| Repeats on random cases | 5 | 3 |
| Policy engine | OPA/Rego | Python policy behind the same input/output contract; OPA only if M3 finishes early |
| State | PostgreSQL | SQLite kept; concurrent-retry tests kept |
| Dashboard | full views | minimal: launch, per-case evidence, export (the cut line below applies) |
| Inference | Ollama vs vLLM | one backend |

## Cut line

| Drop first | Never drop |
|---|---|
| Dashboard polish: replace with script-generated report | A–D all runnable |
| vLLM comparison | Independent oracles with known positives and negatives |
| Cases beyond the agreed core minimum | B-versus-C task-limit experiment |
| Optional integrations | Cost to legitimate work measured |
