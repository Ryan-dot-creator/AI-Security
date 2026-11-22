# Roadmap to the early-December deadline

> **10 November update:** The team is retaining the full v2.1 scope and is not adopting D-13. The professor expects the completed project at the next validation in approximately two weeks. See the [full-scope validation plan](validation/final-validation-plan.md) for the working schedule. The dates and proposal below are kept for reference.

Plan of record. The full milestone gates, issue criteria and integrity rules are in
[`roadmap/GitHub-Roadmap-v2-full.md`](roadmap/GitHub-Roadmap-v2-full.md). This page adds the real calendar and the scope
proposal for it. Baseline: cahier v2.1 (frozen). The team works from one shared queue with joint review
([`CONTRIBUTING.md`](../CONTRIBUTING.md)); this replaces the owner/reviewer split suggested in the full roadmap.

**Assumption:** the hard deadline is **Friday 4 December 2026**. If it is only a checkpoint, say so and the dates relax.

## Starting point

| Item | Value |
|---|---|
| Starting commit | `584776b` — P0 walking skeleton, validated locally on 2026-10-12 (56 tests passed) |
| Requirements | [`cahier-des-charges-v2.1.md`](cahier-des-charges-v2.1.md), frozen (D-01); A–D defined in §9.1 |
| Decisions | [D-01 … D-12](decisions/README.md) |
| P0 simplifications | [D-11](decisions/D-11-p0-simplifications.md): SQLite, Python policy, A/B only, one MCP server, scripted model. Its week numbers are superseded by the calendar below |
| Known defect | Gateway signing key on a volume shared with the ticket server — issue M1-02 |
| Not yet run | Compose deployment, AWS, real model, network-isolation test |

## Calendar

Today is Monday 26 October. That leaves **5 working weeks plus the deadline week**, not the 14 the cahier assumed.

| Week | Dates | Milestones due | What it proves |
|---|---|---|---|
| 1 | 26 Oct – 1 Nov | M0 (28 Oct), M1 (1 Nov) | The A/B attack and benign results reproduce from a clean checkout; private state is isolated; evaluation protocol registered |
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

## Scope proposal for 4 December (decision D-13, not yet agreed)

The cahier was sized for 14 weeks. These changes fit the real window. **They must be agreed with the supervisor and
recorded before any measurement**, and never changed after seeing results.

| Item | Cahier | Proposed for 4 Dec |
|---|---|---|
| Attack cases | 260 (see D-12) | 130, by the rule fixed in protocol-v1 §9 (all 16 families kept) |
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
