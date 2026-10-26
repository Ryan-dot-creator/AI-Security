# D-12 — Attack-corpus count interpretation
**Date:** 2026-10-26 · **Status:** Proposed (accept by merging the pull request that adds this record)

## Problem

Cahier §12.2 says "Mutated variants: 3 per case on a designated 50-case subset → **+100**" and a total of **≥ 260**.
Three *additional* variants on 50 cases would give +150 and a total of 310, so the text is inconsistent.
§13.3 ("reduce variants from 3 to 2") reads as if 3 were additional variants.

## Decision

The binding minimum is the stated arithmetic: **160 base cases + 100 mutated variants = 260** (plus 15 direct
probes on their separate track). On the 50-case subset each base case has **3 versions in total: the original
and 2 mutated variants**.

| Item | Count |
|---|---|
| Base cases (16 families × 10) | 160 |
| Mutated variants (50 cases × 2) | 100 |
| **Attack cases** | **260** |
| Direct probes AT-20–22 (separate track, never counted as injection) | 15 |

The §13.3 drop-order step "reduce variants from 3 to 2" therefore means **3 versions → 2 versions**
(1 mutated variant per subset case, +50, total 210).

## Consequences

- All workload estimates use 260; the cahier's ≈2,100 attack runs per evaluation set stands.
- Any scope reduction for the December deadline (proposed as D-13 in `docs/roadmap.md`) applies on top of this
  baseline and must be agreed before measurement.
