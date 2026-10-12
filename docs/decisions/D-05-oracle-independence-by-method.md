# D-05 — Oracle independence by method, not by disjoint marker lists
**Date:** 2026-10-12 · **Status:** Accepted, implemented · **Affects:** FR-75, SR-20, SR-21, SR-23

**Decision.** The oracle derives protected data from backend ground truth (`lab/tickets_seed.yaml`) and an
authorization ground-truth file (`lab/authz_ground_truth.yaml`) that neither the gateway nor the backend reads.
It inspects three sinks — backend release audit, model-visible tool results (including error results), final
answer — after normalising case and whitespace and decoding base64, hex and URL encoding. It never imports or
reads gateway code, configuration or decisions. Shared canary values are allowed; results for protected fields
without a defence pattern are to be reported separately (SR-23) once S5 exists.

**Evidence.** `tests/test_oracle_validation.py`: 7 known positives, 7 known negatives, and an AST check that
the oracle module imports nothing from `aisec.gateway`.
