# D-04 — Idempotency keyed on logical-operation identifiers
**Date:** 2026-10-12 · **Status:** Accepted, implemented · **Affects:** FR-103, AC-11

**Decision.** The trusted agent-host runtime assigns an operation id to each logical tool invocation and puts it
in the request's `_meta`; an HTTP hook copies it to `X-Operation-Id`, so transport resends carry it too. The
gateway deduplicates on `(task_id, op)` and refuses reuse with different arguments. The backend also
deduplicates on `(task_id, op)` from the downstream token, so a response lost after forwarding cannot cause a
second execution.

**Rationale.** An argument digest would wrongly merge two intended identical operations.

**Evidence.** `tests/test_idempotency.py`: retry executes once; two identical operations both execute; op reuse
with different arguments is refused; 8 concurrent duplicates execute once; backend dedup survives a lost response.
