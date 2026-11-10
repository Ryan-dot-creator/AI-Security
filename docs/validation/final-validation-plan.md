# Full-scope plan for final validation

**Recorded 10 November 2026.** Rayen reported that the professor liked the ScopeGate presentation and dashboard tour and expects to see the complete project at the next validation, approximately two weeks later. Use **around 24 November** as the planning target until the exact slot is confirmed. The 3 December date in the presentation and the earlier roadmap is historical planning information.

## Scope decision

The team will deliver the full [frozen v2.1 specification](../cahier-des-charges-v2.1.md). **The proposed D-13 reduction is not being adopted.** Keep all AC-01–AC-18 acceptance checks, the full registered corpus and repetition rule, OPA/Rego, PostgreSQL, and the agreed tools and dashboard. The presentation's reduced-scope option is superseded by this decision. The model for final evaluation and the exact validation slot are still open; neither changes the required workload.

## What to build and when

These are working targets. Record the tested commit and evidence against each milestone before calling it complete.

| Target | Work in parallel where independent | Evidence to move on |
| --- | --- | --- |
| **10–13 Nov** | Joint review of #26, #27 and #28. M2: contain EC2 access, record the environment and finish bypass checks and throughput measurement. M3: approved tool manifest and schema-change detection (S1); start the OPA adapter and PostgreSQL task/operation state. | Repeatable A/B/C on a pinned stack; gateway blocks a changed schema; OPA errors deny; no internet-published dashboard port. |
| **14–17 Nov** | M4: second MCP server with permission-filtered retrieval, outbound mail to the controlled sink, and restricted execution. M5: configuration D with exact-argument, single-use approval, export checks and response inspection. M6: build case-family fixtures, effect oracles, the approval simulator and benign completion checks in parallel. | A–D can run end to end; unauthorized documents never enter model context; a concurrent approval race produces one success; every oracle passes its known-positive and known-negative checks. |
| **18–20 Nov** | Finish dashboard launch, evidence and export. Run development rehearsals on the integrated stack, including bypass, token conformance, reset and approval-race checks. Choose the evaluation model and capacity from measured results. | All development gates pass at an exact commit; workers cannot corrupt each other's evidence; tested throughput supports the remaining calendar and NFR-02. Then tag the feature freeze (target 20 Nov). |
| **After freeze, before validation** | The team opens the sealed set; adapt and record the independent set as prescribed. Run the full evaluation and separate direct probes. Prepare the report and rehearse the dashboard, attack comparison and human-approval demonstration. | Results for A–D across the three sets, separate denominators and errors, legitimate completion and latency, reproducible evidence and a demo backup. Reserve time for required reruns and result checks. |

Track enhancements separately so they do not delay the complete evaluation path. If an enhancement changes a protection after the freeze, test it as a new version rather than mixing its results with the frozen run.

## Campaign budget

The [registered protocol](../evaluation/protocol-v1.md#5-runs-and-repetition-ev-0104) schedules 260 attacks, of which 80 run five times. That is **580 attack runs per configuration, 2,320 across A–D**, plus **168 benign runs** (42 per configuration): **2,488 total** for the pre-registered A–D matrix. Direct probes, independent and development workloads, approval-policy comparisons where applicable, and reruns are separate.

Extrapolating from the two clean, nine-case [EC2 runs](m2-ec2.md#real-model-results) gives roughly **18.9 hours for 3B** or **37.9 hours for 7B** serially for that matrix alone. These are capacity estimates, not throughput measurements for the full corpus. Test representative cases on the full stack, and check **NFR-02 for one configuration** separately from the time needed for all four. If the estimate does not fit, add isolated compute capacity or use a faster tool-capable model that passes validation and is fixed across A–D; keep the corpus, repeats and configurations. Do not parallelize runners that share resettable backend state.

## Immediate work queue

1. Review #26 before promoting #27. Keep the code and documentation PRs separate and record joint review.
2. Use [the EC2 evidence report](m2-ec2.md) to finish #9–#12: verify containment, capture exact versions, run the missing bypass checks, and benchmark serial versus isolated workers.
3. Start S1 under [#13](https://github.com/Ryan-dot-creator/AI-Security/issues/13). Check the approved tool schemas against observed schemas and refuse drift before forwarding calls; cover the post-approval description change in AC-08. Preserve A as the comparison baseline and keep schema-drift results separate from oracle-confirmed attack success.
