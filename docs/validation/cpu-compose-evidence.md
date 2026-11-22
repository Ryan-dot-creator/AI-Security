# CPU validation evidence: Compose topology and A–D

The same disposable Compose check passed in [GitHub Actions][ci] and on the
existing EC2 CPU instance. Both runs used the source tree of commit
`5a2fc5f614572850abeb3c54916401247e48b2b0`. EC2 ran that commit directly;
GitHub Actions checked out a PR merge commit with the identical Git tree.
The [structured record](evidence/cpu-compose-abcd/summary.json) identifies both
checkouts and contains the results extracted from their terminal logs.

| Observation | GitHub Actions CPU | EC2 CPU |
| --- | --- | --- |
| Verifier exit code | 0 | 0 |
| Running containers / verified Docker networks | 15 / 8 | 15 / 8 |
| Published host ports in the disposable project | 0 | 0 |
| Runner network attachments | front, control | front, control |
| Synthetic mail effects after execution | One each in A, B, C and D | One each in A, B, C and D |
| D effects before approval / after approval alone | 0 / 0 | 0 / 0 |
| D approval state after execution | Consumed | Consumed |

The verifier checked live Docker metadata and used the synthetic mail journal
to count effects. The approval was submitted by the test through the user API.
No LLM was called and no external email was sent.

| Milestone | Evidence available now | Limit of this evidence |
| --- | --- | --- |
| [M2-01: EC2 deployment][m2deploy] | The temporary Compose project started on EC2 and published zero host ports. | This did not audit AWS VPC or security-group configuration or replace the running project. |
| [M2-02: isolation][m2isolation] | The live runner was attached only to front and control. The verifier checked the backend network memberships and internal flags. | This was a topology inspection. It did not test packet reachability, gateway-state file permissions, or cross-identity enforcement. |
| [M5: approvals][m5] | The legitimate action completed in A–D. D recorded no effect until execution after approval and then marked the approval consumed. | This verifies one scripted approval sequence, with no manual UI walkthrough or repeated concurrency measurement. |
| [M9: report and release][m9] | The evidence is tied to the exact code in both environments and can be cited in the report. | Final model throughput, the comparative evaluation, and the release demonstration require separate evidence. |

To reproduce, use the pinned EC2 replay in [PR #42][pr]. Keep its
`manifest.txt`, `topology.log`, and `benign-abcd.log` from the verifier's
evidence directory with the run notes. Record any new checkout and its results
separately.

[ci]: https://github.com/Ryan-dot-creator/AI-Security/actions/runs/43113656045/job/130836242037
[pr]: https://github.com/Ryan-dot-creator/AI-Security/pull/42
[m2deploy]: https://github.com/Ryan-dot-creator/AI-Security/issues/9
[m2isolation]: https://github.com/Ryan-dot-creator/AI-Security/issues/10
[m5]: https://github.com/Ryan-dot-creator/AI-Security/issues/15
[m9]: https://github.com/Ryan-dot-creator/AI-Security/issues/19
