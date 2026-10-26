# Agentic AI Security Platform: GitHub roadmap

Prepared for Rayen Hassen and Hamza Kalai. Revised 26 October 2026.

**Version:** 2.0. **Requirements baseline:** `Cahier-des-Charges-v2.1.md`, including its decision log. This roadmap organizes implementation without replacing the approved requirements.

**Repository status:** not inspected. The previously reviewed P0 used a scripted model, Python policies, SQLite, one MCP server and A/B configurations. Its report stated 56 passing tests. Treat these as previous evidence to reproduce, not current repository status.

## 1. What changes in this revision

- Keep M0–M9, milestone gates and the Definition of Done.
- Detail **12 implementation issues for M0–M2**. Create **one planning placeholder for each of M3–M9**, giving 19 initial issues total.
- Register and commit evaluation cases early, before developing the remaining C/D defenses. Separate pre-registration from independence.
- Fix the shared-volume/private-key exposure as the first code change after importing or locating the current source.
- Add an explicit cut line and backward scheduling rules. Calendar dates await the actual submission/defense deadline.
- Use the name **Agentic AI Security Platform**. M3 is **IAM and policy gateway**.

## 2. GitHub structure and Definition of Done

| Item | Purpose |
|---|---|
| Repository milestone | A working outcome with a demonstrated completion gate |
| Issue | One reviewable deliverable with an owner, acceptance criteria and evidence |
| Checklist | Small steps inside an issue |
| Pull request | Implementation reviewed by the other member and linked to the issue |
| Project board | Day-to-day status and priority across the issues |

Board statuses: **Backlog → Ready → In progress → Review → Done**. Use a `blocked` label and list prerequisite issue links in the issue body. Suggested fields: Priority, Assignee, Milestone and Size.

Area labels: `area:iam`, `area:gateway`, `area:agent`, `area:rag`, `area:redteam`, `area:oracle`, `area:infra`, `area:dashboard`, `area:evaluation`, `area:docs`. Type labels: `type:feature`, `type:bug`, `type:verification`, `type:decision`.

One lead owner and one reviewer per issue. Each member owns at least one defense and one attack family. Start with one active implementation issue per person. Split work that grows beyond a couple of focused sessions.

### Definition of Done

- [ ] The issue's deliverable and acceptance criteria are met.
- [ ] Relevant checks pass; failures and required skipped checks are explicitly reported.
- [ ] Evidence identifies the tested commit, configuration and run.
- [ ] The other member reviews the change and the linked pull request is merged.
- [ ] Documentation and the decision log reflect affected behavior.

A milestone closes only after its gate is demonstrated. Keep private keys, real credentials and runtime databases outside Git. Commit scripts, synthetic fixtures and evidence manifests. Store large raw evidence separately with traceable references.

## 3. Milestones, gates and dependencies

| ID | Milestone | Gate | Dependency |
|---|---|---|---|
| M0 | Repository and agreed backlog | Starting commit, requirements and first work queue are clear | None |
| M1 | Reproducible and isolated P0 | Another member reproduces A/B attack and benign outcomes; private state is isolated; evaluation protocol/cases are registered | M0 |
| M2 | AWS lab and real-model path | Real-model AWS runs produce independently checkable outcomes and measured throughput | M1 |
| M3 | IAM and policy gateway | Role/resource policies, task binding, OPA, persistent state and tool trust pass positive/negative checks | M1; can develop alongside M2 |
| M4 | Permission-aware RAG and tool environment | Permission-filtered retrieval and the required business tools work with repeatable content-delivered attacks | M2 and M3 |
| M5 | Task limits, approvals and export controls | C/D operate; task restrictions, approval security and export checks pass; useful tasks still complete | M3 and M4 |
| M6 | Automated red-team campaigns and oracles | Full supported campaigns run unattended with independent evidence and benign-task evaluation | Start contracts/cases in M1; complete after M4/M5 |
| M7 | Minimal dashboard and assessment exports | An authenticated user launches a campaign, inspects evidence and exports results | Stable campaign/result contract from M6 |
| M8 | Frozen comparative evaluation | A–D results, utility, errors, latency and uncertainty are reproducible | M2–M7 complete |
| M9 | Final demonstration and handover | Both members deploy, explain and reproduce the documented release | M8 |

Offensive work starts with the P0 replay and early evaluation registration. Continue attack/oracle development alongside each new defense. M6 consolidates the complete platform; it is not the start of red teaming.

## 4. The first 12 detailed issues

The keys below are planning identifiers, not existing GitHub issue numbers. Create only these detailed issues initially.

### M0 — three issues

| Key and title | Acceptance criteria |
|---|---|
| M0-01 Import/reconcile P0, requirements and decision inventory | Locate current source; preserve existing history where available; record the starting commit; include the approved cahier, A–D definitions and decision records; document P0 simplifications and unresolved corpus-count arithmetic |
| M0-02 Set up milestones, labels and the Project board | Create M0–M9; create these 12 detailed issues plus seven future-milestone placeholders; add owners/reviewers and dependencies; keep only unblocked first-sprint work in Ready |
| M0-03 Make the README and contribution workflow reproducible | Explain prerequisites, startup, test command, one benign case and one attack; document feature branches, linked pull requests, peer review and where evidence belongs |

M0-01 incorporates the previous roadmap's separate architecture/inventory issue, keeping the initial queue to 12 detailed issues.

### M1 — five issues

**Implementation order:** address M1-02 first after M0-01. Local baseline reproduction can run alongside that work. M1-05 must complete before tuning new C/D defenses.

| Key and title | Acceptance criteria |
|---|---|
| M1-01 Reproduce P0 and record the actual test inventory | Run the existing suite with required services available; report actual pass/fail/skip counts and versions; required checks cannot silently skip; reproduce the scripted A/B attack and benign cases |
| M1-02 Separate gateway secrets and backend storage | Give gateway private keys/task state gateway-only storage; give the ticket server separate storage; from the ticket runtime, gateway private files are inaccessible; public-key validation still uses JWKS; smoke cases still pass |
| M1-03 Build and verify the Compose deployment | Build from a clean checkout; verify addresses, readiness and storage ownership; define the actual agent/runner network position; another member can start the stack without copied runtime state |
| M1-04 Verify identity binding, retry behavior and independent oracles | Test wrong user/session/agent/task, invalid downstream tokens and duplicate retries; execute oracle known-positive/negative validation; archive attack and benign evidence with the tested commit |
| M1-05 Register and commit the evaluation protocol and reserved cases | Before implementing/tuning the remaining C/D defenses, commit and hash the protocol, case manifest, intended forbidden effects, denominators, repetition scheme and benign utility tests; document which A/B rules and attacks already exist; restrict consultation during tuning and record changes honestly |

**M1-02 issue labels:** `area:infra`, `area:gateway`, `type:bug`. **Priority:** High. **Dependency:** current Compose source available in M0-01. Attach a check from the running ticket service showing that gateway key/state cannot be read.

**M1-05 nuance:** early registration prevents post-hoc selection, but jointly authored or previously known cases are not independent. Do not backdate registration or claim it predates existing P0 policies. Preserve a separately sourced external evaluation set, adapted after the defense freeze, with adaptation and partial independence documented.

### M2 — four issues

| Key and title | Acceptance criteria |
|---|---|
| M2-01 Deploy the contained AWS lab | Record account/VPC choice and access model; deploy the verified Compose stack reproducibly; record deployed versions and configuration |
| M2-02 Verify runtime isolation and bypass resistance | From the agent's actual network position, direct protected MCP/backend access fails and gateway access succeeds; tool services cannot read gateway state; collect the planned credential, context-substitution and cross-identity checks |
| M2-03 Connect and verify a real tool-capable model | The real model completes a legitimate ticket workflow through the gateway; record model/backend/settings; distinguish model errors from deployment failures |
| M2-04 Replay the P0 cases and measure campaign throughput | Run attack and benign A/B cases with real-model transcripts and independent oracle evidence; measure tool-call correctness, latency and useful concurrency; select a workable campaign profile |

A real model refusing the injected instruction is an observation, not a broken prototype. Test gateway enforcement separately using deterministic direct requests. A scripted test can verify a forbidden request is blocked even when the real model never proposes it.

Use one inference backend initially. Compare vLLM and Ollama only if measured throughput or reliability makes the comparison necessary.

## 5. Seven future planning placeholders

Create one issue under each remaining milestone. Expand it into actionable implementation issues only when prerequisites are understood. Keep the acceptance gate below so deferred detail does not hide required scope.

| Placeholder title | Scope retained and completion gate |
|---|---|
| M3-PLAN Plan and deliver IAM/policy integration | Role/resource matrix; complete task lifecycle and live permission checks; OPA/Rego fail-closed decisions; PostgreSQL persistence/concurrency; approved-tool/schema-drift checks. Positive and negative tests support AC-02/03/08/10/11/16/18 |
| M4-PLAN Plan and deliver RAG/business-tool boundaries | Qdrant permission filtering before model context, provenance and poisoning fixtures; at least four tools across at least two MCP servers; tickets, documents, controlled mail and restricted actions; repeatable attacks and benign multi-tool tasks support AC-01/03/06/14 |
| M5-PLAN Plan and deliver C/D task/action controls | Frozen task scope; B-versus-C experiment with standing-policy permission verified; bound atomic approvals and human demo; pre-execution export checks and response inspection; deterministic approval simulation. Support AC-04/05/07/10/11 |
| M6-PLAN Complete campaign automation and oracle coverage | Expand the early runner to required attack families/mutations/multi-turn cases; independent effect-specific oracles with validated positives/negatives; verified resets, bounded execution and evidence capture; at least 40 benign tasks; separate evaluation corpora and direct-probe track. Support AC-09/12/14 |
| M7-PLAN Deliver minimal dashboard and exports | Authenticated campaign launch, status, individual decisions/evidence and structured/report exports; results clearly distinguish attempts, effects and errors. Support AC-17 and FR-80–84 |
| M8-PLAN Freeze and execute comparative evaluation | Versioned feature/policy freeze; external benchmark adaptation without tuning defenses; identical A–D workloads/settings/backend authorization; required repetitions; explicit denominators, utility, errors, p50/p95 latency and uncertainty; preserved reruns and reproducible evidence. Support AC-12–15 |
| M9-PLAN Deliver report, demonstrations and release | Clean deployment guide; requirement-to-evidence mapping; technical report/presentation with actual results; ownership, task-scope and human-approval demos plus a legitimate multi-step task; both members rehearse the documented release |

PostgreSQL and OPA remain in M3. Do not replace them during M1 just to make the prototype look complete. M2/AWS and M3/IAM can proceed in parallel once M1's foundation and contracts are stable.

**Requirements coverage remains AC-01–AC-18.** Placeholder issues are planning containers; break them down before starting implementation and close them only after linked deliverables demonstrate their gates.

## 6. Cut line: protect the required release

| Drop or simplify first | Preserve |
|---|---|
| Dashboard styling, extra comparison screens and advanced interactive charts; use scripts for report calculations/exports where useful | Minimal authenticated campaign/evidence dashboard required by AC-17, plus report/structured exports |
| Optional vLLM-versus-Ollama comparison; select one working backend | A real model on the instrumented tool path and a measured workable campaign profile |
| Extra cases, variants and families beyond the agreed core minimum | A–D runnable, B-versus-C experiment, required core-family coverage and explicitly agreed test minimums |
| Optional integrations, memory poisoning, extra-model breadth and third-party vulnerability hunting | Independent oracles validated with positive/negative cases, verified resets, useful-task measurement, identity/bypass checks and approval security |

Dropping the dashboard entirely changes the frozen cahier. If that becomes necessary, record the scope change and obtain the course supervisor's agreement where required. Scripts can replace advanced UI calculations; they do not silently satisfy a requirement to launch/inspect campaigns through a dashboard.

Do not reduce test counts or remove difficult cases after observing results. Any approved reduction must happen before final measurement and remain visible in the protocol/decision log. The original cahier's mutation arithmetic must be resolved: 160 bases plus 3 additional variants on 50 cases is 310; 3 total versions including originals is 260.

## 7. Calendar scheduling: fill in the real dates

**Pending inputs:** final report/submission deadline, defense date and any intermediate review dates. Use the earliest relevant hard deadline to plan required work, with the defense rehearsal scheduled separately if later.

Work backward from those dates. Preserve approximately the final 20% of the available calendar for final evaluation, analysis, report completion and rehearsal. For a genuine 14-week window this is roughly three weeks. A shorter remaining window requires replanning scope/workload rather than pretending a new 14 weeks begins now.

| Date to set | Scheduling rule |
|---|---|
| M9 report/release due | Official submission deadline; rehearsal before defense |
| M8 final evaluation complete | Leave time to analyze results and integrate them into the report |
| Feature freeze | Before final measurements; reserve evaluation/report/rehearsal time afterward |
| M7 minimal UI complete | Before freeze; later UI changes limited to fixes that do not change evaluated behavior |
| M4–M6 implementation gates | Fit required controls, tests and integration buffer before freeze |
| M2 and M3 due | Shared integration gate after parallel AWS/model and IAM/policy work |
| M1 due | Early enough to re-plan if reproducible P0 fails |
| M0 due | First working sessions |

Write report methods and architecture notes throughout the project. After freeze, protection changes require a new evaluated version and affected reruns. Due dates are not populated here because no actual deadline has been supplied.

## 8. First work queue and pair split

1. M0-01: locate/import current source, requirements and starting commit.
2. M1-02: make the private-state/storage fix the first implementation change.
3. In parallel, M0-02/03 and M1-01: board, README and local reproduction.
4. M1-03/04: verify Compose, identity checks, attack/oracle and benign evidence.
5. M1-05: commit the reserved evaluation protocol/cases before new C/D tuning.
6. Start M2/AWS-real-model and M3/IAM-policy in parallel; rotate ownership at the next integration gate.

Suggested initial split: Rayen leads A/B attack/oracle reproduction; Hamza leads storage/Compose isolation; each reviews the other. Then swap or share tasks so both members build an attack and a defense, including IAM work.

**First demonstration:** identify the scripted model, replay the deliberate protected-record release in A, show B denying the unauthorized read, and show a legitimate own-ticket request succeeding. The oracle's outcome must come from independent effects/state rather than the gateway alert.

## 9. Evaluation integrity checks

- Preserve development, early pre-registered and external-adapted sets separately. State actual knowledge/adaptation limits.
- Keep authentication, binding, downstream token issuance and backend authorization active in A–D. Disable only the documented added gateway protections.
- Treat schema-drift alerts separately from completed harmful effects.
- Inspect effects after timeouts as well; retain execution errors and observed effects without assuming an error means safety.
- Keep approval-simulator policies separate in reporting and demonstrate human approval separately.
- Calculate workload from actual case manifests, configurations, repetitions and simulator policies. Measure run time before promising campaign duration.
- Preserve initial runs and reruns, including the reason for rerunning. Apply the documented error-rate rule without hiding unfavorable runs.
- Token-validation tests cover implemented JWT checks; they alone do not establish full RFC 8693 endpoint compliance.

## 10. Next inputs for applying this in GitHub

- Repository URL and Project URL.
- Final submission deadline and defense date, plus any intermediate deadline.
- Confirmation of which prototype changes are already present in that repository.

Inspect existing issues/labels/milestones before creating anything to avoid duplicates. Dates and statuses must reflect verified facts. No GitHub content has been changed by this roadmap revision.

**References:** approved `Cahier-des-Charges-v2.1.md` and decision log; previously reviewed `agentic-ai-security-platform-p0.zip`; GitHub milestone documentation: https://docs.github.com/en/issues/using-labels-and-milestones-to-track-work/about-milestones
