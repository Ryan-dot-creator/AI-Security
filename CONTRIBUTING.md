# Working on this repository

Rayen and Hamza work as **one team**: one shared queue, issues worked on together, and changes reviewed together.
There are no separate owners and no requirement for a second approval from one specific person.
The rule is: **nothing reaches `main` without going through a pull request that the team has reviewed.**

## Flow

```
issue (Ready) ──► branch ──► commits ──► pull request ──► joint review ──► merge ──► issue closes
```

| Step | How |
|---|---|
| 1. Pick | Take the top **Ready** issue in the shared queue whose dependencies are done. Move it to **In progress**. Assignees are optional. Keep work in progress small: finish before starting the next. |
| 2. Branch | From an up-to-date `main`: `git switch -c m1-02-separate-gateway-storage` (issue key + short name). |
| 3. Commit | Small commits. Mention the issue: `M1-02: give gateway its own volume (#5)`. |
| 4. Check | `AISEC_REQUIRE_LAB=1 .venv/bin/python -m pytest -rs` passes locally (Keycloak and OPA running). Say so in the PR, including any skips. |
| 5. Pull request | Title starts with the issue key. Body says `Closes #N`. Fill in the template checklist. Move the issue to **Review**. |
| 6. Joint review | The team reads the diff together, runs it if behaviour changed, and records the outcome in the PR (a comment such as "Reviewed together: tests and smoke cases pass"). Either of you may then merge. |
| 7. Merge | Squash-merge. The issue closes automatically; the board moves it to **Done**. |

If you are stuck, add the `blocked` label and write what you are waiting for in the issue.

## Evidence

Every issue that claims something works attaches evidence: the command run, its output, and the commit tested.

| What | Where |
|---|---|
| Short results (test summary, verdict JSON, run manifest) | `docs/validation/evidence/<run-id>/`, committed |
| Raw run output, transcripts, large campaign results | `var/runs/<run-id>/` (git-ignored); link or attach a zip to the issue |
| A decision that changes the plan or the requirements | New record in `docs/decisions/`, plus a row in its README |

## Never commit

- Private keys, tokens, real credentials. `var/` holds runtime keys and databases and is git-ignored.
- Anything about a real person or a real organisation. All data is synthetic.
- Results of tests against any system this project did not deploy. We only attack our own lab.

## Definition of Done

- [ ] Acceptance criteria of the issue met
- [ ] Tests pass; failures or skips stated in the PR
- [ ] Evidence attached, naming the tested commit
- [ ] Reviewed jointly (outcome recorded in the PR) and merged
- [ ] Docs or decision log updated if behaviour changed
