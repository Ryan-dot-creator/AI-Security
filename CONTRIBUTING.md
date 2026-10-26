# Working on this repository

Two people, one rule: **nothing reaches `main` without the other person's review.**

## Flow

```
issue (Ready) ──► branch ──► commits ──► pull request ──► review by the other member ──► merge ──► issue closes
```

| Step | How |
|---|---|
| 1. Pick | Take a **Ready** issue whose dependencies are done. Assign yourself, move it to **In progress**. One active issue per person. |
| 2. Branch | From an up-to-date `main`: `git switch -c m1-02-separate-gateway-storage` (issue key + short name). |
| 3. Commit | Small commits. Mention the issue: `M1-02: give gateway its own volume (#5)`. |
| 4. Check | `.venv/bin/python -m pytest` passes locally. Say so in the PR, including any skips. |
| 5. Pull request | Title starts with the issue key. Body says `Closes #N`. Fill in the template checklist. Move the issue to **Review**. |
| 6. Review | The other member reads the diff, runs it if behaviour changed, and approves or asks for changes. |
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
- [ ] Reviewed by the other member and merged
- [ ] Docs or decision log updated if behaviour changed
