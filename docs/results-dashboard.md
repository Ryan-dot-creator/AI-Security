# ScopeGate Results — the reviewers' dashboard

ACME Workspace is the employee application: it always uses gateway D and shows no diagnostics. **ScopeGate
Results** is where reviewers compare configurations A–D, read why each call was refused, check the independent
evidence, and export the results. It reads campaign folders and proof folders **read-only**, holds no lab
credentials and starts nothing, so it can never change what is measured.

## Views

| View | What it answers |
|---|---|
| Overview | Does each layer stop more attacks? Headline attack success A→D with 95% Wilson intervals, then schema drift, protocol-level violations and direct probes (each its own measure, as protocol-v1 §6 requires), legitimate-task completion and false positives, gateway overhead (p50/p95, the gateway's own stages only) and the rules that stopped attacks |
| Attack families | AT-01…AT-16 and AT-20…22 against A–D; select a family to see its runs |
| OWASP LLM Top 10 | The same runs by risk (LLM01…LLM10), using the project's family-to-risk mapping (`aisec/results/owasp.py`); risks no family covers are marked |
| Runs | Every run, filterable by configuration, outcome, measure and family, searchable by case, rule or carrier |
| Run detail | The prompt and planted carriers, every call with the gateway's decision, rule, reason and time, the oracle's verdict, and what the mail sink, ticket and document services and the report sandbox recorded |
| Compare campaigns | Two campaigns side by side (stand-in against real model, two commits), with the cases whose outcome changed |
| Proofs | The evidence folders of the launch and check scripts, each with the commit it ran |

Every number comes from `aisec.evaluation.metrics`, the same functions the report uses; a test checks that the
dashboard's figures equal `metrics.report` exactly.

### What the page warns about

| Warning | When |
|---|---|
| Scripted stand-in | The runs used `simulated-injectable`: they validate the lab and the oracles, not a model |
| Not the registered set | The manifest reports registration problems (DEV1, or any partial set) |
| Not the pinned release | `--expect-commit` is given and the campaign's commit differs |
| Rerun required | Errors exceed 5% of runs (protocol §6) |
| Mixed models | Runs from more than one model or model setting in one folder |
| Mixed commits | Runs from more than one commit, or runs that do not record one |

## Run it

```bash
# one machine
python -m aisec.results --runs /path/to/campaigns --proofs ~/scopegate-evidence \
    --expect-commit <pinned sha>                                   # http://127.0.0.1:8091

# AWS (aisec-lab): from the lab image, on the host's loopback; open it through the tunnel
docker run --rm --network host --read-only \
  -v /path/to/campaigns:/runs:ro -v "$HOME/scopegate-evidence:/proofs:ro" \
  "$LAB_IMAGE" python -m aisec.results --runs /runs --proofs /proofs --expect-commit <pinned sha>
```

`--runs` takes a campaign folder (the `--out` of `aisec.evaluation.campaign` or `dev_campaign`) or a folder of
them, and can be repeated. The dashboard has no sign-in, so it refuses to listen on anything but loopback.

## Launch a campaign live (AC-17)

The launch view is the red-team platform's control panel. Choose an attack set (DEV1, and any opened set the agent
was given with `--suite NAME=DIR`, such as the independent set or the already-measured pre-registered set), then what
to attack: one button per part of the system (`aisec/results/layers.py`: the AI agent, MCP tool definitions, rights
and task scope, data leaving the company, the gateway's own mechanisms, the MCP servers), a whole family, or single
cases, each described in words. Live runs always go into their own `live-*` campaign and are never pooled with
measured results. The overview groups every attack run by the same targets.

The **Launch a campaign** view runs DEV1 cases now, in the configurations chosen, and shows progress until the
results open. The dashboard itself never gets lab access: it only writes a request into a queue folder. The **lab
agent** runs where the lab is, publishes what may be launched, checks each request again, runs one campaign at a
time without a shell, and writes its status. Launching needs the passphrase set for the dashboard
(`RESULTS_LAUNCH_PASSPHRASE`). The registered sealed set is never launchable from here.

```bash
# one machine (Keycloak, OPA and Qdrant running)
python -m aisec.results.agent --queue ~/scopegate-queue --runs ~/campaigns &
RESULTS_LAUNCH_PASSPHRASE='<choose one>' python -m aisec.results \
    --runs ~/campaigns --launch-queue ~/scopegate-queue
```

On AWS (`aisec-lab`), with the lab already up under Compose project `<project>`:

```bash
# the queue is shared by the agent (you) and the dashboard container (uid 10003, which owns the evidence volume)
sudo install -d -o 10003 -g "$(id -g)" -m 2770 ~/scopegate-queue

# the agent, on the host: plain python3 with PyYAML, from the checkout of the pinned commit
cd ~/AI-Security && PYTHONPATH=src MODEL_KIND=openai-compatible python3 -m aisec.results.agent \
  --queue ~/scopegate-queue --runs /var/lib/aisec/runner/campaigns --model-kind openai-compatible \
  --wrap "docker compose -p <project> --env-file <lab env file> -f infra/compose/docker-compose.yml --profile runner run --rm -T runner"

# the dashboard, from the lab image, reading the runner's evidence volume read-only
docker run --rm --network host --read-only --user 10003:10003 --group-add "$(id -g)" \
  -e RESULTS_LAUNCH_PASSPHRASE='<choose one>' \
  -v <project>_runner-data:/runs:ro -v ~/scopegate-queue:/queue -v ~/scopegate-evidence:/proofs:ro \
  "$LAB_IMAGE" python -m aisec.results --runs /runs/campaigns --proofs /proofs --launch-queue /queue
```

The AWS form is not yet checked on the instance: it is part of the RC1 validation (step 2 of the plan).

## Export

| Button | File |
|---|---|
| Report (HTML) | One self-contained page with the campaign's data embedded: opens anywhere, offline, with every view and run detail. For the evidence index and the demo backup |
| Runs (CSV) | One row per run: case, family, configuration, outcome, measure, refusing rules, OWASP risks |
| Data (JSON) | The summary and the run rows |

Without a server: `python -m aisec.results.export <campaign-folder> --out report.html --expect-commit <sha>`.

## Security

| Concern | Measure |
|---|---|
| Evidence is attacker-influenced text | Inserted only with `textContent`; a test fails on `innerHTML` and similar. The page's CSP forbids inline script and style and every external resource |
| Exported report | Every `<` in the embedded data is escaped; the page's own CSP allows exactly its inline style and script by hash |
| CSV opened in a spreadsheet | Values that start like a formula are prefixed with `'` |
| Files served | Only evidence files and proof files the listing names; requests never carry a path. `lab.env` is never listed |
| Changes | Every method but GET/HEAD is refused |

## Commits

Each evidence file records the commit that produced it (the campaign driver stamps it after every run), and the
manifest records the commit of the last invocation. The page warns when a campaign's runs come from more than one
commit, when they differ from the manifest, or when they predate this record.
