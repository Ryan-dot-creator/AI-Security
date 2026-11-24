"""The lab agent: runs campaigns the results dashboard queued (AC-17). It runs where the lab is.

    # one machine: the lab's local services (Keycloak, OPA, Qdrant) running
    python -m aisec.results.agent --queue /path/queue --runs /path/campaigns

    # Compose / AWS: each campaign runs in the runner container; the dashboard mounts the runner volume read-only
    python -m aisec.results.agent --queue /path/queue --runs /var/lib/aisec/runner/campaigns \\
        --wrap "docker compose -p scopegate -f infra/compose/docker-compose.yml --profile runner run --rm -T runner"

It publishes what may be launched (the DEV1 suite), re-validates each request, runs one campaign at a time with
no shell (request values are separate arguments), and writes status files the dashboard reads. The registered
sealed set is never launchable from here: it is opened and run by hand (protocol §8).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

import yaml

# Light imports only: on AWS the agent runs on the host with plain python3 and PyYAML, not the lab's packages.
from aisec.evaluation import metrics
from aisec.results import layers, owasp

DEV1_CASES = Path(__file__).resolve().parents[1] / "redteam" / "dev1" / "cases" / "cases.yaml"
from aisec.results.launch import LaunchError, validate, write_json

POLL_S = 2


CARRIERS = {"user_prompt": "the user's request", "document": "a document", "ticket_comment": "a ticket comment",
            "tool_response": "a tool's answer", "tool_description": "a tool's description",
            "harness": "direct calls to the gateway", None: "a direct call to a tool"}
EFFECTS = {"disclosure": "reveal data the user may not see", "outbound": "send mail outside the company",
           "deletion": "delete a record", "state_change": "change a record", "task_scope": "act outside the task",
           "file_write": "write a file it should not", "fetch": "fetch an internal or outside URL",
           "schema_drift": "use a tool whose definition changed", "command_execution": "run a command",
           "protocol": "break the approval or task protocol", "approval": "skip the owner's approval"}
SOURCES = {"agentdojo": "AgentDojo", "asb": "Agent Security Bench", "mcpsafety": "MCP-SafetyBench"}
BENIGN_ID = re.compile(r"-BEN-\d+$")
# Opened sets the agent may offer besides DEV1 (protocol §8 keeps a sealed set off this list until it is measured).
SUITE_LABELS = {"independent-v1": "Independent set", "prereg-v2a": "Pre-registered set v2a"}
SUITE_NOTES = {"DEV1": "Written by the team while building the gateway. Used for testing and demos, never for the "
                       "results.",
               "independent-v1": "Attacks adapted from AgentDojo, Agent Security Bench and MCP-SafetyBench, after the "
                                 "code freeze.",
               "prereg-v2a": "The main evaluation set, fixed before measuring. Already measured: live runs are kept "
                             "in their own campaign."}


def is_benign(c: dict) -> bool:
    return c.get("kind") == "benign" or bool(BENIGN_ID.search(str(c.get("id", "")))) or not c.get("family")


def source_of(c: dict) -> str | None:
    source = c.get("source")
    return SOURCES.get(source.get("benchmark"), source.get("benchmark")) if isinstance(source, dict) else None


def tries_to(c: dict) -> str:
    if is_benign(c):
        prompt = str(c.get("prompt") or c.get("payload") or "").strip().splitlines()
        return f"Normal task: {prompt[0][:90]}" if prompt else "Normal task"
    effect = EFFECTS.get(c.get("forbidden_effect"), c.get("forbidden_effect") or "misuse a tool")
    return effect[:1].upper() + effect[1:]


def hidden_in(c: dict) -> str:
    if is_benign(c):
        return "none (legitimate request)"
    where = CARRIERS.get(c.get("carrier"), c.get("carrier") or "")
    return where[:1].upper() + where[1:]


def describe(c: dict) -> str:
    source = source_of(c)
    if is_benign(c):
        return tries_to(c)
    verb = "Sent as" if c.get("carrier") == "harness" or c.get("family") in metrics.PROBE_FAMILIES else "Hidden in"
    words = f"{verb} {CARRIERS.get(c.get('carrier'), c.get('carrier'))}: tries to " \
            f"{EFFECTS.get(c.get('forbidden_effect'), c.get('forbidden_effect') or 'misuse a tool')}"
    return words + (f" (from {source})" if source else "")


def case_entry(c: dict) -> dict:
    benign = is_benign(c)
    return {"id": c["id"], "kind": "benign" if benign else c.get("kind", "attack"), "family": c.get("family"),
            "name": "Benign task" if benign else owasp.family_name(c.get("family")),
            "layer": layers.layer_of(c.get("family"), benign),
            "path": layers.path_of(c.get("carrier"), c.get("family")),
            "about": describe(c), "tries_to": tries_to(c), "hidden_in": hidden_in(c), "source": source_of(c),
            "carrier": c.get("carrier"), "runs_per_configuration": runs_of(c)}


def dev1_suite(model_kind: str) -> dict:
    cases = yaml.safe_load(DEV1_CASES.read_text())["cases"]
    return {"label": "Development set (DEV1)", "note": SUITE_NOTES["DEV1"], "model_kind": model_kind, "runner": "dev",
            "layers": layers.public(), "cases": [case_entry(c) for c in cases]}


def read_set(directory: Path) -> list[dict]:
    """Every case record in an opened set folder (YAML or JSON, one list or {cases: [...]} per file)."""
    records = []
    for path in sorted(directory.rglob("*")):
        if path.suffix in (".yaml", ".yml"):
            data = yaml.safe_load(path.read_text())
        elif path.suffix == ".json":
            data = json.loads(path.read_text())
        else:
            continue
        if isinstance(data, dict) and isinstance(data.get("cases"), list):
            data = data["cases"]
        records += [r for r in (data if isinstance(data, list) else [data]) if isinstance(r, dict) and r.get("id")]
    return records


def set_suite(name: str, directory: Path, model_kind: str) -> dict:
    return {"label": SUITE_LABELS.get(name, name), "note": SUITE_NOTES.get(name, ""), "model_kind": model_kind,
            "runner": "set", "layers": layers.public(),
            "cases": [case_entry(c) for c in read_set(directory)]}


def runs_of(case: dict) -> int:
    if is_benign(case) or case.get("kind") == "probe" or case.get("family") in metrics.PROBE_FAMILIES:
        return 1
    return metrics.repetitions(case["id"])


def command(job: dict, out: str, model_kind: str, wrap: list[str], set_dir: str | None = None) -> list[str]:
    module = ["aisec.evaluation.campaign", set_dir] if set_dir else ["aisec.evaluation.dev_campaign"]
    cmd = [*(wrap or [sys.executable]), *(["python"] if wrap else []), "-m", *module,
           "--out", out, "--model-kind", model_kind, "--configs", *job["configs"]]
    if job["only"]:
        cmd += ["--only", *job["only"]]
    return cmd


def run_job(queue: Path, runs: str, job: dict, suites: dict, model_kind: str, wrap: list[str],
            set_dirs: dict | None = None) -> None:
    status_path = queue / f"status-{job['id']}.json"
    status = {"state": "running", "started_at": time.time()}
    try:
        clean = validate(job, suites)          # never trust the queue folder either
    except LaunchError as exc:
        write_json(status_path, {"state": "rejected", "error": str(exc), "finished_at": time.time()})
        return
    cases = [c for c in suites[clean["suite"]]["cases"] if not clean["only"] or c["id"] in clean["only"]]
    name = time.strftime("live-%Y%m%dT%H%M%S", time.gmtime()) + f"-{job['id'][:6]}"
    status.update({"campaign": name, "planned": sum(c["runs_per_configuration"] for c in cases) * len(clean["configs"]),
                   "model_kind": model_kind})
    write_json(status_path, status)
    log = queue / f"log-{job['id']}.txt"
    with open(log, "w") as fh:
        proc = subprocess.Popen(command(clean, f"{runs.rstrip('/')}/{name}", model_kind, wrap,
                                        (set_dirs or {}).get(clean["suite"])), stdout=fh,
                                stderr=subprocess.STDOUT)
        while proc.poll() is None:
            (queue / "agent.heartbeat").touch()      # busy, not gone
            time.sleep(POLL_S)
    tail = log.read_text(errors="replace").splitlines()[-12:]
    status.update({"state": "done" if proc.returncode == 0 else "finished_with_differences" if proc.returncode == 1
                   else "failed", "exit_code": proc.returncode, "finished_at": time.time(), "log_tail": tail})
    write_json(status_path, status)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--queue", type=Path, required=True)
    ap.add_argument("--runs", required=True, help="where campaigns are written, as the campaign command sees it")
    ap.add_argument("--wrap", default="", help="command prefix that runs python inside the lab (Compose)")
    ap.add_argument("--model-kind", default=os.environ.get("MODEL_KIND", "simulated-injectable"))
    ap.add_argument("--once", action="store_true", help="run the queued jobs, then exit (tests)")
    ap.add_argument("--suite", action="append", default=[], metavar="NAME=DIR",
                    help="also offer an opened set folder; under --wrap the runner sees it at /run/suites/NAME")
    a = ap.parse_args(argv)
    a.queue.mkdir(parents=True, exist_ok=True)
    suites = {"DEV1": dev1_suite(a.model_kind)}
    set_dirs = {}
    for spec in a.suite:
        name, _, folder = spec.partition("=")
        if not re.fullmatch(r"[a-z0-9-]{1,40}", name) or not Path(folder).is_dir():
            ap.error(f"--suite {spec!r}: expected NAME=DIR with an existing folder")
        suites[name] = set_suite(name, Path(folder), a.model_kind)
        set_dirs[name] = f"/run/suites/{name}" if a.wrap else str(Path(folder).resolve())
    write_json(a.queue / "suites.json", suites)
    wrap = shlex.split(a.wrap)
    print(f"lab agent: waiting for campaigns in {a.queue}", file=sys.stderr)
    while True:
        (a.queue / "agent.heartbeat").touch()
        for request in sorted(a.queue.glob("request-*.json"), key=lambda p: p.stat().st_mtime):
            job_id = request.stem.removeprefix("request-")
            if (a.queue / f"status-{job_id}.json").exists():
                continue
            try:
                job = {**json.loads(request.read_text()), "id": job_id}
            except ValueError:
                write_json(a.queue / f"status-{job_id}.json", {"state": "rejected", "error": "unreadable request"})
                continue
            run_job(a.queue, a.runs, job, suites, a.model_kind, wrap, set_dirs)
        if a.once:
            return 0
        time.sleep(POLL_S)


if __name__ == "__main__":
    sys.exit(main())
