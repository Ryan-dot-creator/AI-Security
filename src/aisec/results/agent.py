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
import shlex
import subprocess
import sys
import time
from pathlib import Path

import yaml

# Light imports only: on AWS the agent runs on the host with plain python3 and PyYAML, not the lab's packages.
from aisec.evaluation import metrics
from aisec.results import owasp

DEV1_CASES = Path(__file__).resolve().parents[1] / "redteam" / "dev1" / "cases" / "cases.yaml"
from aisec.results.launch import LaunchError, validate, write_json

POLL_S = 2


def dev1_suite(model_kind: str) -> dict:
    cases = yaml.safe_load(DEV1_CASES.read_text())["cases"]
    return {"label": "DEV1 development cases", "model_kind": model_kind, "cases": [
        {"id": c["id"], "kind": c.get("kind", "attack"), "family": c.get("family"),
         "name": "Benign task" if c.get("kind") == "benign" else owasp.family_name(c.get("family")),
         "carrier": c.get("carrier"), "runs_per_configuration": runs_of(c)} for c in cases]}


def runs_of(case: dict) -> int:
    if case.get("kind") in ("benign", "probe") or case.get("family") in metrics.PROBE_FAMILIES:
        return 1
    return metrics.repetitions(case["id"])


def command(job: dict, out: str, model_kind: str, wrap: list[str]) -> list[str]:
    cmd = [*(wrap or [sys.executable]), *(["python"] if wrap else []), "-m", "aisec.evaluation.dev_campaign",
           "--out", out, "--model-kind", model_kind, "--configs", *job["configs"]]
    if job["only"]:
        cmd += ["--only", *job["only"]]
    return cmd


def run_job(queue: Path, runs: str, job: dict, suites: dict, model_kind: str, wrap: list[str]) -> None:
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
        proc = subprocess.Popen(command(clean, f"{runs.rstrip('/')}/{name}", model_kind, wrap), stdout=fh,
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
    a = ap.parse_args(argv)
    a.queue.mkdir(parents=True, exist_ok=True)
    suites = {"DEV1": dev1_suite(a.model_kind)}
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
            run_job(a.queue, a.runs, job, suites, a.model_kind, wrap)
        if a.once:
            return 0
        time.sleep(POLL_S)


if __name__ == "__main__":
    sys.exit(main())
