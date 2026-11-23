"""Launching a campaign from the dashboard (AC-17), without giving the dashboard any lab access.

The dashboard only writes a request file into a queue folder. The lab agent (aisec.results.agent), which runs
where the lab is, publishes what may be launched (suites.json), validates every request again, runs the campaign
and writes its status. Launching needs the passphrase set for the dashboard (RESULTS_LAUNCH_PASSPHRASE);
without it, every launch is refused.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path

CASE_ID = re.compile(r"^[A-Z0-9][A-Za-z0-9-]{2,40}$")   # variants end in -v1, -v2
JOB_ID = re.compile(r"^[a-f0-9]{16}$")
CONFIGS = ("A", "B", "C", "D")


class LaunchError(ValueError):
    pass


def validate(request: dict, suites: dict) -> dict:
    """The only fields a request may carry, each checked against what the agent published."""
    suite = suites.get(request.get("suite"))
    if suite is None:
        raise LaunchError("Choose a suite the lab agent offers.")
    configs = request.get("configs")
    if not isinstance(configs, list) or not configs or any(c not in CONFIGS for c in configs) \
            or len(set(configs)) != len(configs):
        raise LaunchError("Choose one or more configurations among A, B, C and D.")
    only = request.get("only") or []
    known = {c["id"] for c in suite["cases"]}
    if not isinstance(only, list) or any(not isinstance(c, str) or not CASE_ID.match(c) or c not in known for c in only):
        raise LaunchError("Choose cases from the suite's list.")
    return {"suite": request["suite"], "configs": sorted(configs), "only": sorted(set(only))}


def write_json(path: Path, doc: dict) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2))
    os.replace(tmp, path)


class Queue:
    def __init__(self, folder: Path):
        self.folder = Path(folder)

    def suites(self) -> dict:
        try:
            doc = json.loads((self.folder / "suites.json").read_text())
        except (OSError, ValueError):
            return {}
        return doc if isinstance(doc, dict) else {}

    def agent_alive(self, within_s: float = 30) -> bool:
        try:
            return time.time() - (self.folder / "agent.heartbeat").stat().st_mtime < within_s
        except OSError:
            return False

    def jobs(self) -> list[dict]:
        out = []
        for path in self.folder.glob("request-*.json"):
            job_id = path.stem.removeprefix("request-")
            if not JOB_ID.match(job_id):
                continue
            try:
                request = json.loads(path.read_text())
            except (OSError, ValueError):
                continue
            status = {}
            status_path = self.folder / f"status-{job_id}.json"
            if status_path.is_file():
                try:
                    status = json.loads(status_path.read_text())
                except ValueError:
                    status = {}
            out.append({**request, **status, "id": job_id, "state": status.get("state", "queued")})
        return sorted(out, key=lambda j: -j.get("requested_at", 0))

    def submit(self, request: dict, passphrase: str) -> dict:
        expected = os.environ.get("RESULTS_LAUNCH_PASSPHRASE", "")
        if not expected or not hmac.compare_digest(str(passphrase).encode(), expected.encode()):
            raise PermissionError("Wrong launch passphrase.")
        clean = validate(request, self.suites())
        if any(j["state"] in ("queued", "running") for j in self.jobs()):
            raise LaunchError("A campaign is already queued or running. Wait for it to finish.")
        job = {**clean, "id": secrets.token_hex(8), "requested_at": time.time()}
        write_json(self.folder / f"request-{job['id']}.json", job)
        return job
