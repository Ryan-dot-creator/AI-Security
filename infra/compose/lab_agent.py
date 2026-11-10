#!/usr/bin/env python3
"""Lab agent: runs on the lab HOST (not in a container), standard library only.

Every few seconds it writes the lab's live status (containers, health, CPU/memory, host load, the Ollama
models present, the current job) to STATUS_DIR/status.json, which the dashboard mounts READ-ONLY. It also
executes the jobs the dashboard queues in REQUEST_DIR (run a campaign, re-run the isolation checks),
after validating every field against a fixed allow-list. The dashboard therefore never gets the Docker
socket or any lab credential; it can only ask for one of a few pre-defined jobs.

    ./lab_agent.py                 # foreground
    sudo ./lab_agent.py --install  # systemd service (aisec-lab-agent), starts at boot
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
STATUS_DIR = HERE / ".lab-status"
REQUEST_DIR = HERE / ".lab-requests"
CASES_DIR = HERE.parents[1] / "src" / "aisec" / "redteam" / "cases"
ENV_FILE = os.environ.get("LAB_ENV_FILE", "lab.env")
COMPOSE_FILES = os.environ.get("COMPOSE_FILE", "docker-compose.yml:docker-compose.cpu-model.yml")
DASHBOARD_UID = 10003
INTERVAL = 5
JOB_TIMEOUT = 3600
LOG_LINES = 60

ROLE = {
    "keycloak": ("Identity provider", "Keycloak 26.8 · login, sessions, roles"),
    "gateway-a": ("Security gateway A", "baseline: per-call token only"),
    "gateway-b": ("Security gateway B", "+ record ownership, argument checks"),
    "gateway-c": ("Security gateway C", "+ task limits"),
    "tickets": ("Ticket tool server", "MCP server, accepts gateway tokens only"),
    "tickets-control": ("Ticket lab control", "reset + release log for the oracle"),
    "ollama": ("Local LLM runtime", "Ollama, CPU · real models"),
    "dashboard": ("Results dashboard", "this page · read-only evidence"),
    "runner": ("Red-team runner", "agent + attacks + oracle (runs per job)"),
}
NETWORKS = {"keycloak": ["front"], "gateway-a": ["front", "backend"], "gateway-b": ["front", "backend"],
            "gateway-c": ["front", "backend"], "tickets": ["backend"], "tickets-control": ["control"],
            "ollama": ["front"], "dashboard": ["ui"], "runner": ["front", "control"]}


def compose(*args: str) -> list[str]:
    return ["docker", "compose", "--env-file", ENV_FILE, *args]


def env() -> dict:
    return {**os.environ, "COMPOSE_FILE": COMPOSE_FILES, "OLLAMA_VERSION": os.environ.get("OLLAMA_VERSION", "0.40.15")}


def sh(cmd: list[str], timeout: int = 30, extra_env: dict | None = None) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, timeout=timeout, env={**env(), **(extra_env or {})})
        return p.returncode, p.stdout + p.stderr
    except (subprocess.TimeoutExpired, OSError) as e:
        return 1, str(e)


def containers() -> list[dict]:
    rc, out = sh(compose("ps", "-a", "--format", "json"))
    rows = []
    if rc == 0:
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith(("{", "[")):
                continue
            data = json.loads(line)
            rows.extend(data if isinstance(data, list) else [data])
    rc, out = sh(["docker", "stats", "--no-stream", "--format", "{{json .}}"])
    stats = {}
    if rc == 0:
        for line in out.splitlines():
            try:
                s = json.loads(line)
                stats[s.get("Name")] = s
            except ValueError:
                continue
    result = []
    for c in rows:
        svc = c.get("Service", "")
        if svc == "runner":                      # one-off job containers; shown through the job, not here
            continue
        st = stats.get(c.get("Name"), {})
        role, detail = ROLE.get(svc, (svc, ""))
        result.append({"service": svc, "name": c.get("Name"), "role": role, "detail": detail,
                       "image": c.get("Image"), "state": c.get("State"), "health": c.get("Health") or "",
                       "status": c.get("Status"), "networks": NETWORKS.get(svc, []),
                       "ports": c.get("Publishers") or [], "cpu": st.get("CPUPerc"), "mem": st.get("MemUsage"),
                       "mem_pct": st.get("MemPerc")})
    return sorted(result, key=lambda r: list(ROLE).index(r["service"]) if r["service"] in ROLE else 99)


def ollama_models() -> list[str]:
    rc, out = sh(compose("exec", "-T", "ollama", "ollama", "list"), timeout=15)
    if rc != 0:
        return []
    return [line.split()[0] for line in out.splitlines()[1:] if line.strip()]


def host() -> dict:
    load = os.getloadavg()
    du = shutil.disk_usage("/")
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        k, v = line.split(":", 1)
        mem[k] = int(v.split()[0])
    with open("/proc/uptime") as f:
        up = float(f.read().split()[0])
    return {"load": [round(x, 2) for x in load], "cpus": os.cpu_count(), "uptime_s": int(up),
            "disk_used_pct": round(100 * du.used / du.total, 1), "disk_free_gb": round(du.free / 1e9, 1),
            "mem_used_pct": round(100 * (1 - mem.get("MemAvailable", 0) / max(mem.get("MemTotal", 1), 1)), 1),
            "mem_total_gb": round(mem.get("MemTotal", 0) / 1e6, 1)}


def allowed_cases() -> list[str]:
    return sorted(p.stem for p in CASES_DIR.glob("p0-*.yaml"))


def validate(req: dict, models: list[str]) -> list[str] | str:
    """Return the command for a valid request, or an error message. Nothing from the request reaches a shell."""
    kind = req.get("kind")
    if kind == "isolation":
        return ["./verify_isolation.sh", "--env-file", ENV_FILE, "--save"]
    if kind != "campaign":
        return "unknown job"
    cases, configs, model = req.get("cases") or [], req.get("configs") or [], req.get("model") or "scripted"
    if not cases or not set(cases) <= set(allowed_cases()):
        return "unknown scenario"
    if not configs or not set(configs) <= {"A", "B", "C"}:
        return "configurations must be A, B or C"
    cmd = compose("run", "--rm", "-T")
    if model == "scripted":
        mkind = "simulated-injectable"
    elif model in models and re.fullmatch(r"[a-z0-9.:_-]{1,40}", model):
        mkind = "openai-compatible"
        cmd += ["-e", f"MODEL_NAME={model}"]
    else:
        return "model not available in Ollama"
    cmd += ["runner"]
    for c in cases:
        cmd += ["--case", c]
    return cmd + ["--configs", *sorted(set(configs)), "--model", mkind]


def write_status(state: dict) -> None:
    STATUS_DIR.mkdir(exist_ok=True)
    tmp = STATUS_DIR / "status.json.tmp"
    tmp.write_text(json.dumps(state))
    tmp.chmod(0o644)
    tmp.replace(STATUS_DIR / "status.json")


def snapshot(job: dict, models: list[str]) -> dict:
    return {"updated_at": time.time(), "containers": containers(), "host": host(), "models": models,
            "cases": allowed_cases(), "job": job, "agent": "lab_agent.py"}


def run_job(req: dict, models: list[str]) -> dict:
    cmd = validate(req, models)
    job = {"id": req.get("id"), "kind": req.get("kind"), "request": {k: req.get(k) for k in ("cases", "configs", "model")},
           "started_at": time.time(), "state": "running", "log": []}
    if isinstance(cmd, str):
        return {**job, "state": "rejected", "finished_at": time.time(), "log": [cmd]}
    write_status(snapshot(job, models))
    proc = subprocess.Popen(cmd, cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env())
    last = 0.0
    deadline = time.time() + JOB_TIMEOUT
    assert proc.stdout is not None
    for line in proc.stdout:
        line = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", line.rstrip())
        if line.strip():
            job["log"] = (job["log"] + [line])[-LOG_LINES:]
        if time.time() - last > 2:
            write_status(snapshot(job, models))
            last = time.time()
        if time.time() > deadline:
            proc.kill()
            job["log"].append("stopped: job took longer than the time limit")
            break
    rc = proc.wait()
    return {**job, "state": "succeeded" if rc == 0 else "failed", "exit_code": rc, "finished_at": time.time()}


def prepare_dirs() -> None:
    """The dashboard (uid 10003) may only drop request files in REQUEST_DIR; `--install` (root) sets owners."""
    STATUS_DIR.mkdir(exist_ok=True)
    REQUEST_DIR.mkdir(exist_ok=True)
    if not os.access(STATUS_DIR, os.W_OK) or not os.access(REQUEST_DIR, os.W_OK):
        sys.exit(f"{STATUS_DIR} or {REQUEST_DIR} is not writable: run `sudo ./lab_agent.py --install` once")


def install() -> int:
    user = os.environ.get("SUDO_USER") or "ubuntu"
    unit = f"""[Unit]
Description=AI agent security lab: status publisher and job runner for the dashboard
After=docker.service
Requires=docker.service

[Service]
User={user}
WorkingDirectory={HERE}
Environment=COMPOSE_FILE={COMPOSE_FILES}
Environment=OLLAMA_VERSION={os.environ.get("OLLAMA_VERSION", "0.40.15")}
ExecStartPre=/usr/bin/docker compose --env-file {ENV_FILE} up -d --wait
ExecStart=/usr/bin/python3 {HERE / "lab_agent.py"}
Restart=always
RestartSec=5
TimeoutStartSec=600

[Install]
WantedBy=multi-user.target
"""
    for d in (STATUS_DIR, REQUEST_DIR):
        d.mkdir(exist_ok=True)
    uid = int(subprocess.check_output(["id", "-u", user]))
    os.chown(STATUS_DIR, uid, -1)
    STATUS_DIR.chmod(0o755)
    os.chown(REQUEST_DIR, DASHBOARD_UID, int(subprocess.check_output(["id", "-g", user])))
    REQUEST_DIR.chmod(0o770)
    Path("/etc/systemd/system/aisec-lab-agent.service").write_text(unit)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", "aisec-lab-agent"], check=True)
    print("installed: systemctl status aisec-lab-agent   ·   journalctl -u aisec-lab-agent -f")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--install", action="store_true")
    ap.add_argument("--once", action="store_true", help="write one status snapshot and exit")
    a = ap.parse_args()
    if a.install:
        return install()
    prepare_dirs()
    job: dict = {"state": "idle"}
    models: list[str] = []
    tick = 0
    while True:
        if tick % 6 == 0:
            models = ollama_models()
        write_status(snapshot(job, models))
        if a.once:
            return 0
        for f in sorted(REQUEST_DIR.glob("*.json")):
            try:
                req = json.loads(f.read_text())
            except (ValueError, OSError):
                req = {}
            f.unlink(missing_ok=True)
            if isinstance(req, dict):
                job = run_job(req, models)
                write_status(snapshot(job, models))
            break                                # one job per cycle
        tick += 1
        time.sleep(INTERVAL)


if __name__ == "__main__":
    sys.exit(main())
