"""Test-project cleanup must never target the running lab, even after startup failure.

Docker is simulated here. These tests validate the orchestration safety, not
container networking or the isolation probe results.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from aisec.common.config import ROOT


@pytest.mark.parametrize("startup_fails", [False, True])
def test_verifier_always_cleans_only_its_own_project(tmp_path, startup_fails):
    repo = tmp_path / "repo"
    script = repo / "infra/scripts/verify-compose-isolated.sh"
    script.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "infra/scripts/verify-compose-isolated.sh", script)
    compose = repo / "infra/compose"
    compose.mkdir()
    shutil.copyfile(ROOT / "infra/compose/lab.env.example", compose / "lab.env.example")
    (compose / "docker-compose.yml").write_text("services: {}\n")
    (compose / "verify_isolation.sh").write_text("#!/bin/sh\nexit 0\n")
    (compose / "verify_isolation.sh").chmod(0o755)
    binaries = tmp_path / "bin"
    binaries.mkdir()
    (binaries / "git").write_text("#!/bin/sh\nexit 0\n")
    (binaries / "git").chmod(0o755)
    (binaries / "docker").write_text(
        "#!/usr/bin/env python3\n"
        "import json,os,sys\n"
        "with open(os.environ['DOCKER_TRACE'],'a') as f:\n"
        " f.write(json.dumps({'args':sys.argv[1:],'project':os.environ.get('COMPOSE_PROJECT_NAME'),"
        "'image':os.environ.get('LAB_IMAGE'),"
        "'external_password':os.environ.get('POSTGRES_ADMIN_PASSWORD')=='parent-only'})+'\\n')\n"
        "sys.exit(9 if 'up' in sys.argv and os.environ.get('FAKE_UP_FAIL')=='1' else 0)\n"
    )
    (binaries / "docker").chmod(0o755)
    trace = tmp_path / "trace.jsonl"
    env = {**os.environ, "PATH": str(binaries) + os.pathsep + os.environ["PATH"],
           "DOCKER_TRACE": str(trace), "FAKE_UP_FAIL": str(int(startup_fails)),
           "COMPOSE_PROJECT_NAME": "aisec-lab", "LAB_IMAGE": "aisec-lab:dev",
           "POSTGRES_ADMIN_PASSWORD": "parent-only"}
    result = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True)
    assert (result.returncode == 0) is (not startup_fails)
    entries = [json.loads(line) for line in trace.read_text().splitlines()]
    operations = [e for e in entries if "up" in e["args"] or "down" in e["args"] or "run" in e["args"]]
    projects = {e["project"] for e in operations}
    assert len(projects) == 1 and next(iter(projects)).startswith("scopegate-compose-check-")
    assert all(e["image"].startswith("scopegate-check:") and not e["external_password"] for e in operations)
    for entry in operations:
        args = entry["args"]
        assert args[args.index("-p") + 1] == entry["project"] != "aisec-lab"
    assert any("down" in e["args"] and "--volumes" in e["args"] for e in operations)
    assert not list((repo / "var").glob("*/lab.env"))
