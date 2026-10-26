"""M1-02: the ticket server cannot reach the gateway's private state or credentials.

Local process mode. The container-level check (separate volumes, users and environments)
is in infra/compose/verify_isolation.sh and its evidence under docs/validation/."""

from __future__ import annotations

import os
import subprocess
import sys

from aisec.common import procs
from aisec.common.config import ROOT, settings
from aisec.gateway import store as gateway_store
from aisec.servers.tickets import store as tickets_store


def test_state_directories_are_separate():
    gw, tk = settings.gateway_state_dir.resolve(), settings.tickets_state_dir.resolve()
    assert gw != tk
    assert not tk.is_relative_to(gw) and not gw.is_relative_to(tk)
    assert gateway_store.db_path().parent.resolve() == gw
    assert tickets_store.db_path().parent.resolve() == tk


def test_ticket_server_does_not_inherit_gateway_secret(monkeypatch):
    monkeypatch.setenv("GATEWAY_KC_CLIENT_SECRET", "parent-process-value")
    assert "GATEWAY_KC_CLIENT_SECRET" not in procs.tickets().child_env()
    assert procs.gateway("B").child_env()["GATEWAY_KC_CLIENT_SECRET"]


def test_gateway_refuses_to_start_without_its_secret():
    env = {k: v for k, v in os.environ.items() if k != "GATEWAY_KC_CLIENT_SECRET"}
    env["PYTHONPATH"] = str(ROOT / "src")
    r = subprocess.run([sys.executable, "-c", "from aisec.gateway.app import create_app; create_app()"],
                       env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode != 0
    assert "GATEWAY_KC_CLIENT_SECRET is not set" in r.stderr
