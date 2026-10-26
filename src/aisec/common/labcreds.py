"""Synthetic lab credentials (SR-12). Local runs read them from lab/; containers receive them as
environment variables. Each service gets only its own credential (M1-02)."""

from __future__ import annotations

import os

import yaml

from aisec.common.config import ROOT

# Variables only the gateway may receive. procs strips them from every other service's environment.
GATEWAY_ONLY_ENV = ("GATEWAY_KC_CLIENT_SECRET",)


def _lab() -> dict:
    return yaml.safe_load((ROOT / "lab" / "synthetic_users.yaml").read_text())


def gateway_client_secret() -> str:
    return os.environ.get("GATEWAY_KC_CLIENT_SECRET") or _lab()["services"]["gateway"]
