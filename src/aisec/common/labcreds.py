"""Synthetic lab credentials (SR-12). Local runs read them from lab/; containers receive them as
environment variables. Each service gets only its own credential (M1-02)."""

from __future__ import annotations

import os

import yaml

from aisec.common.config import ROOT

# Variables only the gateway may receive. procs strips them from every other service's environment.
GATEWAY_ONLY_ENV = ("GATEWAY_KC_CLIENT_SECRET", "GATEWAY_DB_DSN", "GATEWAY_DB_PASSWORD")


def gateway_client_secret() -> str:
    if os.environ.get("GATEWAY_KC_CLIENT_SECRET"):
        return os.environ["GATEWAY_KC_CLIENT_SECRET"]
    return yaml.safe_load((ROOT / "lab" / "service_credentials.yaml").read_text())["gateway_kc_client_secret"]
