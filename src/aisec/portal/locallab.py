"""A complete lab on one machine, for the portal and its tests: the five application servers and one gateway
per configuration, as local processes. Keycloak, OPA and Qdrant must already run (infra/scripts/*-local.sh)."""

from __future__ import annotations

import os
from contextlib import contextmanager

from aisec.common import labctl, procs
from aisec.common.config import settings


@contextmanager
def running(configs: str = "ABCD"):
    if not procs.keycloak_up():
        raise RuntimeError("Keycloak is not reachable (infra/scripts/keycloak-local.sh)")
    started, previous = [], {}
    try:
        for service, timeout in ((procs.tickets(), 30), (procs.documents(), 120), (procs.operations(), 30),
                                 (procs.mail(), 30), (procs.reports(), 30)):
            started.append(service.start(timeout=timeout))
        host, port = settings.gateway_url.rsplit(":", 1)
        for offset, config in enumerate("ABCD"):
            if config not in configs:
                continue
            url = f"{host}:{int(port) + offset}"
            previous[config] = os.environ.get(f"GATEWAY_URL_{config}")
            os.environ[f"GATEWAY_URL_{config}"] = url
            started.append(procs.gateway(config, GATEWAY_URL=url).start())
        lab = labctl.lab()
        lab.reset_backend(), lab.reset_documents(), lab.reset_mail(), lab.reset_reports()
        for config in configs:
            lab.reset_gateway(config)
        yield lab
    finally:
        for service in reversed(started):
            service.stop()
        for config, value in previous.items():
            if value is None:
                os.environ.pop(f"GATEWAY_URL_{config}", None)
            else:
                os.environ[f"GATEWAY_URL_{config}"] = value
