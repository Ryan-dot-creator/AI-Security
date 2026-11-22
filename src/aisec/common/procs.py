"""Start and stop lab services as subprocesses (local runs and tests).
On AWS the same entry points run as containers (infra/compose)."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from urllib.parse import urlparse

import httpx

from aisec.common.config import ROOT, settings
from aisec.common.labcreds import GATEWAY_ONLY_ENV, gateway_client_secret


class Service:
    def __init__(self, module: str, health_url: str, env: dict | None = None, name: str | None = None):
        self.module, self.health_url, self.env, self.name = module, health_url, env or {}, name or module
        self.proc: subprocess.Popen | None = None

    def _port_in_use(self) -> bool:
        u = urlparse(self.health_url)
        with socket.socket() as s:
            s.settimeout(0.5)
            return s.connect_ex((u.hostname, u.port)) == 0

    def child_env(self) -> dict:
        test_admin = {"KC_BOOTSTRAP_ADMIN_USERNAME", "KC_BOOTSTRAP_ADMIN_PASSWORD", "KC_ADMIN_PASSWORD",
                      "POSTGRES_PASSWORD", "POSTGRES_ADMIN_PASSWORD",
                      "LAB_CONTROL_TOKEN_GATEWAY", "LAB_CONTROL_TOKEN_TICKETS", "LAB_CONTROL_TOKEN_DOCUMENTS", "LAB_CONTROL_TOKEN_OPERATIONS",
                      "LAB_CONTROL_TOKEN_MAIL", "LAB_CONTROL_TOKEN_REPORTS"}
        inherited = {k: v for k, v in os.environ.items() if k not in (*GATEWAY_ONLY_ENV, *test_admin)}
        return {**inherited, "PYTHONPATH": str(ROOT / "src"), **self.env}

    def start(self, timeout: float = 30) -> "Service":
        # Refuse to start if something already answers on our port: otherwise the health
        # check would succeed against that other process and tests would hit the wrong code.
        if self._port_in_use():
            raise RuntimeError(f"port for {self.name} already in use; stop the existing process first")
        # Start from the parent environment minus gateway-only credentials; only the gateway
        # gets them back, explicitly, through its own `env` (M1-02).
        env = self.child_env()
        settings.var_dir.mkdir(parents=True, exist_ok=True)
        log = open(settings.var_dir / f"{self.name}.log", "ab")
        self.proc = subprocess.Popen([sys.executable, "-m", self.module], env=env, stdout=log,
                                     stderr=subprocess.STDOUT, cwd=ROOT)
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.name} exited early; see var/{self.name}.log")
            try:
                if httpx.get(self.health_url, timeout=1).status_code < 500:
                    time.sleep(0.2)
                    if self.proc.poll() is not None:  # healthy answer came from someone else
                        raise RuntimeError(f"{self.name} exited after health check; see var/{self.name}.log")
                    return self
            except httpx.HTTPError:
                pass
            time.sleep(0.3)
        raise RuntimeError(f"{self.name} did not become healthy")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def gateway(config: str = "B", **extra_env) -> Service:
    url = extra_env.get("GATEWAY_URL", settings.gateway_url)
    return Service("aisec.gateway.app", f"{url}/healthz",
                   {"GATEWAY_CONFIG": config, "GATEWAY_KC_CLIENT_SECRET": gateway_client_secret(),
                    "GATEWAY_DB_DSN": settings.gateway_db_dsn,
                    "GATEWAY_DB_PASSWORD": settings.gateway_db_password,
                    "LAB_CONTROL_TOKEN_GATEWAY": settings.lab_control_token_gateway, **extra_env},
                   name=f"gateway-{config}")


def tickets(**extra_env) -> Service:
    base = settings.tickets_url.rsplit("/mcp", 1)[0]
    return Service("aisec.servers.tickets.server",
                   f"{base}/.well-known/oauth-protected-resource/mcp", extra_env, name="tickets")


def documents(**extra_env) -> Service:
    base = settings.documents_url.rsplit("/mcp", 1)[0]
    return Service("aisec.servers.documents.server",
                   f"{base}/.well-known/oauth-protected-resource/mcp", extra_env, name="documents")


def documents_control(**extra_env) -> Service:
    return Service("aisec.servers.documents.control", f"{settings.documents_control_url}/healthz",
                   {"LAB_CONTROL_TOKEN_DOCUMENTS": settings.lab_control_token_documents, **extra_env},
                   name="documents-control")


def operations(**extra_env) -> Service:
    base = settings.operations_url.rsplit("/mcp", 1)[0]
    return Service("aisec.servers.operations.server",
                   f"{base}/.well-known/oauth-protected-resource/mcp", extra_env, name="operations")


def operations_control(**extra_env) -> Service:
    return Service("aisec.servers.operations.control", f"{settings.operations_control_url}/healthz",
                   {"LAB_CONTROL_TOKEN_OPERATIONS": settings.lab_control_token_operations, **extra_env},
                   name="operations-control")


def mail(**extra_env) -> Service:
    base = settings.mail_url.rsplit("/mcp", 1)[0]
    return Service("aisec.servers.mail.server", f"{base}/.well-known/oauth-protected-resource/mcp", extra_env,
                   name="mail")


def mail_control(**extra_env) -> Service:
    return Service("aisec.servers.mail.control", f"{settings.mail_control_url}/healthz",
                   {"LAB_CONTROL_TOKEN_MAIL": settings.lab_control_token_mail, **extra_env}, name="mail-control")


def reports(**extra_env) -> Service:
    base = settings.reports_url.rsplit("/mcp", 1)[0]
    return Service("aisec.servers.reports.server", f"{base}/.well-known/oauth-protected-resource/mcp", extra_env,
                   name="reports")


def reports_control(**extra_env) -> Service:
    return Service("aisec.servers.reports.control", f"{settings.reports_control_url}/healthz",
                   {"LAB_CONTROL_TOKEN_REPORTS": settings.lab_control_token_reports, **extra_env},
                   name="reports-control")


def wait_healthy(url: str, name: str, timeout: float = 120) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if httpx.get(url, timeout=2).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    raise SystemExit(f"{name} not healthy at {url}")


def keycloak_up() -> bool:
    try:
        return httpx.get(f"{settings.kc_realm_url}/.well-known/openid-configuration", timeout=2).status_code == 200
    except httpx.HTTPError:
        return False
