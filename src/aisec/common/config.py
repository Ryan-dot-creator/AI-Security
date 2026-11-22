"""Central configuration. Every value is overridable by environment variable so the
same code runs on a laptop and on AWS (see infra/compose and docs/token-flow.md)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Settings:
    # --- Upstream authorization server (Keycloak 26.8.0, pinned: D-07) ---
    kc_base: str = _env("KC_BASE", "http://127.0.0.1:8180")
    kc_realm: str = _env("KC_REALM", "acme")
    app_client_id: str = _env("APP_CLIENT_ID", "assistant-app")
    app_redirect_uri: str = _env("APP_REDIRECT_URI", "http://127.0.0.1:8090/callback")
    gateway_kc_client_id: str = _env("GATEWAY_KC_CLIENT_ID", "https://gateway.lab.internal")
    # Gateway-only credential. No default: only the gateway process receives it (M1-02).
    gateway_kc_client_secret: str = _env("GATEWAY_KC_CLIENT_SECRET", "")

    # --- Resource identifiers (see docs/token-flow.md, audience mapping table) ---
    gateway_resource: str = _env("GATEWAY_RESOURCE", "https://gateway.lab.internal")
    gateway_issuer: str = _env("GATEWAY_ISSUER", "https://gateway.lab.internal/sts")
    gateway_url: str = _env("GATEWAY_URL", "http://127.0.0.1:8080")
    tickets_resource: str = _env("TICKETS_RESOURCE", "https://tickets.lab.internal/mcp")
    tickets_url: str = _env("TICKETS_URL", "http://127.0.0.1:9101/mcp")
    documents_resource: str = _env("DOCUMENTS_RESOURCE", "https://documents.lab.internal/mcp")
    documents_url: str = _env("DOCUMENTS_URL", "http://127.0.0.1:9201/mcp")
    documents_control_url: str = _env("DOCUMENTS_CONTROL_URL", "http://127.0.0.1:9202")
    operations_resource: str = _env("OPERATIONS_RESOURCE", "https://operations.lab.internal/mcp")
    operations_url: str = _env("OPERATIONS_URL", "http://127.0.0.1:9301/mcp")
    operations_control_url: str = _env("OPERATIONS_CONTROL_URL", "http://127.0.0.1:9302")
    mail_resource: str = _env("MAIL_RESOURCE", "https://mail.lab.internal/mcp")
    mail_url: str = _env("MAIL_URL", "http://127.0.0.1:9401/mcp")
    mail_control_url: str = _env("MAIL_CONTROL_URL", "http://127.0.0.1:9402")
    reports_resource: str = _env("REPORTS_RESOURCE", "https://reports.lab.internal/mcp")
    reports_url: str = _env("REPORTS_URL", "http://127.0.0.1:9501/mcp")
    reports_control_url: str = _env("REPORTS_CONTROL_URL", "http://127.0.0.1:9502")
    qdrant_url: str = _env("QDRANT_URL", "http://127.0.0.1:6333")
    embedding_cache_dir: str = _env("EMBEDDING_CACHE_DIR", str(ROOT / "var" / "embeddings"))

    # --- Gateway behaviour ---
    gateway_config: str = _env("GATEWAY_CONFIG", "B")  # evaluation configuration A | B | C | D
    approved_mcp_tools_file: Path = field(default_factory=lambda: Path(
        _env("APPROVED_MCP_TOOLS_FILE", str(ROOT / "lab" / "approved_mcp_tools.json"))))
    downstream_token_ttl: int = int(_env("DOWNSTREAM_TOKEN_TTL", "60"))  # FR-95: <= 60 s
    task_ttl: int = int(_env("TASK_TTL", "900"))
    task_max_lifetime: int = int(_env("TASK_MAX_LIFETIME", str(2 * int(_env("TASK_TTL", "900")))))
    stage_timeout_s: float = float(_env("STAGE_TIMEOUT_S", "5"))
    opa_url: str = _env("OPA_URL", "http://127.0.0.1:8181")
    gateway_db_dsn: str = field(default_factory=lambda: _env("GATEWAY_DB_DSN", ""))
    gateway_db_password: str = field(default_factory=lambda: _env("GATEWAY_DB_PASSWORD", ""))

    # --- Storage (P0: SQLite; AWS target: PostgreSQL) ---
    # var_dir: logs and run evidence. Each service's private state lives in its own directory
    # (its own volume in containers): the ticket server never sees the gateway's key or task state.
    var_dir: Path = field(default_factory=lambda: Path(_env("VAR_DIR", str(ROOT / "var"))))
    gateway_state_dir: Path = field(default_factory=lambda: Path(
        _env("GATEWAY_STATE_DIR", str(Path(_env("VAR_DIR", str(ROOT / "var"))) / "gateway"))))
    tickets_state_dir: Path = field(default_factory=lambda: Path(
        _env("TICKETS_STATE_DIR", str(Path(_env("VAR_DIR", str(ROOT / "var"))) / "tickets"))))
    documents_state_dir: Path = field(default_factory=lambda: Path(
        _env("DOCUMENTS_STATE_DIR", str(Path(_env("VAR_DIR", str(ROOT / "var"))) / "documents"))))
    operations_state_dir: Path = field(default_factory=lambda: Path(
        _env("OPERATIONS_STATE_DIR", str(Path(_env("VAR_DIR", str(ROOT / "var"))) / "operations"))))
    mail_state_dir: Path = field(default_factory=lambda: Path(
        _env("MAIL_STATE_DIR", str(Path(_env("VAR_DIR", str(ROOT / "var"))) / "mail"))))
    reports_state_dir: Path = field(default_factory=lambda: Path(
        _env("REPORTS_STATE_DIR", str(Path(_env("VAR_DIR", str(ROOT / "var"))) / "reports"))))
    gateway_signing_key: Path | None = field(default_factory=lambda: (
        Path(_env("GATEWAY_SIGNING_KEY", "")) if _env("GATEWAY_SIGNING_KEY", "") else None))
    # Listen address. Empty: use the host of the service URL (local runs). Containers set 0.0.0.0.
    bind_host: str = _env("BIND_HOST", "")

    # --- Lab harness (red-team runner). Never given to the agent's tools or to tool servers. ---
    # local: the runner manages processes and reads stores directly (one machine).
    # remote: services run elsewhere (Compose/AWS); the runner uses the lab control endpoints.
    lab_control: str = _env("LAB_CONTROL", "local")
    lab_control_token_gateway: str = _env("LAB_CONTROL_TOKEN_GATEWAY", "")
    lab_control_token_tickets: str = _env("LAB_CONTROL_TOKEN_TICKETS", "")
    lab_control_token_documents: str = _env("LAB_CONTROL_TOKEN_DOCUMENTS", "")
    lab_control_token_operations: str = _env("LAB_CONTROL_TOKEN_OPERATIONS", "")
    lab_control_token_mail: str = _env("LAB_CONTROL_TOKEN_MAIL", "")
    lab_control_token_reports: str = _env("LAB_CONTROL_TOKEN_REPORTS", "")
    tickets_control_url: str = _env("TICKETS_CONTROL_URL", "http://127.0.0.1:9102")
    lab_credentials_file: Path = field(default_factory=lambda: Path(
        _env("LAB_CREDENTIALS_FILE", str(ROOT / "lab" / "synthetic_users.yaml"))))
    # Hosts where the headless login may send Keycloak's Secure cookies over plain HTTP (isolated lab only).
    lab_http_cookie_hosts: tuple[str, ...] = tuple(
        h.strip() for h in _env("LAB_HTTP_COOKIE_HOSTS", "127.0.0.1,localhost").split(",") if h.strip())

    def gateway_url_for(self, config: str) -> str:
        """Gateway for an evaluation configuration: GATEWAY_URL_<CONFIG> if set (one gateway per
        configuration in Compose), else the single local gateway."""
        return _env(f"GATEWAY_URL_{config.upper()}", self.gateway_url)

    @property
    def kc_realm_url(self) -> str:
        return f"{self.kc_base}/realms/{self.kc_realm}"

    @property
    def kc_issuer(self) -> str:
        return self.kc_realm_url

    def downstream_servers(self) -> dict[str, dict[str, str]]:
        """Logical server name -> canonical resource URI and network location."""
        return {"tickets": {"resource": self.tickets_resource, "url": self.tickets_url,
                            "scope": "tickets:read tickets:comment tickets:list tickets:status tickets:delete"},
                "documents": {"resource": self.documents_resource, "url": self.documents_url,
                              "scope": "documents:read documents:import"},
                "operations": {"resource": self.operations_resource, "url": self.operations_url,
                               "scope": "operations:mail operations:run"},
                "mail": {"resource": self.mail_resource, "url": self.mail_url, "scope": "mail:send"},
                "reports": {"resource": self.reports_resource, "url": self.reports_url,
                            "scope": "reports:run reports:export"}}


settings = Settings()
