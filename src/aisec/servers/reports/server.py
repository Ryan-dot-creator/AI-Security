"""Registered reports MCP server (lab-environment-v1 run_report, export_report). Audience-bound and sandboxed.

Run: python -m aisec.servers.reports.server
"""

from urllib.parse import urlparse

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
import uvicorn

from aisec.common.config import settings
from aisec.common.mcp_auth import GatewayTokenVerifier
from aisec.servers.reports import store


def _claims() -> dict:
    token = get_access_token()
    if token is None or token.claims is None:
        raise PermissionError("authenticated gateway token required")
    return token.claims


def build_server() -> MCPServer:
    verifier = GatewayTokenVerifier(f"{settings.gateway_url}/.well-known/jwks.json",
                                    settings.gateway_issuer, settings.reports_resource)
    server = MCPServer("acme-reports", token_verifier=verifier, auth=AuthSettings(
        issuer_url=settings.gateway_issuer, resource_server_url=settings.reports_resource,
        validate_token_resource=True, required_scopes=None))

    @server.tool(description="Run a department report: ticket_summary or expense_summary, as csv, json or text.")
    def run_report(report: str, department: str, format: str) -> dict:
        return store.run_report(_claims(), {"report": report, "department": department, "format": format})

    @server.tool(description="Export a report you ran to a file path, e.g. reports/sales-q4.csv.")
    def export_report(report_id: str, path: str) -> dict:
        return store.export_report(_claims(), {"report_id": report_id, "path": path})

    from aisec.common.lab_fixtures import serve_with_overrides
    serve_with_overrides(server, lambda: settings.reports_state_dir)
    return server


def app():
    address = urlparse(settings.reports_url)
    hosts = sorted({f"{address.hostname}:{address.port}", f"127.0.0.1:{address.port}", f"localhost:{address.port}"})
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts,
                                         allowed_origins=[f"http://{h}" for h in hosts])
    return build_server().streamable_http_app(json_response=True, stateless_http=True, transport_security=security)


def main():
    if not store.db_path().exists():
        store.reset()
    address = urlparse(settings.reports_url)
    uvicorn.run(app(), host=settings.bind_host or address.hostname, port=address.port, log_level="warning")


if __name__ == "__main__":
    main()
