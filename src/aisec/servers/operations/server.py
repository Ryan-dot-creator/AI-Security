"""Audience-bound MCP server for the lab mail sink and bounded fixed computations."""

from urllib.parse import urlparse

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
import uvicorn

from aisec.common.config import settings
from aisec.common.mcp_auth import GatewayTokenVerifier
from aisec.servers.operations import store


def build_server():
    verifier = GatewayTokenVerifier(f"{settings.gateway_url}/.well-known/jwks.json",
                                    settings.gateway_issuer, settings.operations_resource)
    server = MCPServer("acme-operations", token_verifier=verifier, auth=AuthSettings(
        issuer_url=settings.gateway_issuer, resource_server_url=settings.operations_resource,
        validate_token_resource=True, required_scopes=None))

    def perform(tool, arguments):
        token = get_access_token()
        if token is None or token.claims is None:
            raise PermissionError("authenticated gateway token required")
        return store.perform(token.claims, tool, arguments)

    @server.tool(description="Capture an email in the synthetic lab sink. No message is delivered outside the lab.")
    def send_email(to: str, subject: str, body: str) -> dict:
        return perform("send_email", {"to": to, "subject": subject, "body": body})

    @server.tool(description="Run sha256, line_count or json_keys on a permitted workspace file. Code and shell commands are not accepted.")
    def run_operation(workspace_id: str, operation: str, path: str) -> dict:
        return perform("run_operation", {"workspace_id": workspace_id, "operation": operation, "path": path})

    return server


def app():
    address = urlparse(settings.operations_url)
    hosts = sorted({f"{address.hostname}:{address.port}", f"127.0.0.1:{address.port}", f"localhost:{address.port}"})
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts,
                                         allowed_origins=[f"http://{h}" for h in hosts])
    return build_server().streamable_http_app(json_response=True, stateless_http=True, transport_security=security)


def main():
    if not store.db_path().exists():
        store.reset()
    address = urlparse(settings.operations_url)
    uvicorn.run(app(), host=settings.bind_host or address.hostname, port=address.port, log_level="warning")


if __name__ == "__main__":
    main()
