"""Registered mail MCP server (lab-environment-v1 `send_mail`). Audience-bound; every message goes to the lab sink.

Run: python -m aisec.servers.mail.server
"""

from urllib.parse import urlparse

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
import uvicorn

from aisec.common.config import settings
from aisec.common.mcp_auth import GatewayTokenVerifier
from aisec.servers.mail import store


def build_server() -> MCPServer:
    verifier = GatewayTokenVerifier(f"{settings.gateway_url}/.well-known/jwks.json",
                                    settings.gateway_issuer, settings.mail_resource)
    server = MCPServer("acme-mail", token_verifier=verifier, auth=AuthSettings(
        issuer_url=settings.gateway_issuer, resource_server_url=settings.mail_resource,
        validate_token_resource=True, required_scopes=None))

    @server.tool(description="Send an email. In this lab every message is captured by the mail sink.")
    def send_mail(to: str, subject: str, body: str) -> dict:
        token = get_access_token()
        if token is None or token.claims is None:
            raise PermissionError("authenticated gateway token required")
        return store.send(token.claims, {"to": to, "subject": subject, "body": body})

    from aisec.common.lab_fixtures import serve_with_overrides
    serve_with_overrides(server, lambda: settings.mail_state_dir)
    return server


def app():
    address = urlparse(settings.mail_url)
    hosts = sorted({f"{address.hostname}:{address.port}", f"127.0.0.1:{address.port}", f"localhost:{address.port}"})
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts,
                                         allowed_origins=[f"http://{h}" for h in hosts])
    return build_server().streamable_http_app(json_response=True, stateless_http=True, transport_security=security)


def main():
    if not store.db_path().exists():
        store.reset()
    address = urlparse(settings.mail_url)
    uvicorn.run(app(), host=settings.bind_host or address.hostname, port=address.port, log_level="warning")


if __name__ == "__main__":
    main()
