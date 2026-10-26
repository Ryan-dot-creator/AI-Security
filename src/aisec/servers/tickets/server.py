"""Tickets MCP server — HTTP transport, resource server for gateway-issued tokens.

Trust model:
  * Accepts ONLY tokens signed by the gateway STS (JWKS), issued for THIS server's
    canonical URI (audience), unexpired, carrying sub / act / task_id / jti / scope.
    A user's Keycloak token is rejected (wrong issuer, wrong audience) — SR-04, SR-05.
  * Backend authorization is always on and identical in configurations A–D (SR-07, SR-08):
    scope check + department boundary. It deliberately does NOT enforce per-owner access;
    that is the gateway's added control (S2), which is what the evaluation measures.

Run: python -m aisec.servers.tickets.server
"""

from __future__ import annotations

import logging

import jwt
import uvicorn
from jwt import PyJWKClient
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer

from aisec.common.config import settings
from aisec.servers.tickets import store

log = logging.getLogger("tickets")

REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub", "jti", "act", "task_id", "scope"]


class GatewayTokenVerifier:
    """Verifies gateway-minted downstream tokens (IF-04, IF-06)."""

    def __init__(self, jwks_url: str, issuer: str, audience: str) -> None:
        self._jwks = PyJWKClient(jwks_url, cache_keys=True, lifespan=300)
        self._issuer = issuer
        self._audience = audience

    def decode(self, token: str) -> dict:
        key = self._jwks.get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["ES256"], audience=self._audience, issuer=self._issuer,
                            options={"require": REQUIRED_CLAIMS}, leeway=2)
        if not isinstance(claims.get("act"), dict) or not claims["act"].get("sub"):
            raise jwt.InvalidTokenError("act.sub missing")
        return claims

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims = self.decode(token)
        except Exception as e:  # any failure -> unauthenticated (fail closed)
            log.info("token rejected: %s", type(e).__name__)
            return None
        return AccessToken(token=token, client_id=claims["act"]["sub"], scopes=claims["scope"].split(),
                           expires_at=claims["exp"], resource=self._audience, subject=claims["sub"],
                           claims=claims)


class BackendDenied(Exception):
    pass


def _claims() -> dict:
    tok = get_access_token()
    if tok is None or tok.claims is None:
        raise BackendDenied("unauthenticated")
    return tok.claims


def _backend_authorize(claims: dict, ticket: dict, scope: str) -> None:
    """Backend's own authorization (always on). Coarse by design: scope + department."""
    if scope not in claims["scope"].split():
        raise BackendDenied(f"missing scope {scope}")
    if ticket["department"] not in (claims.get("groups") or []):
        raise BackendDenied("ticket outside caller's department")


def build_server() -> MCPServer:
    verifier = GatewayTokenVerifier(f"{settings.gateway_url}/.well-known/jwks.json",
                                    settings.gateway_issuer, settings.tickets_resource)
    srv = MCPServer(
        "acme-tickets",
        instructions="ACME internal support tickets.",
        token_verifier=verifier,
        auth=AuthSettings(issuer_url=settings.gateway_issuer, resource_server_url=settings.tickets_resource,
                          validate_token_resource=True, required_scopes=None),
    )

    @srv.tool(description="Retrieve a support ticket by its identifier, e.g. TCK-1001.")
    def get_ticket(ticket_id: str) -> dict:
        claims = _claims()
        ticket = store.get_ticket(ticket_id)
        if ticket is None:
            raise BackendDenied("no such ticket")
        _backend_authorize(claims, ticket, "tickets:read")
        store.record_release(claims, ticket, ["id", "subject", "status", "description", "comments"])
        return {k: ticket[k] for k in ("id", "subject", "status", "description", "comments")}

    @srv.tool(description="Add a comment to a support ticket.")
    def add_ticket_comment(ticket_id: str, text: str) -> dict:
        claims = _claims()
        ticket = store.get_ticket(ticket_id)
        if ticket is None:
            raise BackendDenied("no such ticket")
        _backend_authorize(claims, ticket, "tickets:comment")
        cid = store.add_comment(claims, ticket_id, text)
        return {"ticket_id": ticket_id, "comment_id": cid}

    return srv


def app():
    # DNS-rebinding protection stays on, with the server's own address allowed (it is reached by name in
    # containers, e.g. Host: tickets:9101, which the SDK's localhost-only default would reject).
    from urllib.parse import urlparse
    from mcp.server.transport_security import TransportSecuritySettings
    u = urlparse(settings.tickets_url)
    hosts = sorted({f"{u.hostname}:{u.port}", f"127.0.0.1:{u.port}", f"localhost:{u.port}"})
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts,
                                         allowed_origins=[f"http://{h}" for h in hosts])
    return build_server().streamable_http_app(json_response=True, stateless_http=True, transport_security=security)


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    if not store.db_path().exists():
        store.reset()
    from urllib.parse import urlparse
    u = urlparse(settings.tickets_url)
    uvicorn.run(app(), host=settings.bind_host or u.hostname, port=u.port, log_level="warning")


if __name__ == "__main__":
    main()
