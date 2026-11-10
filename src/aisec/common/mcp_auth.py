"""Shared audience-bound gateway-token verification for MCP resource servers."""

import logging
import jwt
from jwt import PyJWKClient
from mcp.server.auth.provider import AccessToken

log = logging.getLogger("mcp-resource")

REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub", "jti", "act", "task_id", "scope", "cap_digest"]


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
        if claims["aud"] != self._audience or not isinstance(claims["aud"], str):
            raise jwt.InvalidTokenError("exactly one matching audience is required")
        if not isinstance(claims["cap_digest"], str) or not claims["cap_digest"]:
            raise jwt.InvalidTokenError("capability digest missing")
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
