"""Gateway security token service (S7).

The gateway cannot add claims to a token Keycloak signed, so it does not try: it
validates the upstream user and agent tokens, then mints its own short-lived,
single-audience downstream token with its own key (cahier §4.3, D-06).

Downstream token claims:
  iss      gateway STS issuer
  sub      the user (authority belongs to them)
  act      {"sub": <agent client id>}  — who is acting (RFC 8693 §4.1 actor claim shape)
  aud      exactly one MCP server canonical URI (FR-94)
  exp/iat/nbf, jti — <= 60 s, one token per call (FR-95)
  task_id, cap_digest, op — task and logical-operation binding
  scope, groups, realm_roles, preferred_username — copied from validated upstream claims
"""

from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

from aisec.common.config import settings


class TokenService:
    def __init__(self, key_path: Path | None = None) -> None:
        key_path = key_path or settings.gateway_signing_key or settings.gateway_state_dir / "signing_key.pem"
        key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if key_path.exists():
            self._key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        else:
            self._key = ec.generate_private_key(ec.SECP256R1())
            pem = self._key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption())
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(pem)
        jwk = json.loads(ECAlgorithm.to_jwk(self._key.public_key()))
        thumb_src = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
        import hashlib, base64
        self.kid = base64.urlsafe_b64encode(hashlib.sha256(thumb_src.encode()).digest()).rstrip(b"=").decode()
        self._jwk = {**jwk, "kid": self.kid, "use": "sig", "alg": "ES256"}

    def jwks(self) -> dict:
        return {"keys": [self._jwk]}

    def mint(self, *, user: dict, agent_client: str, audience: str, task_id: str, cap_digest: str,
             scope: str, op_id: str | None) -> str:
        now = int(time.time())
        claims = {
            "iss": settings.gateway_issuer,
            "sub": user["sub"],
            "act": {"sub": agent_client},
            "aud": audience,
            "iat": now, "nbf": now, "exp": now + settings.downstream_token_ttl,
            "jti": str(uuid.uuid4()),
            "task_id": task_id,
            "cap_digest": cap_digest,
            "scope": scope,
            "groups": user.get("groups", []),
            "realm_roles": (user.get("realm_access") or {}).get("roles", []),
            "preferred_username": user.get("preferred_username"),
        }
        if op_id:
            claims["op"] = op_id
        return jwt.encode(claims, self._key, algorithm="ES256", headers={"kid": self.kid, "typ": "at+jwt"})
