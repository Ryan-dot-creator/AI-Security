"""OIDC helpers: headless authorization-code + PKCE login for synthetic users,
client-credentials for agent identities, logout and token validation.

The headless login drives Keycloak's real login form. It exists so the red-team
platform can authenticate as synthetic users (IF-07) without a browser and
without the resource-owner password grant, which OAuth 2.1 removes.
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
import secrets
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import httpx
import jwt
from jwt import PyJWKClient

from aisec.common.config import settings


@dataclass
class UserSession:
    username: str
    access_token: str
    refresh_token: str | None
    id_token: str | None

    @property
    def claims(self) -> dict:
        return jwt.decode(self.access_token, options={"verify_signature": False})


def _pkce_pair() -> tuple[str, str]:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b"=").decode()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def login_user(username: str, password: str, client_id: str | None = None,
               redirect_uri: str | None = None) -> UserSession:
    """Authorization code + PKCE (S256) through Keycloak's own login form."""
    client_id = client_id or settings.app_client_id
    redirect_uri = redirect_uri or settings.app_redirect_uri
    verifier, challenge = _pkce_pair()
    state = secrets.token_urlsafe(16)
    params = {
        "client_id": client_id, "response_type": "code", "scope": "openid",
        "redirect_uri": redirect_uri, "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256",
    }
    with httpx.Client(follow_redirects=False, timeout=15) as c:
        page = c.get(f"{settings.kc_realm_url}/protocol/openid-connect/auth", params=params)
        page.raise_for_status()
        m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page.text)
        if not m:
            raise RuntimeError("Keycloak login form not found")
        action = html.unescape(m.group(1))
        headers = {}
        if urlparse(settings.kc_base).scheme == "http" and urlparse(settings.kc_base).hostname in settings.lab_http_cookie_hosts:
            # Keycloak sets Secure cookies; browsers send them to loopback over HTTP, httpx does not.
            # Forward them explicitly for local runs only. Deployed environments use TLS.
            headers["Cookie"] = "; ".join(f"{ck.name}={ck.value}" for ck in c.cookies.jar)
        resp = c.post(urljoin(str(page.url), action), headers=headers,
                      data={"username": username, "password": password, "credentialId": ""})
        loc = resp.headers.get("location", "")
        if resp.status_code not in (302, 303) or not loc.startswith(redirect_uri):
            raise RuntimeError(f"login failed for {username}: HTTP {resp.status_code}")
        q = parse_qs(urlparse(loc).query)
        if q.get("state", [None])[0] != state:
            raise RuntimeError("state mismatch")
        # RFC 9207: validate iss in the authorization response when present
        iss = q.get("iss", [None])[0]
        if iss is not None and iss != settings.kc_issuer:
            raise RuntimeError(f"issuer mismatch in authorization response: {iss}")
        tok = c.post(f"{settings.kc_realm_url}/protocol/openid-connect/token", data={
            "grant_type": "authorization_code", "code": q["code"][0], "client_id": client_id,
            "redirect_uri": redirect_uri, "code_verifier": verifier,
        })
        tok.raise_for_status()
        t = tok.json()
        return UserSession(username, t["access_token"], t.get("refresh_token"), t.get("id_token"))


def logout_user(session: UserSession, client_id: str | None = None) -> None:
    """End the user's Keycloak session (back-channel, via refresh token)."""
    client_id = client_id or settings.app_client_id
    r = httpx.post(f"{settings.kc_realm_url}/protocol/openid-connect/logout",
                   data={"client_id": client_id, "refresh_token": session.refresh_token}, timeout=10)
    r.raise_for_status()


def agent_token(client_id: str, client_secret: str) -> str:
    r = httpx.post(f"{settings.kc_realm_url}/protocol/openid-connect/token", data={
        "grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret,
    }, timeout=10)
    r.raise_for_status()
    return r.json()["access_token"]


class InvalidIntrospection(RuntimeError):
    """Keycloak did not return usable live claims."""


class KeycloakTokenValidator:
    """Validates upstream Keycloak access tokens presented to the gateway."""

    def __init__(self) -> None:
        self._jwks = PyJWKClient(f"{settings.kc_realm_url}/protocol/openid-connect/certs", cache_keys=True)

    def validate(self, token: str, *, audience: str) -> dict:
        key = self._jwks.get_signing_key_from_jwt(token).key
        return jwt.decode(
            token, key, algorithms=["RS256", "ES256", "PS256"], audience=audience,
            issuer=settings.kc_issuer,
            options={"require": ["exp", "iat", "iss", "aud", "sub", "azp"]},
            leeway=5,
        )

    def introspect(self, token: str) -> dict | None:
        """Read live Keycloak claims; return None only for a valid inactive response."""
        # client_secret_post: the gateway's client id is its resource URI, which contains ':'
        # and would break naive HTTP Basic encoding (RFC 6749 §2.3.1).
        r = httpx.post(f"{settings.kc_realm_url}/protocol/openid-connect/token/introspect",
                       data={"token": token, "client_id": settings.gateway_kc_client_id,
                             "client_secret": settings.gateway_kc_client_secret}, timeout=5)
        r.raise_for_status()
        try:
            claims = r.json()
        except ValueError as exc:
            raise InvalidIntrospection("invalid token introspection response") from exc
        if not isinstance(claims, dict) or type(claims.get("active")) is not bool:
            raise InvalidIntrospection("invalid token introspection response")
        return claims if claims["active"] else None


def now() -> int:
    return int(time.time())


__all__ = ["UserSession", "login_user", "logout_user", "agent_token", "KeycloakTokenValidator",
           "urlencode", "now"]
