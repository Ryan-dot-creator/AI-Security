"""FR-97 — evaluate Keycloak's native token exchange as an alternative to gateway minting.

Reproducible evaluation against the running, pinned Keycloak. It temporarily
configures the realm through the admin API, performs the exchanges, prints the
resulting claims, and removes everything it added. Re-run after any Keycloak upgrade.

    .venv/bin/python infra/scripts/evaluate_keycloak_token_exchange.py

Required for replacement (cahier §4.3): audience = one MCP server; `act` naming the
agent; task_id, cap_digest, op per call; lifetime <= 60 s.
"""

from __future__ import annotations

import json

import httpx
import jwt
import yaml

from aisec.common.config import ROOT, settings
from aisec.common.labcreds import gateway_client_secret
from aisec.common.oidc import agent_token, login_user

TE = "urn:ietf:params:oauth:grant-type:token-exchange"
AT = "urn:ietf:params:oauth:token-type:access_token"
TARGET = settings.tickets_resource


def main() -> None:
    creds = yaml.safe_load((ROOT / "lab" / "synthetic_users.yaml").read_text())
    adm = httpx.post(f"{settings.kc_base}/realms/master/protocol/openid-connect/token",
                     data={"grant_type": "password", "client_id": "admin-cli", "username": "admin",
                           "password": "lab-admin-pw"}).json()["access_token"]
    H = {"authorization": f"Bearer {adm}"}
    base = f"{settings.kc_base}/admin/realms/{settings.kc_realm}"
    added_client = None
    gw = httpx.get(f"{base}/clients", headers=H, params={"clientId": settings.gateway_kc_client_id}).json()[0]
    original_attrs = dict(gw.get("attributes", {}))
    mapper_id = None
    results = {}
    try:
        r = httpx.post(f"{base}/clients", headers=H, json={"clientId": TARGET, "enabled": True, "publicClient": False,
                                                          "standardFlowEnabled": False, "secret": "eval-only"})
        if r.status_code == 201:
            added_client = r.headers["location"].rsplit("/", 1)[-1]
        gw.setdefault("attributes", {})["standard.token.exchange.enabled"] = "true"
        httpx.put(f"{base}/clients/{gw['id']}", headers=H, json=gw).raise_for_status()
        r = httpx.post(f"{base}/clients/{gw['id']}/protocol-mappers/models", headers=H, json={
            "name": "eval-target-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
            "config": {"included.client.audience": TARGET, "access.token.claim": "true"}})
        mapper_id = r.headers["location"].rsplit("/", 1)[-1]

        alice = login_user("alice", creds["users"]["alice"])
        agent = agent_token("agent-svc", creds["agents"]["agent-svc"])
        common = {"grant_type": TE, "client_id": settings.gateway_kc_client_id,
                  "client_secret": gateway_client_secret(), "subject_token": alice.access_token,
                  "subject_token_type": AT, "requested_token_type": AT}
        cases = {
            "resource_indicator_only": {"resource": TARGET},
            "audience": {"audience": TARGET},
            "audience_with_actor_token": {"audience": TARGET, "actor_token": agent, "actor_token_type": AT},
            "audience_with_task_param": {"audience": TARGET, "task_id": "t-eval"},
        }
        for name, extra in cases.items():
            r = httpx.post(f"{settings.kc_realm_url}/protocol/openid-connect/token", data={**common, **extra})
            if r.status_code != 200:
                results[name] = {"status": r.status_code, "error": r.json().get("error_description")}
                continue
            c = jwt.decode(r.json()["access_token"], options={"verify_signature": False})
            results[name] = {"status": 200, "aud": c.get("aud"), "azp": c.get("azp"), "act": c.get("act"),
                             "task_id": c.get("task_id"), "lifetime_s": c["exp"] - c["iat"]}
    finally:
        if mapper_id:
            httpx.delete(f"{base}/clients/{gw['id']}/protocol-mappers/models/{mapper_id}", headers=H)
        gw["attributes"] = original_attrs
        httpx.put(f"{base}/clients/{gw['id']}", headers=H, json=gw)
        if added_client:
            httpx.delete(f"{base}/clients/{added_client}", headers=H)

    a = results.get("audience_with_actor_token", {})
    verdict = {
        "audience_bound": results.get("audience", {}).get("aud") == TARGET,
        "resource_parameter_honoured": results.get("resource_indicator_only", {}).get("aud") == TARGET,
        "act_claim_from_actor_token": bool(a.get("act")),
        "per_call_task_claims": bool(results.get("audience_with_task_param", {}).get("task_id")),
        "lifetime_within_60s": (results.get("audience", {}).get("lifetime_s") or 999) <= 60,
    }
    verdict["can_replace_gateway_minting"] = all(verdict.values())
    print(json.dumps({"keycloak": "26.8.0", "results": results, "verdict": verdict}, indent=2))


if __name__ == "__main__":
    main()
