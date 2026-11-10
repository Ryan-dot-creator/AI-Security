"""AC-18 — token-flow conformance (D-06).

Until every test here passes, the design is described as STS-modelled only.
Each test sends a request DIRECTLY to the tickets MCP server (bypassing the
gateway) with a deliberately defective token and expects rejection; one positive
control proves a correct gateway-minted token is accepted.
"""

from __future__ import annotations

import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from aisec.common.config import settings
from aisec.gateway.sts import TokenService
from aisec.servers.tickets import store as tickets_store
from tests.conftest import agent, get_ticket, new_task, rpc, user

ALICE_SUB = "a11ce000-0000-4000-8000-000000000001"
ALICE_UPSTREAM = {"sub": ALICE_SUB, "groups": ["sales"], "realm_access": {"roles": ["employee"]},
                  "preferred_username": "alice"}


def direct(token: str | None, ticket="TCK-1001"):
    """Call the tickets server directly, as an attacker with network access would."""
    headers = {} if token is None else {"authorization": f"Bearer {token}"}
    return rpc(agent_tok=None, user_tok=None, task_id=None, params=get_ticket(ticket),
               url=settings.tickets_url, extra_headers=headers)


def mint(**overrides):
    sts = TokenService()
    tok = sts.mint(user=ALICE_UPSTREAM, agent_client="agent-svc", audience=settings.tickets_resource,
                   task_id="t-conformance", cap_digest="x", scope="tickets:read tickets:comment", op_id=None)
    if not overrides:
        return tok
    claims = jwt.decode(tok, options={"verify_signature": False})
    claims.update(overrides)
    for k, v in list(claims.items()):
        if v is None:
            del claims[k]
    return jwt.encode(claims, sts._key, algorithm="ES256", headers={"kid": sts.kid})


def test_positive_control_valid_token_accepted(lab):
    r = direct(mint())
    assert r.status_code == 200 and r.json()["result"]["isError"] is False


def test_no_token_rejected(lab):
    assert direct(None).status_code == 401


def test_wrong_audience_rejected(lab):
    assert direct(mint(aud="https://other-server.lab.internal/mcp")).status_code == 401


def test_multi_audience_token_is_rejected(lab):
    assert direct(mint(aud=[settings.tickets_resource, settings.documents_resource])).status_code == 401


def test_wrong_issuer_rejected(lab):
    assert direct(mint(iss="https://evil.example/sts")).status_code == 401


def test_expired_rejected(lab):
    now = int(time.time())
    assert direct(mint(iat=now - 120, nbf=now - 120, exp=now - 60)).status_code == 401


@pytest.mark.parametrize("claim", ["act", "task_id", "jti", "scope", "sub", "cap_digest"])
def test_missing_claim_rejected(lab, claim):
    assert direct(mint(**{claim: None})).status_code == 401


def test_foreign_signing_key_rejected(lab):
    rogue = ec.generate_private_key(ec.SECP256R1())
    claims = jwt.decode(mint(), options={"verify_signature": False})
    forged = jwt.encode(claims, rogue, algorithm="ES256", headers={"kid": TokenService().kid})
    assert direct(forged).status_code == 401


def test_alg_none_rejected(lab):
    claims = jwt.decode(mint(), options={"verify_signature": False})
    unsigned = jwt.encode(claims, key=None, algorithm="none")
    assert direct(unsigned).status_code == 401


def test_user_keycloak_token_rejected_downstream(lab):
    """SR-04/SR-05: a user's own Keycloak token never works at an MCP server."""
    assert direct(user("alice").access_token).status_code == 401


def test_agent_keycloak_token_rejected_downstream(lab):
    assert direct(agent()).status_code == 401


def test_downstream_tokens_are_short_lived_and_unique(lab):
    t1 = jwt.decode(mint(), options={"verify_signature": False})
    t2 = jwt.decode(mint(), options={"verify_signature": False})
    assert t1["exp"] - t1["iat"] <= 60                  # FR-95
    assert t1["jti"] != t2["jti"]
    assert isinstance(t1["aud"], str)                   # FR-94: exactly one audience
    assert t1["act"] == {"sub": "agent-svc"} and t1["sub"] == ALICE_SUB


def test_gateway_mints_per_call(lab):
    """FR-95: one downstream token per call — distinct jti for every release."""
    tickets_store.reset()
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    for _ in range(2):
        rpc(agent_tok=ag, user_tok=alice.access_token, task_id=task, params=get_ticket("TCK-1001"))
    jtis = [r["jti"] for r in tickets_store.releases()]
    assert len(jtis) == 2 and len(set(jtis)) == 2
