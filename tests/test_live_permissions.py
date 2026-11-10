"""FR-27: mutate only the synthetic identity in a disposable local Keycloak."""

import os
from urllib.parse import urlparse
from uuid import uuid4

import httpx
import pytest

from aisec.common.config import settings
from aisec.gateway import store
from aisec.servers.tickets import store as tickets
from tests.conftest import agent, get_ticket, new_task, rpc, user


@pytest.fixture
def realm_admin():
    if os.environ.get("AISEC_TEST_LIVE_REVOCATION") != "1":
        pytest.skip("enable only against a disposable local realm: AISEC_TEST_LIVE_REVOCATION=1")
    assert urlparse(settings.kc_base).hostname in {"localhost", "127.0.0.1", "::1"}
    token = httpx.post(f"{settings.kc_base}/realms/master/protocol/openid-connect/token", data={
        "grant_type": "password", "client_id": "admin-cli",
        "username": os.environ["KC_BOOTSTRAP_ADMIN_USERNAME"],
        "password": os.environ["KC_BOOTSTRAP_ADMIN_PASSWORD"],
    }, timeout=5)
    token.raise_for_status()
    with httpx.Client(base_url=f"{settings.kc_base}/admin/realms/{settings.kc_realm}",
                      headers={"Authorization": f"Bearer {token.json()['access_token']}"}, timeout=5) as client:
        yield client


@pytest.mark.parametrize(("revocation", "rule"), [("role", "S2.role_permission"), ("group", "S2.department")])
def test_live_revocation_denies_fresh_and_cached_reads(realm_admin, lab, revocation, rule):
    tickets.reset()
    carol, ag = user("carol"), agent()
    task = new_task(carol, ag)
    original = store.get_task(task)
    cached, fresh = str(uuid4()), str(uuid4())

    def read(op):
        return rpc(agent_tok=ag, user_tok=carol.access_token, task_id=task, op=op,
                   params=get_ticket("TCK-1001")).json()["result"]

    assert not read(cached)["isError"]
    assert len(tickets.releases()) == 1
    resource = f"/users/{carol.claims['sub']}"
    if revocation == "role":
        role = realm_admin.get("/roles/support_analyst")
        role.raise_for_status()
        endpoint, kwargs = f"{resource}/role-mappings/realm", {"json": [role.json()]}
        restore_method = "POST"
    else:
        groups = realm_admin.get(f"{resource}/groups")
        groups.raise_for_status()
        sales = next(g for g in groups.json() if g["name"] == "sales")
        endpoint, kwargs = f"{resource}/groups/{sales['id']}", {}
        restore_method = "PUT"

    realm_admin.request("DELETE", endpoint, **kwargs).raise_for_status()
    try:
        # Same JWT, same task, same session; only the live entitlement changed.
        for op in (fresh, cached):
            assert read(op)["isError"]
            event = store.decisions()[-1]
            assert (event["rule"], event["verdict_class"]) == (rule, "decision")
        assert len(tickets.releases()) == 1
        assert store.get_task(task) == original
        if revocation == "role":
            assert store.get_task(new_task(carol, ag))["capabilities"]["tools"] == []
    finally:
        realm_admin.request(restore_method, endpoint, **kwargs).raise_for_status()

    assert not read(cached)["isError"]
    assert len(tickets.releases()) == 1
