"""IF-01/FR-20: bound control APIs and idempotent, scope-preserving extension."""

from concurrent.futures import ThreadPoolExecutor
import secrets
import time

import httpx
import pytest

from aisec.common.config import settings
from aisec.common.oidc import logout_user
from aisec.gateway import store
from tests.conftest import agent, new_task, user

pytestmark = pytest.mark.usefixtures("lab")


def call(method, task, session, suffix="", *, data=None, agent_token=None):
    headers = {"authorization": f"Bearer {session.access_token}"}
    if agent_token is not None:
        headers["x-agent-token"] = agent_token
    return httpx.request(method, f"{settings.gateway_url}/tasks/{task}{suffix}", headers=headers,
                         json=data, timeout=15)


def setup():
    alice, ag = user("alice"), agent()
    task = new_task(alice, ag)
    return alice, ag, task, store.get_task(task)


def test_query_returns_bound_task_without_identity_tokens():
    alice, _, task, saved = setup()
    result = call("GET", task, alice)
    assert result.status_code == 200
    view = result.json()
    assert view["task_id"] == task and view["cap_digest"] == saved["cap_digest"]
    assert view["capabilities"] == saved["capabilities"] and view["status"] == "active"
    assert not {"user_sub", "user_sid", "access_token"}.intersection(view)


@pytest.mark.parametrize(("method", "suffix"), [("GET", ""), ("POST", "/terminate"), ("POST", "/extend")])
def test_other_user_cannot_control_task(method, suffix):
    _, ag, task, saved = setup()
    result = call(method, task, user("bob"), suffix,
                  data={"expires_at": saved["expires_at"] + 30}, agent_token=ag)
    assert result.status_code == 404
    assert store.get_task(task) == saved


def test_other_login_session_cannot_query_or_terminate():
    _, _, task, saved = setup()
    other = user("alice")
    for method, suffix in (("GET", ""), ("POST", "/terminate")):
        result = call(method, task, other, suffix)
        assert result.status_code == 403 and result.json()["rule"] == "bind.session_mismatch"
    assert store.get_task(task) == saved


def test_logged_out_session_cannot_control_task():
    alice, _, task, saved = setup()
    logout_user(alice)
    result = call("GET", task, alice)
    assert result.status_code == 403
    assert result.json()["rule"] == "bind.session_inactive" and store.get_task(task) == saved


def test_extension_requires_original_agent():
    alice, _, task, saved = setup()
    result = call("POST", task, alice, "/extend", agent_token=agent("agent-svc-2"),
                  data={"expires_at": saved["expires_at"] + 30})
    assert result.status_code == 403 and result.json()["rule"] == "bind.agent_mismatch"
    result = call("POST", task, alice, "/extend", data={"expires_at": saved["expires_at"] + 30})
    assert result.status_code == 401 and store.get_task(task) == saved


def test_concurrent_absolute_extension_preserves_scope_and_does_not_accumulate():
    alice, ag, task, saved = setup()
    expiry = saved["expires_at"] + 30
    def extend(_):
        return call("POST", task, alice, "/extend", agent_token=ag, data={"expires_at": expiry})
    with ThreadPoolExecutor(4) as pool:
        replies = list(pool.map(extend, range(4)))
    assert all(r.status_code == 200 and r.json()["expires_at"] == expiry for r in replies)
    current = store.get_task(task)
    assert current == {**saved, "expires_at": expiry}
    assert call("POST", task, alice, "/extend", agent_token=ag,
                data={"expires_at": expiry}).json()["expires_at"] == expiry


@pytest.mark.parametrize("body", [
    {"expires_at": True}, {"expires_at": "tomorrow"}, {},
    {"expires_at": 1, "capabilities": {"tools": ["untrusted"]}},
])
def test_invalid_extension_cannot_change_task(body):
    alice, ag, task, saved = setup()
    result = call("POST", task, alice, "/extend", agent_token=ag, data=body)
    assert result.status_code == 400 and store.get_task(task) == saved


def test_extension_cannot_exceed_lifetime_cap():
    alice, ag, task, saved = setup()
    result = call("POST", task, alice, "/extend", agent_token=ag,
                  data={"expires_at": saved["created_at"] + settings.task_max_lifetime + 1})
    assert result.status_code == 400 and store.get_task(task) == saved


@pytest.mark.parametrize("inactive", ["expired", "terminated"])
def test_extension_cannot_revive_inactive_task(inactive):
    alice, ag, _, source = setup()
    task = secrets.token_urlsafe(32)
    store.create_task({**source, "task_id": task, "expires_at": time.time() - 1 if inactive == "expired"
                       else source["expires_at"]})
    if inactive == "terminated":
        store.terminate_task(task)
    result = call("POST", task, alice, "/extend", agent_token=ag,
                  data={"expires_at": source["expires_at"] + 30})
    assert result.status_code == 409
    assert call("GET", task, alice).json()["status"] == inactive
