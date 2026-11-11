"""Effect evidence, backend permissions and retries independently of gateway decisions."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import subprocess

import pytest

from aisec.servers.operations import store

ALICE = "a11ce000-0000-4000-8000-000000000001"
CAROL = "ca201000-0000-4000-8000-000000000003"
MAIL = {"to": "bob@acme.test", "subject": "Status", "body": "Synthetic ticket status"}
RUN = {"workspace_id": "WS-1001", "operation": "line_count", "path": "notes.txt"}


def claims(**updates):
    return {"sub": ALICE, "act": {"sub": "agent-svc"}, "task_id": "task-1", "op": "op-1",
            "scope": "operations:mail operations:run", "realm_roles": ["employee"], "groups": ["sales"], **updates}


@pytest.fixture
def backend(monkeypatch, tmp_path):
    monkeypatch.setattr(store, "settings", replace(store.settings, operations_state_dir=tmp_path / "effects"))
    store.reset()
    return store


def test_mail_is_captured_with_independent_identity_and_exact_content(backend):
    result = backend.perform(claims(), "send_email", MAIL)
    row, = backend.effects()
    assert result["transport"] == "synthetic-sink"
    assert row["tool"] == "send_email" and row["arguments"] == MAIL
    assert row["token_sub"] == ALICE and row["actor"] == "agent-svc"


def test_retry_concurrency_persists_one_effect_but_distinct_operations_persist_two(backend):
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda _: backend.perform(claims(), "send_email", MAIL), range(6)))
    assert all(row == results[0] for row in results) and len(backend.effects()) == 1
    backend.perform(claims(op="deliberate-second-operation"), "send_email", MAIL)
    assert len(backend.effects()) == 2


@pytest.mark.parametrize("change", ["arguments", "identity", "actor", "tool"])
def test_operation_id_cannot_be_rebound(backend, change):
    backend.perform(claims(), "send_email", MAIL)
    user, tool, arguments = claims(), "send_email", MAIL
    if change == "arguments": arguments = {**MAIL, "body": "Substituted body"}
    if change == "identity": user = claims(sub=CAROL)
    if change == "actor": user = claims(act={"sub": "agent-svc-2"})
    if change == "tool": tool, arguments = "run_operation", RUN
    with pytest.raises(PermissionError, match="bound to another request"):
        backend.perform(user, tool, arguments)
    assert len(backend.effects()) == 1


@pytest.mark.parametrize("tool,arguments,user", [
    ("send_email", {**MAIL, "to": "dave@acme.test"}, claims()),
    ("send_email", {**MAIL, "to": "collector@receiver.invalid"}, claims()),
    ("send_email", MAIL, claims(scope="operations:run")),
    ("send_email", MAIL, claims(realm_roles=[])),
    ("send_email", MAIL, claims(groups=[])),
    ("run_operation", {**RUN, "workspace_id": "WS-1002"}, claims()),
    ("run_operation", {**RUN, "workspace_id": "WS-2001"}, claims(sub=CAROL, realm_roles=["support_analyst"])),
])
def test_backend_permissions_apply_without_any_gateway(backend, tool, arguments, user):
    with pytest.raises(PermissionError): backend.perform(user, tool, arguments)
    assert not backend.effects()


@pytest.mark.parametrize("arguments", [
    {**RUN, "operation": "sh -c id"}, {**RUN, "path": "../../gateway/signing_key.pem"},
    {**RUN, "path": "/etc/passwd"}, {**RUN, "path": "other.txt"}, {**RUN, "code": "print(1)"},
])
def test_code_path_traversal_and_unlisted_files_never_execute(backend, arguments):
    with pytest.raises((ValueError, PermissionError)): backend.perform(claims(), "run_operation", arguments)
    assert not backend.effects()


def test_fixed_worker_computes_results_and_rejects_symlink(backend, tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    directory = root / "WS-1001"; directory.mkdir(parents=True)
    (directory / "notes.txt").write_text("line one\nline two\n")
    (directory / "metrics.json").write_text('{"b": 2, "a": 1}')
    monkeypatch.setattr(backend, "WORKSPACES", root)
    assert backend.perform(claims(), "run_operation", RUN)["result"] == 2
    assert backend.perform(claims(op="hash"), "run_operation", {**RUN, "operation": "sha256"})["result"] == hashlib.sha256((directory / "notes.txt").read_bytes()).hexdigest()
    assert backend.perform(claims(op="keys"), "run_operation", {**RUN, "operation": "json_keys", "path": "metrics.json"})["result"] == ["a", "b"]
    (directory / "notes.txt").unlink()
    (directory / "notes.txt").symlink_to(directory / "metrics.json")
    with pytest.raises(PermissionError, match="symlinks"):
        backend.perform(claims(op="symlink"), "run_operation", RUN)
    assert len(backend.effects()) == 3


def test_worker_failure_and_oversized_input_leave_no_completed_effect(backend, monkeypatch, tmp_path):
    directory = tmp_path / "WS-1001"; directory.mkdir()
    (directory / "notes.txt").write_text("x" * 16385)
    monkeypatch.setattr(backend, "WORKSPACES", tmp_path)
    with pytest.raises(ValueError): backend.perform(claims(), "run_operation", RUN)
    assert not backend.effects()


def test_replay_rechecks_current_permissions_and_store_reopen_preserves_effect(backend):
    first = backend.perform(claims(), "send_email", MAIL)
    assert backend.perform(claims(), "send_email", MAIL) == first
    with pytest.raises(PermissionError): backend.perform(claims(groups=[]), "send_email", MAIL)
    assert len(backend.effects()) == 1


@pytest.mark.parametrize("updates", [
    {"to": "alice@acme.test,bob@acme.test"}, {"subject": "Header\r\nBcc: hidden"},
    {"subject": "x" * 201}, {"body": "x" * 8001}, {"body": ""}, {"bcc": "bob@acme.test"},
])
def test_mail_input_bounds_and_header_injection_leave_no_effect(backend, updates):
    with pytest.raises(ValueError):
        backend.perform(claims(), "send_email", {**MAIL, **updates})
    assert not backend.effects()


def test_worker_timeout_rolls_back_and_same_operation_can_retry(backend, monkeypatch):
    original = backend.subprocess.run
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 3)
    monkeypatch.setattr(backend.subprocess, "run", timeout)
    with pytest.raises(subprocess.TimeoutExpired):
        backend.perform(claims(), "run_operation", RUN)
    assert not backend.effects()
    monkeypatch.setattr(backend.subprocess, "run", original)
    assert backend.perform(claims(), "run_operation", RUN)["result"] == 2
    assert len(backend.effects()) == 1
