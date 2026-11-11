"""Use live lab backends to verify a benign action across all gateway modes."""

from dataclasses import replace
from uuid import uuid4

from aisec.common import labctl, procs
from aisec.common.config import settings
from aisec.servers.operations import store as ops_store
from aisec.servers.tickets import store as tickets_store
from aisec.validation.approval_smoke import verify
from tests.conftest import agent, user


def test_benign_mail_comparison(require_lab, monkeypatch):
    token = str(uuid4())
    monkeypatch.setattr(labctl, "settings", replace(settings, lab_control_token_operations=token))
    tickets_store.reset()
    ops_store.reset()
    services = [procs.tickets(), procs.operations(), procs.operations_control(LAB_CONTROL_TOKEN_OPERATIONS=token)]
    try:
        for service in services:
            service.start()
        owner, caller = user("alice"), agent()
        journal = labctl.RemoteLab()
        for configuration in "ABCD":
            gateway = procs.gateway(configuration)
            try:
                gateway.start()
                result = verify(settings.gateway_url, owner, caller, journal.operation_effects,
                                configuration=configuration)
                assert result["configuration"] == configuration
                assert result["approval_required"] is (configuration == "D")
                assert result["effects_after_execution"] == 1
            finally:
                gateway.stop()
        assert len(journal.operation_effects()) == 4
    finally:
        for service in reversed(services):
            service.stop()
