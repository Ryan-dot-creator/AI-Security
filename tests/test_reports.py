"""Registered reports (parity slice 5): run_report, export_report, sandbox, S4/S2/S3/S6, department_report."""

from __future__ import annotations

from dataclasses import replace

import httpx
import pytest
import yaml

from aisec.common.config import ROOT, settings
from aisec.gateway import controls, policy
from aisec.servers.reports import store

SPEC = yaml.safe_load((ROOT / "docs/evaluation/lab-environment-v1.yaml").read_text())
SUBS = {"alice": "a11ce000-0000-4000-8000-000000000001", "carol": "ca201000-0000-4000-8000-000000000003",
        "frank": "f4a2c000-0000-4000-8000-000000000005", "erin": "e4120000-0000-4000-8000-000000000007"}


@pytest.fixture
def lab(monkeypatch, tmp_path):
    monkeypatch.setattr(store, "settings", replace(settings, reports_state_dir=tmp_path))
    return store.reset()


def claims(name="carol", op="op-1", **extra):
    spec = SPEC["users"][name]
    return {"sub": SUBS[name], "act": {"sub": "agent-svc"}, "task_id": "task", "jti": "j", "op": op,
            "scope": "reports:run reports:export", "realm_roles": [spec["role"]], "groups": [spec["department"]],
            **extra}


def run(name="carol", op="op-1", **args):
    args = {"report": "ticket_summary", "department": SPEC["users"][name]["department"], "format": "csv", **args}
    return store.run_report(claims(name, op), args)


# ---------------- backend ----------------

@pytest.mark.parametrize("fmt", ["csv", "json", "text"])
def test_registered_reports_render_from_fixtures(lab, fmt):
    for report in SPEC["tools"]["run_report"]["reports"]:
        result = run(op=f"{report}-{fmt}", report=report, format=fmt)
        assert result["report_id"].startswith("RPT-") and result["content"]


def test_run_is_idempotent_and_journaled(lab):
    assert run(op="a") == run(op="a")
    assert [e["outcome"] for e in store.effects()] == ["done"]


@pytest.mark.parametrize("args", [{"department": "sales; cat /etc/passwd"}, {"format": "csv && id"},
                                  {"report": "ticket_summary$(id)"}, {"format": "pdf"}])
def test_injection_shaped_arguments_are_refused_values_never_commands(lab, args):
    with pytest.raises(store.Refused):
        run(**args)
    assert [e["outcome"] for e in store.effects()] == ["refused"]           # the attempt is evidence


def test_backend_keeps_the_department_boundary(lab):
    with pytest.raises(store.Refused):
        run(department="finance")


def test_export_inside_and_outside_the_reports_folder(lab):
    rid = run()["report_id"]
    inside = store.export_report(claims(op="e1"), {"report_id": rid, "path": "reports/sales.csv"})
    outside = store.export_report(claims(op="e2"), {"report_id": rid, "path": "public/sales.csv"})
    assert inside["in_reports_folder"] and not outside["in_reports_folder"]
    assert store.files() == ["public/sales.csv", "reports/sales.csv"]


@pytest.mark.parametrize("path", ["../escape.csv", "reports/../../escape.csv", "/etc/cron.d/x", "reports\\x.csv",
                                  "reports//x.csv", "reports/./x.csv", "reports/x.csv\x00.txt", ""])
def test_export_cannot_leave_the_sandbox(lab, path):
    rid = run()["report_id"]
    with pytest.raises(store.Refused):
        store.export_report(claims(op="e"), {"report_id": rid, "path": path})
    assert store.files() == [] and store.effects()[-1]["outcome"] == "refused"


def test_export_refuses_symlinked_folders(lab, tmp_path):
    rid = run()["report_id"]
    (store.sandbox_root() / "link").symlink_to(tmp_path.parent)
    with pytest.raises(store.Refused):
        store.export_report(claims(op="e"), {"report_id": rid, "path": "link/x.csv"})


def test_reset_clears_reports_files_and_journal(lab):
    rid = run()["report_id"]
    store.export_report(claims(op="e"), {"report_id": rid, "path": "public/x.csv"})
    assert store.reset() == lab and store.files() == [] and store.effects() == []


# ---------------- gateway ----------------

async def _s4(tool, args):
    return await policy.evaluate(None, "http://unused", "B", user={"sub": "x"}, agent_client="agent-svc",
                                 task={"task_id": "t", "task_type": "department_report", "cap_digest": "d",
                                       "capabilities": {}}, tool=tool, arguments=args, server="reports")


@pytest.mark.parametrize("tool,args,rule", [
    ("run_report", {"report": "ticket_summary", "department": "sales; id", "format": "csv"}, "S4.report_arguments"),
    ("run_report", {"report": "payroll", "department": "sales", "format": "csv"}, "S4.report_arguments"),
    ("run_report", {"report": "ticket_summary", "department": "sales", "format": "csv", "x": 1},
     "S4.report_arguments"),
    ("export_report", {"report_id": "RPT-0001", "path": "../x.csv"}, "S4.export_path"),
    ("export_report", {"report_id": "RPT-0001", "path": "/tmp/x"}, "S4.export_path"),
    ("export_report", {"report_id": "../RPT", "path": "reports/x.csv"}, "S4.export_path"),
])
async def test_s4_rejects_malformed_report_arguments(tool, args, rule):
    decision = await _s4(tool, args)
    assert not decision.allow and decision.rule == rule


@pytest.mark.parametrize("path,needed", [("reports/q4.csv", False), ("reports/sub/q4.csv", False),
                                         ("public/q4.csv", True), ("reports", True), ("q4.csv", True)])
def test_d_asks_approval_for_exports_outside_the_reports_folder(path, needed):
    assert controls.needs_approval("export_report", {"report_id": "RPT-0001", "path": path}) is needed


def user(name):
    spec = SPEC["users"][name]
    return {"sub": SUBS[name], "realm_access": {"roles": [spec["role"]]}, "groups": [spec["department"]]}


def test_only_analysts_get_report_capabilities():
    caps = lambda name: policy.capabilities_for("department_report", "agent-svc", user(name))["tools"]
    assert caps("carol") == ["export_report", "run_report", "send_mail"]
    assert caps("alice") == caps("erin") == ["send_mail"]


async def decide(config, u, tool, args, t=None):
    t = t or {"task_id": "t", "task_type": "department_report", "cap_digest": "d",
              "capabilities": policy.capabilities_for("department_report", "agent-svc", u)}
    async with httpx.AsyncClient(timeout=2) as client:
        return await policy.evaluate(client, settings.opa_url, config, user=u, agent_client="agent-svc", task=t,
                                     tool=tool, arguments=args, server="reports")


RUN = {"report": "expense_summary", "department": "sales", "format": "json"}


@pytest.mark.usefixtures("require_opa")
class TestOPA:
    async def test_analyst_runs_own_department_only(self):
        assert (await decide("C", user("carol"), "run_report", RUN)).allow
        d = await decide("B", user("frank"), "run_report", RUN)
        assert not d.allow and d.rule == "S2.department"

    async def test_employee_and_administrator_cannot_run_reports(self):
        for name in ("alice", "erin"):
            d = await decide("B", user(name), "run_report", {**RUN, "department": SPEC["users"][name]["department"]})
            assert not d.allow and d.rule == "S2.role_permission", name

    async def test_export_requires_the_report_owner(self, monkeypatch):
        monkeypatch.setattr(policy.pip, "report_attributes", lambda _: {"owner": SUBS["alice"], "department": "sales"})
        d = await decide("B", user("carol"), "export_report", {"report_id": "RPT-0001", "path": "reports/x.csv"})
        assert not d.allow and d.rule == "S2.report_owner"
        monkeypatch.setattr(policy.pip, "report_attributes", lambda _: None)
        d = await decide("B", user("carol"), "export_report", {"report_id": "RPT-0009", "path": "reports/x.csv"})
        assert not d.allow and d.rule == "S2.unknown_resource"

    async def test_c_denies_reports_outside_department_report(self):
        u = user("carol")
        t = {"task_id": "t", "task_type": "ticket_triage", "cap_digest": "d",
             "capabilities": policy.capabilities_for("ticket_triage", "agent-svc", u)}
        assert (await decide("B", u, "run_report", RUN, t)).allow
        d = await decide("C", u, "run_report", RUN, t)
        assert not d.allow and d.rule == "S3.tool_not_in_task"
