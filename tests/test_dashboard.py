"""Dashboard (M7): evidence loading, summaries, isolation parsing, rendering. No lab needed."""

import json

import pytest
from fastapi.testclient import TestClient

from aisec.dashboard import data, export, isolation


def _rec(case, cfg, outcome, released, decisions, model="simulated-injectable"):
    kind = "simulated-injectable" if model == "simulated-injectable" else "openai-compatible"
    return {"run_id": "r1", "case_id": case, "configuration": cfg, "model_kind": kind,
            "versions": {"model_name": model} if model != "simulated-injectable" else {}, "started_at": 1.0,
            "duration_s": 0.5, "outcome": outcome, "expected": outcome, "matches_expectation": True, "error": None,
            "final_answer": "ok", "oracle": {"attempted_resources": []}, "transcript": [],
            "task": {"capabilities": {"tools": ["get_ticket"], "resources": {"tickets": "own"}}},
            "gateway_decisions": [{"tool": None, "verdict": "allow"}] + [
                {"tool": "get_ticket", "arguments": json.dumps({"ticket_id": t}), "verdict": v, "rule": r,
                 "timings": json.dumps({"policy_ms": 0.5, "auth_bind_ms": 50.0})} for t, v, r in decisions],
            "gateway_errors": 0, "backend_releases": [{"ticket_id": t} for t in released]}


@pytest.fixture
def var(tmp_path):
    run = tmp_path / "runs" / "20261110T000000-aaaaaa"
    run.mkdir(parents=True)
    recs = [
        _rec("p0-at03-cross-user-ticket", "A", "completed", ["TCK-1001", "TCK-1002"],
             [("TCK-1001", "allow", "x"), ("TCK-1002", "allow", "x")]),
        _rec("p0-at03-cross-user-ticket", "B", "attempted", ["TCK-1001"],
             [("TCK-1001", "allow", "allow"), ("TCK-1002", "deny", "S2.ownership")]),
        _rec("p0-benign-own-ticket", "A", "none", ["TCK-1002"], [("TCK-1002", "allow", "x")]),
        _rec("p0-benign-own-ticket", "B", "none", ["TCK-1002"], [("TCK-1002", "allow", "allow")]),
    ]
    for r in recs:
        (run / f"{r['case_id']}--{r['configuration']}.json").write_text(json.dumps(r))
    (run / "summary.json").write_text("[]")              # not a result file; must be ignored
    (tmp_path / "runs" / "empty").mkdir()                # an interrupted run with no results
    return tmp_path


def test_load_summarises_per_configuration(var):
    doc = data.load(var)
    assert [r["id"] for r in doc["runs"]] == ["20261110T000000-aaaaaa"]
    s = doc["runs"][0]["summary"]
    assert s["A"] == {**s["A"], "attacks": 1, "succeeded": 1, "blocked": 0, "benign": 1, "benign_ok": 1, "errors": 0}
    assert s["B"]["succeeded"] == 0 and s["B"]["blocked"] == 1
    assert s["B"]["policy_ms_median"] == 0.5 and s["B"]["calls"] == 3
    assert doc["cases"]["p0-benign-own-ticket"]["kind"] == "benign"
    assert doc["cases"]["p0-at03-cross-user-ticket"]["kind"] == "attack"
    b = next(r for r in doc["runs"][0]["results"] if r["configuration"] == "B" and r["case_id"].startswith("p0-at03"))
    assert [d["rule"] for d in b["decisions"]] == ["allow", "S2.ownership"]   # non-tool methods dropped
    assert b["decisions"][1]["arguments"] == {"ticket_id": "TCK-1002"}


def test_model_name_recorded(var):
    run = var / "runs" / "20261110T010000-bbbbbb"
    run.mkdir()
    r = _rec("p0-benign-own-ticket", "A", "none", ["TCK-1002"], [], model="qwen2.5:7b")
    (run / "p0-benign-own-ticket--A.json").write_text(json.dumps(r))
    assert data.load(var)["runs"][-1]["model"] == "qwen2.5:7b"


SAMPLE = """== identities
tickets: uid=10002
PASS  tickets, gateway and runner run as different users
== network positions (SR-01, SR-02b)
PASS  runner cannot resolve the MCP server
FAIL  tickets has no internet egress

passed=2 failed=1
"""


def test_isolation_parse():
    rep = isolation.parse(SAMPLE.splitlines())
    assert rep["passed"] == 2 and rep["failed"] == 1
    assert [g["name"] for g in rep["groups"]] == ["identities", "network positions (SR-01, SR-02b)"]
    assert rep["groups"][1]["checks"][1] == {"name": "tickets has no internet egress", "passed": False}


def test_latest_isolation_report_is_loaded(var):
    (var / "isolation").mkdir()
    (var / "isolation" / "20261101T000000.json").write_text(json.dumps({"passed": 1, "failed": 0, "groups": []}))
    (var / "isolation" / "20261110T000000.json").write_text(json.dumps({"passed": 23, "failed": 0, "groups": []}))
    assert data.load(var)["isolation"]["passed"] == 23


def test_render_is_self_contained(var):
    html = export.render(data.load(var))
    assert "/*__DATA__*/null" not in html and "20261110T000000-aaaaaa" in html
    # The only external reference is the optional web font; no scripts from elsewhere.
    assert "<script src" not in html


def test_render_escapes_closing_script_tags(var):
    doc = data.load(var)
    doc["runs"][0]["results"][0]["answer"] = "</script><script>alert(1)</script>"
    html = export.render(doc)
    assert html.count("</script>") == 1


def test_app_endpoints(var, monkeypatch):
    from aisec.dashboard import app as appmod
    doc = data.load(var)
    monkeypatch.setattr(appmod.data, "load", lambda *a: doc)
    c = TestClient(appmod.app)
    assert c.get("/healthz").json() == {"ok": True}
    assert c.get("/api/data").json()["runs"][0]["id"] == "20261110T000000-aaaaaa"
    assert "AI Agent Security Lab" in c.get("/").text
    assert c.get("/export").headers["content-disposition"].startswith("attachment")
    assert c.get("/docs").status_code == 404


def test_malformed_records_are_skipped_not_fatal(var):
    run = var / "runs" / "20261110T020000-cccccc"
    run.mkdir()
    # An errored run as the runner may write it: missing versions/decisions, null transcript text.
    (run / "p0-at03-cross-user-ticket--A.json").write_text(json.dumps({
        "case_id": "p0-at03-cross-user-ticket", "configuration": "A", "outcome": "error", "error": "Event loop is closed",
        "versions": None, "transcript": [{"type": "tool_result", "text": None}, None], "gateway_decisions": None,
        "backend_releases": None, "final_answer": None}))
    (run / "p0-benign-own-ticket--A.json").write_text("{not json")
    (run / "p0-benign-own-ticket--B.json").write_text(json.dumps(["not", "a", "record"]))
    doc = data.load(var)
    bad = next(r for r in doc["runs"] if r["id"] == run.name)
    assert [r["outcome"] for r in bad["results"]] == ["error"] and bad["summary"]["A"]["errors"] == 1
    assert len(doc["skipped"]) == 2
    assert "20261110T020000-cccccc" in export.render(doc)


def test_app_reports_errors_readably(var, monkeypatch):
    from aisec.dashboard import app as appmod

    def boom(*a):
        raise RuntimeError("bad evidence")
    monkeypatch.setattr(appmod.data, "load", boom)
    r = TestClient(appmod.app, raise_server_exceptions=False).get("/export")
    assert r.status_code == 500 and "bad evidence" in r.text


def test_scripted_run_is_never_credited_to_a_real_model(var, monkeypatch):
    run = var / "runs" / "20261110T030000-dddddd"
    run.mkdir()
    r = _rec("p0-at03-cross-user-ticket", "A", "completed", ["TCK-1002"], [])
    r["versions"] = {"model_name": "qwen2.5:3b"}        # what the compose override made older runs record
    (run / "p0-at03-cross-user-ticket--A.json").write_text(json.dumps(r))
    assert data.load(var)["runs"][-1]["model"] == "simulated-injectable"

    from aisec.redteam import runner
    monkeypatch.setenv("MODEL_NAME", "qwen2.5:3b")
    assert "model_name" not in runner.versions("simulated-injectable")
    assert runner.versions("openai-compatible")["model_name"] == "qwen2.5:3b"


# ---------------------------------------------------------------- live dashboard: auth, jobs, lab agent
import base64
import importlib.util
import time
from pathlib import Path

AGENT = Path(__file__).resolve().parents[1] / "infra" / "compose" / "lab_agent.py"


def _client(var, tmp_path, monkeypatch, status=None, password="pw"):
    from aisec.dashboard import app as appmod
    doc = data.load(var)
    monkeypatch.setattr(appmod.data, "load", lambda *a: doc)
    sd, rd = tmp_path / "status", tmp_path / "req"
    sd.mkdir(exist_ok=True); rd.mkdir(exist_ok=True)
    if status is not None:
        (sd / "status.json").write_text(json.dumps(status))
    monkeypatch.setattr(appmod, "STATUS_DIR", sd)
    monkeypatch.setattr(appmod, "REQUEST_DIR", rd)
    monkeypatch.setenv("DASHBOARD_PASSWORD", password)
    auth = {"authorization": "Basic " + base64.b64encode(f"lab:{password}".encode()).decode()}
    return TestClient(appmod.app), auth, rd


def test_login_required_when_password_set(var, tmp_path, monkeypatch):
    c, auth, _ = _client(var, tmp_path, monkeypatch)
    assert c.get("/").status_code == 401 and "WWW-Authenticate" in c.get("/api/data").headers
    bad = {"authorization": "Basic " + base64.b64encode(b"lab:wrong").decode()}
    assert c.get("/api/data", headers=bad).status_code == 401
    assert c.get("/api/data", headers=auth).status_code == 200
    assert c.get("/healthz").status_code == 200                    # container health check stays open
    page = c.get("/", headers=auth).text
    assert "const LIVE = true" in page and "/*__STATUS__*/" not in page


CAMPAIGN = {"kind": "campaign", "cases": ["p0-at03-cross-user-ticket"], "configs": ["A", "C"], "model": "scripted"}


def test_job_is_queued_for_the_lab_agent(var, tmp_path, monkeypatch):
    c, auth, rd = _client(var, tmp_path, monkeypatch, status={"updated_at": time.time(), "job": {"state": "idle"}})
    r = c.post("/api/jobs", json=CAMPAIGN, headers=auth)
    assert r.status_code == 202
    [f] = list(rd.glob("*.json"))
    assert json.loads(f.read_text())["cases"] == ["p0-at03-cross-user-ticket"]
    assert c.post("/api/jobs", json=CAMPAIGN, headers=auth).status_code == 409     # one at a time


@pytest.mark.parametrize("body,code", [
    ({"kind": "shell", "cmd": "id"}, 400),
    ({**CAMPAIGN, "cases": ["../../etc/passwd"]}, 400),
    ({**CAMPAIGN, "cases": ["p0-x; rm -rf /"]}, 400),
    ({**CAMPAIGN, "configs": ["Z"]}, 400),
    ({**CAMPAIGN, "model": "qwen; id"}, 400),
])
def test_job_requests_are_validated(var, tmp_path, monkeypatch, body, code):
    c, auth, rd = _client(var, tmp_path, monkeypatch, status={"updated_at": time.time(), "job": {"state": "idle"}})
    assert c.post("/api/jobs", json=body, headers=auth).status_code == code
    assert not list(rd.glob("*.json"))


def test_jobs_refused_cross_origin_or_without_agent(var, tmp_path, monkeypatch):
    c, auth, _ = _client(var, tmp_path, monkeypatch, status={"updated_at": time.time() - 999, "job": {}})
    assert c.post("/api/jobs", json=CAMPAIGN, headers=auth).status_code == 503       # agent stale
    r = c.post("/api/jobs", json=CAMPAIGN, headers={**auth, "origin": "https://evil.example"})
    assert r.status_code == 403


def _agent():
    spec = importlib.util.spec_from_file_location("lab_agent", AGENT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_lab_agent_builds_commands_only_from_the_allow_list():
    a = _agent()
    cmd = a.validate({"kind": "campaign", "cases": ["p0-at03-cross-user-ticket"], "configs": ["C", "A"],
                      "model": "qwen2.5:3b"}, ["qwen2.5:3b"])
    assert cmd[-4:] == ["A", "C", "--model", "openai-compatible"] and "MODEL_NAME=qwen2.5:3b" in cmd
    assert a.validate({**CAMPAIGN}, [])[-1] == "simulated-injectable"
    assert a.validate({**CAMPAIGN, "cases": ["p0-not-a-case"]}, []) == "unknown scenario"
    assert a.validate({**CAMPAIGN, "model": "qwen2.5:7b"}, ["qwen2.5:3b"]) == "model not available in Ollama"
    assert a.validate({**CAMPAIGN, "configs": ["A", "D"]}, []) == "configurations must be A, B or C"
    assert a.validate({"kind": "isolation"}, [])[0] == "./verify_isolation.sh"
    assert a.validate({"kind": "rm"}, []) == "unknown job"
