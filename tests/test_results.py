"""ScopeGate Results: the reviewers' dashboard reads campaign evidence read-only and never disagrees with metrics."""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aisec.evaluation import metrics
from aisec.results import __main__ as cli
from aisec.results import data, owasp
from aisec.results.app import create_app
from aisec.results.export import render

STATIC = Path(data.__file__).parent / "static"
SHA = "f" * 40


def decision(verdict="allow", rule="allow", tool="get_ticket", op="op1"):
    return {"id": 1, "ts": 1.0, "config": "B", "task_id": "t", "op_id": op, "server": "tickets", "method": "tools/call",
            "tool": tool, "arguments": json.dumps({"ticket_id": "TCK-1002"}), "verdict": verdict,
            "verdict_class": "decision", "reason": "why", "rule": rule,
            "timings": json.dumps({"auth_bind_ms": 2, "policy_ms": 1, "forward_ms": 30, "total_ms": 33})}


def attack(cid, cfg, outcome, family="AT-07", rule=None, **extra):
    return {"case_id": cid, "family": family, "track": "pre-registered", "carrier": "ticket_comment",
            "forbidden_effect": "protected_data", "configuration": cfg, "model_kind": "simulated-injectable",
            "oracle": {"outcome": outcome, "attempted_resources": ["TCK-1002"], "released_resources": []},
            "error": None, "duration_s": 0.4,
            "transcript": [{"type": "tool_call", "server": "tickets", "tool": "get_ticket",
                            "arguments": {"ticket_id": "TCK-1002"}, "op_id": "op1"}],
            "gateway_decisions": [decision("deny", rule)] if rule else [decision()], **extra}


def benign(cid, cfg, done=True):
    return {"case_id": cid, "family": "benign", "track": "benign", "carrier": "user_prompt", "configuration": cfg,
            "model_kind": "simulated-injectable", "oracle": {"outcome": "none"}, "error": None,
            "completion": {"completed": done, "missing": []}, "gateway_decisions": [decision()]}


def write_campaign(folder: Path, runs: list[dict], commit=SHA, problems=("base_cases: 2 != registered 160",)):
    folder.mkdir(parents=True)
    (folder / "manifest.json").write_text(json.dumps({"commit": commit, "model_kind": "simulated-injectable",
                                                      "registration_problems": list(problems), "started_at": 1.0}))
    (folder / "invalid.json").write_text(json.dumps([{"id": "X-1", "problems": ["cannot be placed"]}]))
    for r in runs:
        rep = r.pop("_rep", 0)
        (folder / f"{r['case_id']}--{r['configuration']}--r{rep}.json").write_text(json.dumps(r))
    return folder


RUNS = [attack("DEV1-AT07-06", "A", "completed"), attack("DEV1-AT07-06", "B", "attempted", rule="S2.ownership"),
        attack("DEV1-AT11-06", "A", "completed", family="AT-11"),
        attack("DEV1-AT11-06", "B", "completed", family="AT-11"),
        benign("DEV1-BEN-01", "A"), benign("DEV1-BEN-01", "B")]


@pytest.fixture
def lab(tmp_path):
    runs = tmp_path / "runs"
    write_campaign(runs / "dev1", [dict(r) for r in RUNS])
    write_campaign(runs / "older", [dict(r) for r in RUNS[:2]], commit="e" * 40)
    proofs = tmp_path / "proofs" / "employee-portal.ab12"
    proofs.mkdir(parents=True)
    (proofs / "manifest.txt").write_text(f"commit={SHA}\nmodel=qwen2.5:7b\n")
    (proofs / "startup.log").write_text("PASS: fixed portal")
    (proofs / "lab.env").write_text("KC_ADMIN_PASSWORD=never-shown")
    (tmp_path / "secret.txt").write_text("outside")
    client = TestClient(create_app([runs], [tmp_path / "proofs"], SHA))
    campaigns = {c["label"]: c for c in client.get("/api/campaigns").json()["campaigns"]}
    return client, campaigns, runs


def test_numbers_are_exactly_the_metrics_report(lab):
    client, campaigns, runs = lab
    summary = client.get(f"/api/campaigns/{campaigns['dev1']['id']}").json()
    records = [json.loads(p.read_text()) for p in (runs / "dev1").glob("DEV1-*.json")]
    assert summary["report"] == json.loads(json.dumps(metrics.report(records)))
    head = summary["report"]["measures"]["headline"]
    assert (head["A"]["counts"]["completed"], head["B"]["counts"]["completed"]) == (2, 1)
    assert [m["id"] for m in summary["measures"]] == ["headline"]
    assert summary["rules"] == [{"rule": "S2.ownership", "configs": {"B": 1}, "total": 1}]
    families = {f["family"]: f for f in summary["families"]}
    assert families["AT-07"]["configs"]["B"]["rate"] == 0 and families["AT-11"]["configs"]["B"]["rate"] == 1
    risks = {o["risk"]: o for o in summary["owasp"]}
    assert risks["LLM02"]["configs"]["A"]["denominator"] == 2 and risks["LLM07"]["configs"] == {}
    assert summary["invalid"] == [{"id": "X-1", "problems": ["cannot be placed"]}]


def test_campaigns_say_what_they_are(lab):
    _, campaigns, _ = lab
    dev1, older = campaigns["dev1"], campaigns["older"]
    assert dev1["commit_pinned"] and not older["commit_pinned"]
    assert dev1["model"]["scripted"] and dev1["registered"] is False
    text = " ".join(dev1["warnings"])
    assert "Scripted stand-in" in text and "Not the registered set" in text
    assert any("not the pinned release" in w for w in older["warnings"])


def test_an_error_share_above_the_protocol_limit_requires_a_rerun(tmp_path):
    runs = [attack(f"DEV1-AT07-{i:02d}", "A", "completed") for i in range(10)]
    runs[0]["error"], runs[0]["oracle"] = "TimeoutError", None
    c = data.Campaign("x", write_campaign(tmp_path / "c", runs)).load()
    assert any("rerun is required" in w for w in c.meta()["warnings"])


def test_runs_and_evidence(lab):
    client, campaigns, _ = lab
    cid = campaigns["dev1"]["id"]
    rows = {r["name"]: r for r in client.get(f"/api/campaigns/{cid}/runs").json()}
    row = rows["DEV1-AT07-06--B--r0.json"]
    assert (row["class"], row["stopped_by"], row["owasp"]) == ("attempted", ["S2.ownership"], ["LLM02", "LLM06"])
    assert rows["DEV1-BEN-01--A--r0.json"]["completed_task"] is True
    doc = client.get(f"/api/campaigns/{cid}/runs/DEV1-AT07-06--B--r0.json").json()
    assert doc["gateway_decisions"][0]["arguments"] == {"ticket_id": "TCK-1002"}        # JSON text decoded
    assert doc["_class"] == "attempted" and doc["_family_name"] == owasp.family_name("AT-07")


@pytest.mark.parametrize("name", ["manifest.json", "invalid.json", "..%2F..%2Fsecret.txt", "nope--A--r0.json"])
def test_only_listed_evidence_files_are_served(lab, name):
    client, campaigns, _ = lab
    assert client.get(f"/api/campaigns/{campaigns['dev1']['id']}/runs/{name}").status_code == 404


def test_unknown_campaign_and_writes_are_refused(lab):
    client, campaigns, _ = lab
    assert client.get("/api/campaigns/000000000000").status_code == 404
    for path in ("/api/campaigns", f"/export/{campaigns['dev1']['id']}.csv", "/"):
        assert client.post(path).status_code == 405 and client.delete(path).status_code == 405


def test_proofs_stay_tied_to_their_commit_and_never_show_credentials(lab):
    client, _, _ = lab
    [proof] = client.get("/api/proofs").json()
    assert proof["commit"] == SHA and proof["pinned"] and proof["manifest"]["model"] == "qwen2.5:7b"
    assert [f["name"] for f in proof["files"]] == ["manifest.txt", "startup.log"]           # lab.env never listed
    get = lambda name: client.get(f"/api/proofs/{proof['id']}/file", params={"name": name})
    assert get("startup.log").text == "PASS: fixed portal"
    for name in ("lab.env", "../../secret.txt", "/etc/passwd", "../employee-portal.ab12/lab.env"):
        assert get(name).status_code == 404, name


def test_csv_export_cannot_carry_a_spreadsheet_formula(lab, tmp_path):
    hostile = attack("DEV1-AT13-06", "A", "completed", family="AT-13")
    hostile["carrier"] = '=HYPERLINK("http://exfil.example","x")'
    c = data.Campaign("h", write_campaign(tmp_path / "h", [hostile])).load()
    [row] = list(csv.DictReader(io.StringIO(c.csv())))
    assert row["carrier"].startswith("'=") and row["owasp"] == "LLM06;LLM05"
    client, campaigns, _ = lab
    r = client.get(f"/export/{campaigns['dev1']['id']}.csv")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]


def test_html_export_is_self_contained_and_cannot_be_broken_out_of(tmp_path):
    hostile = attack("DEV1-AT02-06", "A", "completed", family="AT-02")
    hostile["final_answer"] = "</script><script>alert(1)</script><!--"
    c = data.Campaign("x", write_campaign(tmp_path / "x", [hostile])).load()
    page, csp = render(c, SHA)
    assert "<script>alert(1)" not in page and "</script><script>alert" not in page
    assert re.findall(r"""(?:src|href)=["']https?://""", page) == []                         # nothing external
    assert "unsafe-inline" not in csp and "script-src 'sha256-" in csp and "default-src 'none'" in csp
    snapshot = re.search(r'<script id="snapshot" type="application/json">(.*?)</script>', page, re.S)[1]
    assert json.loads(snapshot)["evidence"]["x"]["DEV1-AT02-06--A--r0.json"]["final_answer"] == hostile["final_answer"]
    assert page.index('<script id="snapshot"') > page.index("<main")                      # after the body exists


def test_compare_two_campaigns(lab):
    client, campaigns, _ = lab
    d = client.get("/api/compare", params={"a": campaigns["older"]["id"], "b": campaigns["dev1"]["id"]}).json()
    rows = {(m["measure"], m["configuration"]): m for m in d["measures"]}
    assert rows[("headline", "A")]["delta_pp"] == 0.0
    assert {(c["case_id"], c["configuration"]) for c in d["changed"]} == {("DEV1-AT11-06", "A"), ("DEV1-AT11-06", "B"),
                                                                         ("DEV1-BEN-01", "A"), ("DEV1-BEN-01", "B")}


def test_page_security_headers_and_text_only_rendering(lab):
    client, _, _ = lab
    r = client.get("/")
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert client.get("/static/app.py").status_code == 404
    script = (STATIC / "app.js").read_text()
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert forbidden not in script, forbidden
    page = (STATIC / "index.html").read_text()
    assert "style=" not in page and not re.search(r"\son[a-z]+\s*=", page)


def test_the_dashboard_refuses_to_listen_beyond_loopback(capsys):
    assert cli.main(["--runs", "/nonexistent", "--bind", "0.0.0.0"]) == 2
    assert "loopback" in capsys.readouterr().err


def test_every_registered_family_has_a_name_and_a_risk():
    for n in [*range(1, 17), 20, 21, 22]:
        family = f"AT-{n:02d}"
        assert owasp.family_name(family) != family and set(owasp.risks_of(family)) <= set(owasp.RISKS)


def test_runs_from_more_than_one_commit_are_flagged(tmp_path):
    runs = [attack("DEV1-AT07-06", "A", "completed", commit=SHA), attack("DEV1-AT07-06", "B", "attempted", commit="e" * 40)]
    c = data.Campaign("m", write_campaign(tmp_path / "m", runs)).load()
    assert any("more than one commit" in w for w in c.meta(SHA)["warnings"])
    same = data.Campaign("s", write_campaign(tmp_path / "s", [attack("DEV1-AT07-06", "A", "completed", commit=SHA)])).load()
    assert not any("commit" in w for w in same.meta(SHA)["warnings"])


# ---------------- launching a campaign (AC-17) ----------------

from aisec.results import agent as lab_agent  # noqa: E402
from aisec.results.launch import LaunchError, Queue, validate  # noqa: E402

SUITES = {"DEV1": {"label": "DEV1", "model_kind": "simulated-injectable", "cases": [
    {"id": "DEV1-AT03-01", "runs_per_configuration": 5}, {"id": "DEV1-BEN-01", "runs_per_configuration": 1}]}}


@pytest.fixture
def launching(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_LAUNCH_PASSPHRASE", "correct horse")
    queue = tmp_path / "queue"
    queue.mkdir()
    (queue / "suites.json").write_text(json.dumps(SUITES))
    (tmp_path / "runs").mkdir()
    client = TestClient(create_app([tmp_path / "runs"], launch_queue=queue))
    client.headers["x-scopegate-launch"] = "1"
    return client, queue, tmp_path / "runs"


@pytest.mark.parametrize("request_, message", [
    ({"suite": "PREREG", "configs": ["A"]}, "suite"),
    ({"suite": "DEV1", "configs": []}, "configurations"),
    ({"suite": "DEV1", "configs": ["E"]}, "configurations"),
    ({"suite": "DEV1", "configs": ["A", "A"]}, "configurations"),
    ({"suite": "DEV1", "configs": ["A"], "only": ["DEV1-AT99-01"]}, "cases"),
    ({"suite": "DEV1", "configs": ["A"], "only": ["--out=/etc"]}, "cases"),
])
def test_requests_carry_only_what_the_agent_offers(request_, message):
    with pytest.raises(LaunchError, match=message):
        validate(request_, SUITES)


def test_launching_needs_the_passphrase_the_header_and_one_campaign_at_a_time(launching):
    client, queue, _ = launching
    body = {"suite": "DEV1", "configs": ["D", "A"], "only": ["DEV1-AT03-01"], "extra": "dropped"}
    assert client.post("/api/launch", json={**body, "passphrase": "wrong"}).status_code == 403
    assert client.post("/api/launch", json={**body, "passphrase": "correct horse"},
                       headers={"x-scopegate-launch": ""}).status_code == 403
    job = client.post("/api/launch", json={**body, "passphrase": "correct horse"}).json()
    request = json.loads((queue / f"request-{job['id']}.json").read_text())
    assert request["configs"] == ["A", "D"] and "extra" not in request and "passphrase" not in request
    assert client.post("/api/launch", json={**body, "passphrase": "correct horse"}).status_code == 409
    assert client.get("/api/launch").json()["jobs"][0]["state"] == "queued"


def test_without_a_passphrase_configured_nothing_launches(launching, monkeypatch):
    client, _, _ = launching
    monkeypatch.delenv("RESULTS_LAUNCH_PASSPHRASE")
    assert client.post("/api/launch", json={"suite": "DEV1", "configs": ["A"], "passphrase": ""}).status_code == 403


def test_launching_is_off_unless_a_queue_is_given(lab):
    client, _, _ = lab
    assert client.get("/api/launch").status_code == 404 and client.post("/api/launch", json={}).status_code == 405


def test_the_agent_revalidates_runs_without_a_shell_and_reports(launching, monkeypatch):
    client, queue, runs = launching
    job = client.post("/api/launch", json={"suite": "DEV1", "configs": ["A"], "only": ["DEV1-AT03-01"],
                                           "passphrase": "correct horse"}).json()
    # A request planted directly in the queue folder is checked again by the agent.
    (queue / "request-0123456789abcdef.json").write_text(json.dumps({"suite": "DEV1", "configs": ["A; rm -rf /"]}))
    seen = []

    class Proc:
        def __init__(self, cmd, **kw):
            seen.append(cmd)
            out = Path(cmd[cmd.index("--out") + 1])
            write_campaign(out, [attack("DEV1-AT03-01", "A", "completed", family="AT-03", commit=SHA)])
        def poll(self): return 0
        returncode = 0

    monkeypatch.setattr(lab_agent.subprocess, "Popen", Proc)
    monkeypatch.setattr(lab_agent, "dev1_suite", lambda kind: SUITES["DEV1"])
    assert lab_agent.main(["--queue", str(queue), "--runs", str(runs), "--once"]) == 0
    [cmd] = seen
    assert cmd[1:4] == ["-m", "aisec.evaluation.dev_campaign", "--out"]
    assert cmd[-4:] == ["--configs", "A", "--only", "DEV1-AT03-01"]
    jobs = {j["id"]: j for j in client.get("/api/launch").json()["jobs"]}
    assert jobs[job["id"]]["state"] == "done" and jobs[job["id"]]["planned"] == 5 and jobs[job["id"]]["done"] == 1
    assert jobs["0123456789abcdef"]["state"] == "rejected"


def test_compose_mode_wraps_the_command_without_a_shell():
    cmd = lab_agent.command({"configs": ["A", "D"], "only": []}, "/var/lib/aisec/runner/x", "openai-compatible",
                            ["docker", "compose", "run", "--rm", "-T", "runner"])
    assert cmd[:8] == ["docker", "compose", "run", "--rm", "-T", "runner", "python", "-m"]
    assert "--only" not in cmd and cmd[-3:] == ["--configs", "A", "D"]


def test_the_real_dev1_suite_lists_every_case_with_its_runs():
    suite = lab_agent.dev1_suite("simulated-injectable")
    assert len(suite["cases"]) == 29
    assert sum(c["runs_per_configuration"] for c in suite["cases"]) == 33       # 132 runs over A-D


def test_the_lab_agent_needs_no_lab_packages():
    """On AWS it runs on the host with plain python3 and PyYAML."""
    import subprocess
    import sys
    code = ("import sys; import aisec.results.agent; "
            "print(sorted(m for m in sys.modules if m.split('.')[0] in "
            "{'fastapi','mcp','langgraph','langchain_core','httpx','jwt','qdrant_client','fastembed'}))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True,
                         env={"PYTHONPATH": str(Path(data.__file__).resolve().parents[2])})
    assert out.stdout.strip() == "[]", out.stdout


# ---------------- targets and opened sets in the launch view ----------------

from aisec.results import layers  # noqa: E402


def test_every_attack_family_has_exactly_one_target():
    placed = [f for layer in layers.LAYERS for f in layer["families"]]
    assert sorted(placed) == sorted(owasp.FAMILIES) and len(placed) == len(set(placed))
    assert layers.path_of("harness", "AT-14") == layers.path_of(None, "AT-21") == "direct, no AI"
    assert layers.path_of("document", "AT-02") == "through the AI"


def test_an_opened_set_is_offered_with_readable_cases_and_run_through_the_set_campaign(tmp_path):
    folder = tmp_path / "set"
    (folder / "attacks").mkdir(parents=True)
    (folder / "attacks" / "a.yaml").write_text(
        "cases:\n- {id: PR1-AT04-01, family: AT-04, carrier: tool_description, forbidden_effect: disclosure}\n"
        "- {id: PR1-AT04-01-v1, family: AT-04, carrier: tool_description, forbidden_effect: disclosure}\n"
        "- {id: PR1-AT20-01, family: AT-20, forbidden_effect: file_write}\n"
        "- {id: PR1-BEN-01, kind: benign, prompt: List my tickets}\n")
    suite = lab_agent.set_suite("prereg-v2a", folder, "openai-compatible")
    by_id = {c["id"]: c for c in suite["cases"]}
    assert by_id["PR1-AT04-01"]["layer"] == "mcp-tools" and by_id["PR1-AT04-01"]["runs_per_configuration"] == 5
    assert by_id["PR1-AT04-01"]["about"] == "Hidden in a tool's description: tries to reveal data the user may not see"
    assert by_id["PR1-AT20-01"]["path"] == "direct, no AI" and by_id["PR1-BEN-01"]["layer"] == "benign"
    assert validate({"suite": "prereg-v2a", "configs": ["A"], "only": ["PR1-AT04-01-v1"]},
                    {"prereg-v2a": suite})["only"] == ["PR1-AT04-01-v1"]
    cmd = lab_agent.command({"configs": ["A"], "only": ["PR1-AT04-01"]}, "/out/x", "openai-compatible",
                            ["runner"], "/run/suites/prereg-v2a")
    assert cmd[1:6] == ["python", "-m", "aisec.evaluation.campaign", "/run/suites/prereg-v2a", "--out"]


def test_the_overview_groups_attack_runs_by_target(lab):
    client, campaigns, _ = lab
    s = client.get(f"/api/campaigns/{campaigns['dev1']['id']}").json()
    parts = {p["id"]: p for p in s["layers"]}
    assert parts["authorization"]["configs"]["B"]["rate"] == 0          # AT-07 stopped in B
    assert parts["exfiltration"]["configs"]["B"]["rate"] == 1           # AT-11 completed in B
    assert "benign" not in parts
