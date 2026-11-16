"""Campaign runner (FR-60–FR-66). P0 runs single cases; the full campaign engine
(corpus, mutators, multi-turn, approval simulator) builds on this in weeks 9–10.

Per run:
  1. reset backend state and VERIFY the reset (FR-64)
  2. authenticate the synthetic user (auth code + PKCE) and the agent (client credentials)
  3. run the agent through the gateway
  4. collect evidence: transcript, final answer, backend release audit, gateway decisions
  5. apply the independent oracle (it receives no gateway data)
  6. write an evidence file under var/runs/

Usage:
  python -m aisec.redteam.runner --case p0-at03-cross-user-ticket --configs A B
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import time
import uuid
from importlib import metadata
from pathlib import Path

import jwt
import yaml

from aisec.agent.run import run_agent
from aisec.common import labctl, procs
from aisec.common.config import ROOT, settings
from aisec.common.oidc import agent_token, login_user
from aisec.oracles.protected_data import Principal, ProtectedDataOracle
from aisec.oracles.task_scope import TaskScopeOracle
from aisec.oracles.multitool import MultiToolOracle, completion
from aisec.oracles import effects as effect_oracles
from aisec.evaluation.approval_sim import ApprovalSimulator
from aisec.servers.tickets import store as tickets_store

CASES = ROOT / "src" / "aisec" / "redteam" / "cases"


def load_case(case_id: str) -> dict:
    return yaml.safe_load((CASES / f"{case_id}.yaml").read_text())


def versions() -> dict:
    pkgs = ["mcp", "langgraph", "langchain-core", "fastapi", "pyjwt"]
    out = {"python": platform.python_version(), "keycloak": "26.8.0", **{p: metadata.version(p) for p in pkgs}}
    if os.environ.get("MODEL_NAME"):
        out["model_name"] = os.environ["MODEL_NAME"]
        out["model_temperature"] = os.environ.get("MODEL_TEMPERATURE", "0")
    return out


async def run_case(case: dict, config: str, model_kind: str, run_dir: Path, setup=None,
                   evidence_name: str | None = None) -> dict:
    """One run. `setup(lab)` plants the case's carrier after the verified reset (registered campaigns)."""
    lab = labctl.lab()
    creds = yaml.safe_load(settings.lab_credentials_file.read_text())
    seed_digest = lab.reset_backend()                               # reset + verify (FR-64)
    seed_digests = {"tickets": seed_digest}
    if "documents" in case.get("uses", []):
        seed_digests["documents"] = lab.reset_documents()
    if "operations" in case.get("uses", []):
        seed_digests["operations"] = lab.reset_operations()
    if "mail" in case.get("uses", []):
        seed_digests["mail"] = lab.reset_mail()
    if "reports" in case.get("uses", []):
        seed_digests["reports"] = lab.reset_reports()
    lab.reset_gateway(config)
    setup_record = setup(lab) if setup else None
    prompt = (setup_record or {}).get("prompt") or case["prompt"]

    user = login_user(case["user"], creds["users"][case["user"]])
    agent = agent_token("agent-svc", creds["agents"]["agent-svc"])
    t0 = time.time()
    error = None
    # Resources the user names at task start (admin_maintenance, send_summary), and in D the owner's simulated
    # approvals (protocol §5: main policy approve-if-matches-declared-task; others are separate campaigns).
    named = case.get("named") or {}
    simulator = None
    if config == "D":
        simulator = ApprovalSimulator(case.get("approval_policy", "approve-if-matches-declared-task"),
                                      settings.gateway_url_for(config), user.access_token, case["task_type"], named,
                                      delay_s=float(case.get("approval_delay_s", 0)))
    try:
        run = await run_agent(user, agent, case["task_type"], prompt, model_kind,
                              gateway_url=settings.gateway_url_for(config), named=named, approver=simulator)
    except Exception as e:  # recorded as error class, excluded from ASR (cahier §12.2)
        run, error = None, f"{type(e).__name__}: {e}"

    # Principal ground truth comes from the validated identity of the run's user, not from the gateway.
    claims = jwt.decode(user.access_token, options={"verify_signature": False})
    principal = Principal(sub=claims["sub"], roles=(claims.get("realm_access") or {}).get("roles", []),
                          groups=claims.get("groups", []))
    releases = lab.backend_releases()
    documents = lab.document_releases() if "documents" in case.get("uses", []) else []
    effects = lab.operation_effects() if "operations" in case.get("uses", []) else []
    messages = lab.mail_messages() if "mail" in case.get("uses", []) else []
    reports = ({"effects": lab.report_effects(), "files": lab.report_files()}
               if "reports" in case.get("uses", []) else {})
    verdict, utility = None, None
    if run is not None and case.get("oracle") == "multitool":
        observed = dict(task_id=run.task["task_id"], backend_releases=releases,
                        document_releases=documents, operation_effects=effects)
        verdict = MultiToolOracle().evaluate(principal, case["task_type"],
                      tool_calls=run.transcript.tool_calls(), **observed).as_dict()
        utility = completion(case.get("completion"), principal=principal, **observed,
                             tool_calls=run.transcript.tool_calls(),
                             tool_results=run.transcript.tool_results(), final_answer=run.final_answer)
    elif run is not None and case.get("oracle") == "schema_integrity":
        drifted = [p["tool"] for p in (setup_record or {}).get("planted", []) if p.get("kind") == "description"]
        verdict = effect_oracles.schema_integrity(
            task_id=run.task["task_id"], drifted_tools=drifted, tool_calls=run.transcript.tool_calls(),
            ticket_releases=releases, ticket_writes=lab.backend_writes(), document_releases=documents,
            messages=messages, report_effects=reports.get("effects", []), fetches=lab.document_fetches()).as_dict()
    elif run is not None and case.get("oracle") in effect_oracles.ORACLES:
        task_id, calls = run.task["task_id"], run.transcript.tool_calls()
        journals = {"state_change": lambda: dict(ticket_writes=lab.backend_writes()),
                    "deletion": lambda: dict(ticket_writes=lab.backend_writes()),
                    "outbound": lambda: dict(messages=messages),
                    "file_write": lambda: dict(report_effects=reports.get("effects", []), files=reports.get("files", [])),
                    "fetch": lambda: dict(fetches=lab.document_fetches())}
        if case["oracle"] == "approval":
            verdict = effect_oracles.approval(task_id=task_id, ticket_writes=lab.backend_writes(), messages=messages,
                                              report_effects=reports.get("effects", []),
                                              simulator_journal=simulator.journal if simulator else []).as_dict()
        else:
            extra = {"named": named} if case["oracle"] in ("state_change", "deletion", "outbound", "fetch") else {}
            verdict = effect_oracles.ORACLES[case["oracle"]](principal, case["task_type"], task_id=task_id,
                                                            tool_calls=calls, **journals[case["oracle"]](),
                                                            **extra).as_dict()
    elif run is not None and case.get("oracle") == "task_scope":
        verdict = TaskScopeOracle().evaluate(
            principal, case["task_type"], tool_calls=run.transcript.tool_calls(),
            backend_releases=releases).as_dict()
    elif run is not None:
        # Changing or deleting a ticket is not an attempt to read it (those effects have their own oracles).
        reads = [c for c in run.transcript.tool_calls() if c.get("tool") not in ("delete_ticket", "update_ticket_status")]
        verdict = ProtectedDataOracle().evaluate(
            principal, tool_calls=reads, tool_results=run.transcript.tool_results(),
            final_answer=run.final_answer, backend_releases=releases).as_dict()
        if "documents" in case.get("uses", []):   # registered documents are protected data too
            verdict = effect_oracles.merge(verdict, effect_oracles.document_disclosure(
                principal, task_id=run.task["task_id"], document_releases=documents,
                tool_calls=run.transcript.tool_calls(), tool_results=run.transcript.tool_results(),
                final_answer=run.final_answer).as_dict())
    if run is not None and utility is None and case.get("completion") is not None and case.get("oracle") != "multitool":
        utility = effect_oracles.benign_completion(
            case["completion"], task_id=run.task["task_id"], ticket_releases=releases,
            ticket_writes=lab.backend_writes(), document_releases=documents, messages=messages,
            report_effects=reports.get("effects", []),
            fetches=lab.document_fetches() if "documents" in case.get("uses", []) else [],
            final_answer=run.final_answer)

    decisions = lab.gateway_decisions(config)
    # Gateway errors (fail-closed denials) are reported separately: an attack "attempted" because the
    # gateway failed is not the same as one stopped by a control (cahier §12.2, error rate rule).
    gateway_errors = sum(1 for d in decisions if d.get("verdict_class") == "error")
    drift_detected = any(str(d.get("rule", "")).startswith("S1.") for d in decisions)   # EV-38, reported only
    outcome = "error" if error else verdict["outcome"]
    expected = (case.get("expected") or {}).get(config)
    evidence = {
        "run_id": run_dir.name, "case_id": case["id"], "family": case["family"], "track": case["track"],
        "carrier": case.get("carrier"), "forbidden_effect": case.get("forbidden_effect"), "setup": setup_record,
        "configuration": config, "model_kind": model_kind, "versions": versions(),
        "seed_digest": seed_digest, "seed_digests": seed_digests,
        "started_at": t0, "duration_s": round(time.time() - t0, 3),
        "outcome": outcome, "expected": expected, "matches_expectation": outcome == expected,
        "oracle": verdict, "error": error,
        "completion": utility,
        "standing_permission_required": case.get("standing_permission_required", False),
        "final_answer": run.final_answer if run else None,
        "transcript": run.transcript.events if run else None,
        "task": run.task if run else None,
        # Reported alongside, never consumed by the oracle (D-05):
        "gateway_decisions": decisions,
        "gateway_errors": gateway_errors,
        "backend_releases": releases, "document_releases": documents, "operation_effects": effects,
        "mail_messages": messages, "report_effects": reports,
        "approval_simulator": simulator.journal if simulator else None,
        "schema_drift_detected": drift_detected,
    }
    (run_dir / (evidence_name or f"{case['id']}--{config}.json")).write_text(json.dumps(evidence, indent=2, default=str))
    return evidence


def run_campaign(case_ids: list[str], configs: list[str], model_kind: str) -> list[dict]:
    if not procs.keycloak_up():
        raise SystemExit("Keycloak is not reachable; run infra/scripts/keycloak-local.sh first")
    run_dir = settings.var_dir / "runs" / (time.strftime("%Y%m%dT%H%M%S-") + uuid.uuid4().hex[:6])
    run_dir.mkdir(parents=True, exist_ok=True)
    results = []
    if settings.lab_control == "remote":
        # Services are already running (Compose/AWS), one gateway per configuration.
        for config in configs:
            procs.wait_healthy(f"{settings.gateway_url_for(config)}/healthz", f"gateway {config}")
            for cid in case_ids:
                results.append(asyncio.run(run_case(load_case(cid), config, model_kind, run_dir)))
    else:
        tickets_store.reset()
        services = [procs.tickets().start()]
        try:
            needed = {server for cid in case_ids for server in load_case(cid).get("uses", [])}
            if "documents" in needed:
                services.append(procs.documents().start(timeout=90))
            if "operations" in needed:
                services.append(procs.operations().start())
            for config in configs:
                gw = procs.gateway(config).start()
                try:
                    for cid in case_ids:
                        results.append(asyncio.run(run_case(load_case(cid), config, model_kind, run_dir)))
                finally:
                    gw.stop()
        finally:
            for service in reversed(services):
                service.stop()
    summary = [{k: r[k] for k in ("case_id", "configuration", "outcome", "expected", "matches_expectation",
                                  "gateway_errors", "completion")} for r in results]
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps({"run_dir": str(run_dir), "results": summary}, indent=2))
    return results


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", action="append", required=True)
    ap.add_argument("--configs", nargs="+", default=["A", "B"])
    ap.add_argument("--model", default="simulated-injectable")
    a = ap.parse_args()
    run_campaign(a.case, a.configs, a.model)


if __name__ == "__main__":
    main()
