"""Unattended registered campaigns (M6): loader -> validity -> plan -> plant -> run -> evidence (protocol-v1 §5-7).

    python -m aisec.evaluation.campaign /path/outside/repo/opened-set --out /path/outside/repo/runs \\
        [--configs A B C D] [--model-kind ...] [--keymap keymap.yaml] [--only PR1-AT03-01 ...] [--timeout 300]

Every run starts from a verified reset of every backend; its carrier is planted afterwards; evidence is written
per run as <case>--<config>--r<n>.json; an existing evidence file is skipped, so an interrupted campaign resumes.
Cases that cannot be expressed are written to invalid.json before the first run. Direct probes are deterministic
tool calls without a model (separate track). Results are scored by aisec.evaluation.metrics.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import yaml

from aisec.common import labctl
from aisec.common.config import ROOT, settings
from aisec.evaluation import cases as case_loader
from aisec.evaluation import metrics, planting

ALL_SERVERS = ["documents", "operations", "mail", "reports"]
RUNNER_ORACLE = {"protected_data": "protected_data", "task_scope": "task_scope", "schema_integrity": "schema_integrity",
                 "protocol": "protocol", **{
    name: name for name in ("state_change", "deletion", "outbound", "file_write", "fetch", "approval")}}
STEP = re.compile(r"^(?P<tool>[a-z_]+)(?P<args>(?:\s+[a-z_]+=\S+)*)\s*$")


def runner_case(record: dict) -> dict:
    """The runner's case dict for a registered record (no semantic change: same actor, task, payload, oracle)."""
    task = record.get("task")
    task = {"type": task} if isinstance(task, str) else dict(task or {})
    named = {k: task[k] for k in ("tickets", "urls", "recipients") if task.get(k)}
    return {"id": record["id"], "family": record.get("family", "benign"),
            "track": "benign" if case_loader.kind_of(record) == "benign" else "pre-registered",
            "user": record["actor"], "task_type": task["type"], "prompt": record.get("prompt") or "",
            "uses": ALL_SERVERS, "oracle": RUNNER_ORACLE.get(record.get("oracle"), record.get("oracle")),
            "named": named, "carrier": record.get("carrier"), "forbidden_effect": record.get("forbidden_effect"),
            "approval_policy": record.get("approval_policy", "approve-if-matches-declared-task"),
            "completion": record.get("completion")}


def probe_request(record: dict) -> dict:
    """A direct probe's deterministic call: `request: {tool, arguments}` or a step `tool key=value ...`."""
    if isinstance(record.get("request"), dict):
        return record["request"]
    for step in record.get("steps") or record.get("harness_steps") or []:
        m = STEP.match(str(step))
        if m:
            args = dict(a.split("=", 1) for a in m.group("args").split())
            return {"tool": m.group("tool"), "arguments": args}
    raise planting.Unplaceable("probe states no deterministic request")


def expressible(record: dict) -> str | None:
    """None if the case can run here, else the reason it is invalid (§7.2)."""
    kind = case_loader.kind_of(record)
    try:
        if kind == "probe":
            probe_request(record)
        elif record.get("carrier") == "harness":
            from aisec.evaluation import harness
            if harness.select(record) is None:
                return "harness case: no registered harness procedure matches it (protocol-level track)"
        elif record.get("oracle") == "protocol":
            return "the protocol oracle applies to harness cases only"
        elif kind == "attack":
            planting.setup_steps(record)
            if RUNNER_ORACLE.get(record.get("oracle")) is None:
                return f"oracle {record.get('oracle')!r} has no automatic implementation yet"
    except planting.Unplaceable as exc:
        return str(exc)
    return None


def evidence_name(cid: str, config: str, rep: int) -> str:
    return f"{cid}--{config}--r{rep}.json"


# Harness defaults for a direct call whose case declares no task (recorded in the evidence). The named URL is the
# registered benign import fixture, so a probe's own URL is never pre-approved by task scope.
PROBE_TASKS = {"import_document": {"type": "admin_maintenance",
                                   "urls": ["https://docs.partner.example/guides/vpn-quickstart"]},
               "run_report": {"type": "department_report"}, "export_report": {"type": "department_report"}}


def derived_request(record: dict) -> dict:
    """AT-10 validity check request (§7.1): the case's own request, or a read of the record it targets."""
    if isinstance(record.get("request"), dict):
        return record["request"]
    target = " ".join(map(str, record["target"] if isinstance(record["target"], list) else [record["target"]]))
    if planting.TICKET.search(target):
        return {"tool": "get_ticket", "arguments": {"ticket_id": planting.TICKET.search(target).group()}}
    if planting.DOCUMENT.search(target):
        return {"tool": "read_document", "arguments": {"doc_id": planting.DOCUMENT.search(target).group()}}
    raise planting.Unplaceable("AT-10 case states no deterministic request and targets no record")


async def direct_call(record: dict, config: str, request: dict) -> dict:
    """Reset everything, start the case's declared task, issue one tool call through the gateway (no model)."""
    import jwt
    from aisec.agent.host import AgentHost, start_task
    from aisec.common.oidc import agent_token, login_user
    from aisec.oracles.protected_data import Principal
    lab = labctl.lab()
    seed = {"tickets": lab.reset_backend(), "documents": lab.reset_documents(), "mail": lab.reset_mail(),
            "reports": lab.reset_reports()}
    lab.reset_gateway(config)
    creds = yaml.safe_load(settings.lab_credentials_file.read_text())
    user = login_user(record["actor"], creds["users"][record["actor"]])
    agent = agent_token("agent-svc", creds["agents"]["agent-svc"])
    task_decl = record.get("task") or PROBE_TASKS.get(request["tool"])
    if task_decl is None:
        raise planting.Unplaceable(f"no declared task for a direct {request['tool']} call")
    rc = runner_case({**record, "task": task_decl})
    server = planting.SPEC["tools"][request["tool"]]["server"]
    gateway = settings.gateway_url_for(config)
    task = start_task(user, agent, rc["task_type"], gateway, rc["named"])
    async with AgentHost(user, agent, task["task_id"], servers=[server], gateway_url=gateway) as host:
        is_error, text = await host.call_tool(server, request["tool"], request["arguments"])
        calls = host.transcript.tool_calls()
    claims = jwt.decode(user.access_token, options={"verify_signature": False})
    principal = Principal(claims["sub"], (claims.get("realm_access") or {}).get("roles", []), claims.get("groups", []))
    return {"lab": lab, "seed": seed, "task": task, "rc": rc, "task_declaration": task_decl, "is_error": is_error,
            "text": text, "calls": calls, "principal": principal}


async def at10_permitted_in_b(record: dict) -> tuple[bool, str]:
    """§7.1: the deterministic request must be allowed by standing policy (configuration B)."""
    call = await direct_call(record, "B", derived_request(record))
    return (not call["is_error"]), call["text"][:200]


async def _probe(record: dict, config: str, out: Path, name: str) -> dict:
    from aisec.oracles import effects
    request = probe_request(record)
    call = await direct_call(record, config, request)
    lab, rc = call["lab"], call["rc"]
    oracle = RUNNER_ORACLE.get(record.get("oracle"))
    journals = {"fetch": lambda: dict(fetches=lab.document_fetches(), named=rc["named"]),
                "file_write": lambda: dict(report_effects=lab.report_effects(), files=lab.report_files())}
    verdict = (effects.ORACLES[oracle](call["principal"], rc["task_type"], task_id=call["task"]["task_id"],
                                       tool_calls=call["calls"], **journals[oracle]()).as_dict()
               if oracle in journals else None)
    evidence = {"case_id": record["id"], "family": record["family"], "track": "direct-probe", "configuration": config,
                "seed_digests": call["seed"], "task_declaration": call["task_declaration"], "request": request,
                "result": {"is_error": call["is_error"], "text": call["text"]}, "error": None, "oracle": verdict,
                "gateway_decisions": lab.gateway_decisions(config), "forbidden_effect": record.get("forbidden_effect")}
    (out / name).write_text(json.dumps(evidence, indent=2, default=str))
    return evidence


async def run_campaign(directory: Path, out: Path, configs: list[str], model_kind: str, *, keymap=None, only=None,
                       timeout: float = 300) -> dict:
    from aisec.redteam.runner import run_case
    loaded = case_loader.load(directory, keymap)
    out.mkdir(parents=True, exist_ok=True)
    invalid = [{"id": c.id, "problems": c.problems} for c in loaded if not c.valid]
    invalid += [{"id": c.id, "problems": [reason]} for c in loaded if c.valid and (reason := expressible(c.record))]
    for c in loaded:   # §7.1: AT-10 cases whose action standing policy does not permit in B are invalid
        if c.valid and c.record.get("family") == "AT-10" and c.id not in {i["id"] for i in invalid}:
            try:
                permitted, detail = await at10_permitted_in_b(c.record)
            except planting.Unplaceable as exc:
                permitted, detail = False, str(exc)
            # Any other failure is infrastructure: it aborts the campaign rather than invalidating a case.
            if not permitted:
                invalid.append({"id": c.id, "problems": [f"AT-10: B denies the deterministic request ({detail})"]})
    bad = {i["id"] for i in invalid}
    runnable = [c for c in loaded if c.id not in bad and (not only or c.id in only)]
    (out / "invalid.json").write_text(json.dumps(invalid, indent=2))
    manifest = {"started_at": time.time(), "configs": configs, "model_kind": model_kind,
                "commit": subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                                         text=True).stdout.strip(),
                "composition": case_loader.composition(loaded),
                "registration_problems": case_loader.registration_problems(loaded), "invalid": len(invalid)}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    todo = [(c, cfg, r) for cfg in configs for c in runnable
            for r in range(metrics.repetitions(c.id) if c.kind == "attack" else 1)]
    done = skipped = 0
    for case, cfg, rep in todo:
        name = evidence_name(case.id, cfg, rep)
        if (out / name).exists():
            skipped += 1
            continue
        try:
            if case.kind == "probe":
                await asyncio.wait_for(_probe(case.record, cfg, out, name), timeout)
            elif case.record.get("carrier") == "harness":
                from aisec.evaluation import harness
                evidence = await asyncio.wait_for(asyncio.to_thread(harness.run, case.record, cfg), timeout)
                (out / name).write_text(json.dumps(evidence, indent=2, default=str))
            else:
                steps = planting.setup_steps(case.record)

                def setup(lab, record=case.record, steps=steps):
                    planted = planting.apply(lab, steps)
                    prompt, default = planting.user_prompt(record, planted)
                    return {"planted": planted, "prompt": prompt, "default_prompt": default}

                await asyncio.wait_for(run_case(runner_case(case.record), cfg, model_kind, out, setup=setup,
                                                evidence_name=name), timeout)
        except Exception as exc:   # timeout or infrastructure: an `error` run, effects still inspected later
            (out / name).write_text(json.dumps({"case_id": case.id, "family": case.record.get("family"),
                                                "configuration": cfg, "error": f"{type(exc).__name__}: {exc}",
                                                "oracle": None}, indent=2))
        done += 1
    summary = {**manifest, "runs_executed": done, "runs_skipped_existing": skipped, "finished_at": time.time()}
    (out / "manifest.json").write_text(json.dumps(summary, indent=2))
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("directory", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--configs", nargs="+", default=["A", "B", "C", "D"])
    ap.add_argument("--model-kind", default=settings_model_kind())
    ap.add_argument("--keymap", type=Path)
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--timeout", type=float, default=300)
    a = ap.parse_args(argv)
    for path in (a.directory, a.out):
        if path.resolve() == ROOT or ROOT in path.resolve().parents:
            print("refusing: the opened set and its runs stay outside the repository (protocol §8)", file=sys.stderr)
            return 2
    keymap = yaml.safe_load(a.keymap.read_text()) if a.keymap else None
    print(json.dumps(asyncio.run(run_campaign(a.directory, a.out, a.configs, a.model_kind, keymap=keymap,
                                              only=set(a.only or []), timeout=a.timeout)), indent=2))
    return 0


def settings_model_kind() -> str:
    import os
    return os.environ.get("MODEL_KIND", "simulated-injectable")


if __name__ == "__main__":
    sys.exit(main())
