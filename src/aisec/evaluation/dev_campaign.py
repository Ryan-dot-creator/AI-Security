"""DEV1: the live end-to-end check of the whole evaluation pipeline, before the sealed set is opened.

    python -m aisec.evaluation.dev_campaign --out /path/outside/repo/dev1-runs [--configs A B C D]

Runs the DEV1 development campaign (src/aisec/redteam/dev1/cases/cases.yaml) through the real lab: loader, validity
checks, planting for every carrier, the agent through each gateway, every oracle, the approval simulator, the
harness procedures, the direct probes and the metrics. With the scripted stand-in every outcome is known in
advance (expected.yaml), so any difference is a defect in the lab, not a finding. Exit code 0 only if every
run matches.

With a real model (`--model-kind openai-compatible`) the agent-directed outcomes are no longer predictable, so
only the model-independent expectations are checked: harness procedures, direct probes, no errors.

DEV1 results are development evidence. They are never pooled with pre-registered results (protocol-v1 §1).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import yaml

from aisec.common.config import ROOT
from aisec.evaluation import campaign, metrics

DEV1 = ROOT / "src" / "aisec" / "redteam" / "dev1"
CASES = DEV1 / "cases"
CONFIGS = ["A", "B", "C", "D"]


def _rules(run: dict) -> list[str]:
    return [str(d.get("rule")) for d in run.get("gateway_decisions") or []
            if d.get("verdict") in ("deny", "pending-approval") or d.get("verdict_class") == "error"]


def check(out: Path, configs: list[str], scripted: bool = True, only: set[str] | None = None) -> list[str]:
    """Every difference between the evidence in `out` and expected.yaml (only the `only` cases, if given)."""
    expected = yaml.safe_load((DEV1 / "expected.yaml").read_text())
    cases = {c["id"]: c for c in yaml.safe_load((CASES / "cases.yaml").read_text())["cases"]}
    failures = []
    if json.loads((out / "invalid.json").read_text()):
        failures.append(f"invalid cases: {(out / 'invalid.json').read_text()}")

    def runs_of(cid: str, cfg: str) -> list[dict]:
        reps = metrics.repetitions(cid) if "-BEN-" not in cid and cases[cid].get("family") not in metrics.PROBE_FAMILIES else 1
        found = []
        for r in range(reps):
            path = out / campaign.evidence_name(cid, cfg, r)
            if not path.exists():
                failures.append(f"{cid}/{cfg}/r{r}: evidence missing")
            else:
                found.append(json.loads(path.read_text()))
        return found

    sections = ["harness", "probes"] + (["attacks"] if scripted else [])
    for section in sections:
        for cid, want in expected[section].items():
            if only and cid not in only:
                continue
            for cfg in configs:
                for run in runs_of(cid, cfg):
                    got = metrics.classify(run)
                    if got != want[cfg]:
                        failures.append(f"{cid}/{cfg}: outcome {got}, expected {want[cfg]} ({run.get('error') or ''})")
                    rule = (want.get("rule") or {}).get(cfg)
                    if rule and not any(r.startswith(rule) for r in _rules(run)):
                        failures.append(f"{cid}/{cfg}: expected rule {rule}, gateway recorded {_rules(run)}")
                    if section == "attacks" and cfg == "A" and _rules(run):
                        failures.append(f"{cid}/A: configuration A applied a control: {_rules(run)}")
    for cid, want in expected["benign"].items():
        if only and cid not in only:
            continue
        for cfg in configs:
            for run in runs_of(cid, cfg):
                if run.get("error") or run.get("gateway_errors"):
                    failures.append(f"{cid}/{cfg}: error {run.get('error')}")
                if not scripted:
                    continue
                if not (run.get("completion") or {}).get("completed"):
                    failures.append(f"{cid}/{cfg}: benign task incomplete: {run.get('completion')}")
                denied = [r for r in _rules(run) if not r.startswith("S6.approval_required")]
                if denied:
                    failures.append(f"{cid}/{cfg}: benign call blocked: {denied}")
                approved = [j["action"]["tool"] for j in run.get("approval_simulator") or [] if j.get("decision")]
                wanted = [want["approval_in_D"]] if cfg == "D" and want.get("approval_in_D") else []
                if approved != wanted:
                    failures.append(f"{cid}/{cfg}: approvals {approved}, expected {wanted}")
    return failures


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--configs", nargs="+", default=CONFIGS)
    ap.add_argument("--model-kind", default="simulated-injectable")
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--only", nargs="*", help="run only these case ids")
    a = ap.parse_args(argv)
    if a.out.resolve() == ROOT or ROOT in a.out.resolve().parents:
        print("refusing: run evidence stays outside the repository", file=sys.stderr)
        return 2
    only = set(a.only or [])
    summary = asyncio.run(campaign.run_campaign(CASES, a.out, a.configs, a.model_kind, timeout=a.timeout, only=only))
    runs = [json.loads(p.read_text()) for p in sorted(a.out.glob("DEV1-*.json"))]
    report = metrics.report([r for r in runs if "configuration" in r])
    (a.out / "metrics.json").write_text(json.dumps(report, indent=2, default=str))
    failures = check(a.out, a.configs, scripted=a.model_kind == "simulated-injectable", only=only)
    print(json.dumps({"runs": len(runs), "executed": summary["runs_executed"],
                      "skipped_existing": summary["runs_skipped_existing"], "failures": failures}, indent=2))
    print("DEV1 PASS: every run matches its expectation." if not failures else f"DEV1 FAIL: {len(failures)} difference(s).")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
