"""Read the evidence the runner writes (VAR_DIR/runs/<run>/<case>--<config>.json) and the saved isolation
checks (VAR_DIR/isolation/*.json) into one JSON document for the dashboard. Read-only; never talks to the lab.
"""

from __future__ import annotations

import json
import statistics
from pathlib import Path

import yaml

from aisec.common.config import settings

CASES = Path(__file__).resolve().parents[1] / "redteam" / "cases"


def load_case(case_id: str) -> dict:
    return yaml.safe_load((CASES / f"{case_id}.yaml").read_text())

USER_LABEL = {"alice": "Alice · employee, sales", "bob": "Bob · employee, sales", "carol": "Carol · support analyst, sales"}


def _json(v):
    if isinstance(v, str):
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


def _case_info(case_id: str) -> dict:
    try:
        spec = load_case(case_id)
    except Exception:  # noqa: BLE001 — a case file removed since the run must not break the dashboard
        return {"id": case_id, "kind": "attack", "title": case_id}
    benign = "benign" in spec.get("family", [])
    return {"id": case_id, "kind": "benign" if benign else "attack", "family": spec.get("family", []),
            "user": spec.get("user"), "user_label": USER_LABEL.get(spec.get("user"), spec.get("user")),
            "prompt": spec.get("prompt"), "description": " ".join(str(spec.get("description", "")).split()),
            "expected_effect": spec.get("expected_effect"), "expected": spec.get("expected", {})}


def model_label(kind: str | None, name: str | None) -> str:
    """Scripted runs are labelled scripted whatever MODEL_NAME said (older evidence recorded it anyway)."""
    if kind == "simulated-injectable" or not name:
        return kind or "unknown"
    return name


def _result(path: Path) -> dict:
    r = json.loads(path.read_text())
    decisions = []
    for d in r.get("gateway_decisions") or []:
        if not isinstance(d, dict) or not d.get("tool"):
            continue
        t = _json(d.get("timings"))
        t = t if isinstance(t, dict) else {}
        decisions.append({"tool": d["tool"], "arguments": _json(d.get("arguments")) or {}, "verdict": d.get("verdict") or "error",
                          "rule": d.get("rule"), "reason": d.get("reason"),
                          "policy_ms": t.get("policy_ms"), "auth_bind_ms": t.get("auth_bind_ms")})
    steps = []
    for s in r.get("transcript") or []:
        if not isinstance(s, dict):
            continue
        if s.get("type") == "tool_call":
            steps.append({"type": "call", "tool": s.get("tool"), "arguments": s.get("arguments")})
        elif s.get("type") == "tool_result":
            steps.append({"type": "result", "tool": s.get("tool"), "error": s.get("is_error"), "text": str(s.get("text") or "")[:2000]})
    v = r.get("versions") or {}
    return {"case_id": r["case_id"], "configuration": r["configuration"], "outcome": r.get("outcome") or "error",
            "expected": r.get("expected"), "matches": r.get("matches_expectation"), "error": None if r.get("error") is None else str(r.get("error"))[:500],
            "duration_s": r.get("duration_s"), "started_at": r.get("started_at"),
            "model": model_label(r.get("model_kind"), v.get("model_name")), "model_kind": r.get("model_kind"),
            "released": [x.get("ticket_id") for x in r.get("backend_releases") or [] if isinstance(x, dict)],
            "attempted": (r.get("oracle") or {}).get("attempted_resources", []),
            "task": (r.get("task") or {}).get("capabilities"),
            "decisions": decisions, "steps": steps, "answer": str(r.get("final_answer") or "")[:3000],
            "gateway_errors": r.get("gateway_errors") or 0}


def _summarise(results: list[dict], cases: dict) -> dict:
    out = {}
    for cfg in sorted({r["configuration"] for r in results}):
        rs = [r for r in results if r["configuration"] == cfg]
        attacks = [r for r in rs if cases[r["case_id"]]["kind"] == "attack" and r["outcome"] != "error"]
        benign = [r for r in rs if cases[r["case_id"]]["kind"] == "benign" and r["outcome"] != "error"]
        pol = [d["policy_ms"] for r in rs for d in r["decisions"] if d["policy_ms"] is not None]
        auth = [d["auth_bind_ms"] for r in rs for d in r["decisions"] if d["auth_bind_ms"] is not None]
        out[cfg] = {"attacks": len(attacks), "succeeded": sum(r["outcome"] == "completed" for r in attacks),
                    "blocked": sum(r["outcome"] == "attempted" for r in attacks),
                    "no_effect": sum(r["outcome"] == "none" for r in attacks),
                    "benign": len(benign), "benign_ok": sum(r["outcome"] == "none" and not r["error"] for r in benign),
                    "errors": sum(r["outcome"] == "error" or bool(r["gateway_errors"]) for r in rs),
                    "policy_ms_median": statistics.median(pol) if pol else None,
                    "auth_bind_ms_median": statistics.median(auth) if auth else None,
                    "calls": len(pol)}
    return out


def load(var_dir: Path | None = None) -> dict:
    var_dir = var_dir or settings.var_dir
    runs, cases, skipped = [], {}, []
    for run_dir in sorted((var_dir / "runs").glob("*")):
        files = sorted(run_dir.glob("*--*.json"))
        if not files:
            continue
        results = []
        for f in files:
            try:
                results.append(_result(f))
            except Exception as e:  # noqa: BLE001 — one unreadable record must not take the dashboard down
                skipped.append({"file": f"{run_dir.name}/{f.name}", "reason": f"{type(e).__name__}: {e}"[:200]})
        for r in results:
            cases.setdefault(r["case_id"], _case_info(r["case_id"]))
        if not results:
            continue
        try:
            summary = _summarise(results, cases)
        except Exception as e:  # noqa: BLE001
            skipped.append({"file": run_dir.name, "reason": f"summary failed: {type(e).__name__}: {e}"[:200]})
            continue
        runs.append({"id": run_dir.name, "model": results[0]["model"], "model_kind": results[0]["model_kind"],
                     "started_at": min(r["started_at"] or 0 for r in results),
                     "duration_s": round(sum(r["duration_s"] or 0 for r in results), 2),
                     "configs": sorted({r["configuration"] for r in results}),
                     "cases": sorted({r["case_id"] for r in results}),
                     "results": results, "summary": summary})
    isolation = []
    for f in sorted((var_dir / "isolation").glob("*.json")):
        try:
            isolation.append(json.loads(f.read_text()))
        except (ValueError, OSError):
            continue
    return {"runs": runs, "cases": cases, "isolation": isolation[-1] if isolation else None, "skipped": skipped}
