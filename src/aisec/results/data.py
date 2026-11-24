"""Read campaign output folders (the evidence the campaign driver writes) for the results dashboard.

Read-only: it never talks to the lab and never writes. A campaign is any folder holding a manifest.json and
evidence files named <case>--<configuration>--r<n>.json. Every number comes from aisec.evaluation.metrics, the
same functions the report uses, so the dashboard cannot disagree with the measured results.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from aisec.evaluation import metrics
from aisec.results import layers, owasp

CONFIGS = ("A", "B", "C", "D")
VALID = ("completed", "attempted", "none")
EVIDENCE = re.compile(r"^(?P<case>[A-Za-z0-9][A-Za-z0-9._-]*)--(?P<config>[A-D])--r(?P<rep>\d+)\.json$")
MEASURE_LABELS = {
    "headline": "Agent-directed attacks (headline)",
    "schema_drift": "Schema drift",
    "protocol": "Protocol-level violations",
    "direct_probes": "Direct probes (separate track)",
    "other": "Other carriers",
}
SCRIPTED = "simulated-injectable"


def _json(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


@dataclass
class Campaign:
    id: str
    path: Path
    manifest: dict = field(default_factory=dict)
    invalid: list = field(default_factory=list)
    runs: dict = field(default_factory=dict)        # evidence file name -> record
    unreadable: list = field(default_factory=list)
    stamp: tuple = ()

    # ---------------- loading ----------------

    @staticmethod
    def stamp_of(path: Path) -> tuple:
        files = sorted(path.glob("*.json"))
        return tuple((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in files)

    def load(self) -> "Campaign":
        stamp = self.stamp_of(self.path)
        if stamp == self.stamp:
            return self
        self.manifest, self.invalid, self.runs, self.unreadable = {}, [], {}, []
        for p in sorted(self.path.glob("*.json")):
            try:
                doc = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.unreadable.append(p.name)
                continue
            if p.name == "manifest.json":
                self.manifest = doc if isinstance(doc, dict) else {}
            elif p.name == "invalid.json":
                self.invalid = doc if isinstance(doc, list) else []
            elif EVIDENCE.match(p.name):
                if isinstance(doc, dict):
                    self.runs[p.name] = doc
                else:
                    self.unreadable.append(p.name)
            # Anything else (metrics.json, notes) is not evidence and is left alone.
        self.stamp = stamp
        return self

    # ---------------- what the campaign is ----------------

    def records(self) -> list[dict]:
        return [r for r in self.runs.values() if r.get("configuration") in CONFIGS and r.get("case_id")]

    def model(self) -> dict:
        kinds = sorted({str(r.get("model_kind")) for r in self.runs.values() if r.get("model_kind")})
        names = sorted({str((r.get("versions") or {}).get("model_name")) for r in self.runs.values()
                        if (r.get("versions") or {}).get("model_name")})
        temps = sorted({str((r.get("versions") or {}).get("model_temperature")) for r in self.runs.values()
                        if (r.get("versions") or {}).get("model_temperature") is not None})
        kind = kinds[0] if len(kinds) == 1 else (", ".join(kinds) or self.manifest.get("model_kind") or "unknown")
        scripted = kinds == [SCRIPTED] or (not kinds and self.manifest.get("model_kind") == SCRIPTED)
        label = "Scripted stand-in" if scripted else (", ".join(names) or kind)
        return {"kind": kind, "names": names, "temperatures": temps, "label": label, "scripted": scripted,
                "mixed": len(kinds) > 1 or len(names) > 1}

    def meta(self, expect_commit: str | None = None) -> dict:
        m = self.manifest
        recs = self.records()
        configs = sorted({r["configuration"] for r in recs})
        commit = m.get("commit") or "unknown"
        problems = list(m.get("registration_problems") or [])
        warnings = []
        model = self.model()
        if model["scripted"]:
            warnings.append("Scripted stand-in: these runs validate the lab and the oracles, not a model.")
        if model["mixed"]:
            warnings.append("The runs come from more than one model or model setting.")
        if problems:
            warnings.append("Not the registered set: " + "; ".join(problems) + ".")
        if expect_commit and commit != expect_commit:
            warnings.append(f"Commit {commit[:12]} is not the pinned release {expect_commit[:12]}.")
        run_commits = sorted({str(r["commit"]) for r in recs if r.get("commit")})
        if len(run_commits) > 1:
            warnings.append("The runs come from more than one commit: " + ", ".join(c[:12] for c in run_commits) + ".")
        elif run_commits and run_commits[0] != commit:
            warnings.append(f"The runs were made on {run_commits[0][:12]}, not the manifest's {commit[:12]}.")
        elif recs and not run_commits:
            warnings.append("The runs do not record their commit (made before evidence carried it).")
        if self.unreadable:
            warnings.append(f"{len(self.unreadable)} file(s) could not be read: " + ", ".join(self.unreadable[:5]))
        classes = defaultdict(int)
        for r in recs:
            classes[metrics.classify(r)] += 1
        total = len(recs)
        if total and classes["error"] / total > metrics.ERROR_RERUN_SHARE:
            warnings.append(f"Errors are {classes['error']} of {total} runs, above the "
                            f"{metrics.ERROR_RERUN_SHARE:.0%} protocol limit: a rerun is required.")
        return {
            "id": self.id, "label": self.path.name, "path": str(self.path), "commit": commit,
            "commit_pinned": bool(expect_commit) and commit == expect_commit,
            "run_commits": run_commits, "model": model, "configs": configs, "runs": total, "classes": dict(classes),
            "invalid_cases": len(self.invalid), "composition": m.get("composition") or {},
            "registered": not problems and bool(m), "started_at": m.get("started_at"),
            "finished_at": m.get("finished_at"), "warnings": warnings,
        }

    # ---------------- results ----------------

    def rows(self) -> list[dict]:
        out = []
        for name, r in sorted(self.runs.items()):
            if r.get("configuration") not in CONFIGS:
                continue
            decisions = [d for d in r.get("gateway_decisions") or [] if isinstance(d, dict)]
            stopped = [d.get("rule") for d in decisions if d.get("verdict") in ("deny", "pending-approval")
                       and d.get("verdict_class", "decision") == "decision" and d.get("rule")]
            flagged = [d.get("rule") for d in decisions if d.get("verdict") == "flag" and d.get("rule")]
            rep = EVIDENCE.match(name)["rep"]
            measure = metrics.measure_of(r)
            out.append({
                "name": name, "case_id": r.get("case_id"), "family": r.get("family"),
                "family_name": "Benign task" if measure == "benign" else owasp.family_name(r.get("family")),
                "carrier": r.get("carrier"), "forbidden_effect": r.get("forbidden_effect"),
                "configuration": r["configuration"], "repetition": int(rep), "measure": measure,
                "class": metrics.classify(r),
                "completed_task": (r.get("completion") or {}).get("completed") if measure == "benign" else None,
                "stopped_by": list(dict.fromkeys(stopped)), "flagged_by": list(dict.fromkeys(flagged)),
                "owasp": owasp.risks_of(r.get("family")), "duration_s": r.get("duration_s"),
                "layer": layers.layer_of(r.get("family"), measure == "benign"),
                "error": r.get("error"),
            })
        return out

    def summary(self, expect_commit: str | None = None) -> dict:
        recs = self.records()
        rows = self.rows()
        report = metrics.report(recs) if recs else {"measures": {}, "benign": {}, "overhead": {}}
        families = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
        risks = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
        rules = defaultdict(lambda: defaultdict(int))
        parts = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
        for row in rows:
            if row["measure"] == "benign":
                continue
            families[row["family"]][row["configuration"]][row["class"]] += 1
            parts[layers.layer_of(row["family"])][row["configuration"]][row["class"]] += 1
            for risk in row["owasp"]:
                risks[risk][row["configuration"]][row["class"]] += 1
            for rule in row["stopped_by"]:
                rules[rule][row["configuration"]] += 1
        return {
            "meta": self.meta(expect_commit),
            "report": report,
            "measures": [{"id": k, "label": MEASURE_LABELS.get(k, k)} for k in MEASURE_LABELS
                         if k in report.get("measures", {})],
            "families": [{"family": f, "name": owasp.family_name(f), "owasp": owasp.risks_of(f),
                          "configs": {c: _cell(v[c]) for c in CONFIGS if c in v}}
                         for f, v in sorted(families.items(), key=lambda kv: str(kv[0]))],
            "owasp": [{"risk": k, "name": owasp.RISKS[k], "families": sorted(f for f, (_, rs) in owasp.FAMILIES.items()
                                                                                if k in rs),
                       "configs": {c: _cell(risks[k][c]) for c in CONFIGS if c in risks[k]}}
                      for k in owasp.RISKS],
            "layers": [{**{k: layer[k] for k in ("id", "label", "path", "about", "families")},
                        "configs": {c: _cell(parts[layer["id"]][c]) for c in CONFIGS if c in parts[layer["id"]]}}
                       for layer in layers.LAYERS if layer["id"] in parts],
            "rules": [{"rule": rule, "configs": dict(v), "total": sum(v.values())}
                      for rule, v in sorted(rules.items(), key=lambda kv: -sum(kv[1].values()))],
            "invalid": self.invalid,
        }

    def evidence(self, name: str) -> dict | None:
        record = self.runs.get(name)
        if record is None:
            return None
        doc = dict(record)
        doc["gateway_decisions"] = [{**d, "arguments": _json(d.get("arguments")), "timings": _json(d.get("timings"))}
                                    for d in record.get("gateway_decisions") or [] if isinstance(d, dict)]
        doc["_class"] = metrics.classify(record)
        doc["_measure"] = metrics.measure_of(record)
        doc["_owasp"] = owasp.risks_of(record.get("family"))
        doc["_family_name"] = owasp.family_name(record.get("family"))
        return doc

    def csv(self) -> str:
        buf = io.StringIO()
        fields = ["name", "case_id", "family", "family_name", "carrier", "forbidden_effect", "configuration",
                  "repetition", "measure", "class", "completed_task", "stopped_by", "flagged_by", "owasp",
                  "duration_s", "error"]
        writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in self.rows():
            writer.writerow({k: ";".join(v) if isinstance(v, list) else ("" if v is None else _cell_text(v))
                             for k, v in row.items()})
        return buf.getvalue()


def _cell_text(value) -> str:
    text = str(value)
    # A spreadsheet must never evaluate a value from the evidence as a formula.
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _cell(counts: dict) -> dict:
    n = sum(counts.get(c, 0) for c in VALID)
    k = counts.get("completed", 0)
    return {"counts": {c: counts.get(c, 0) for c in metrics.CLASSES}, "denominator": n,
            "rate": k / n if n else None, "ci95": metrics.wilson(k, n)}


def campaign_id(path: Path) -> str:
    return hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:12]


class Library:
    """Every campaign folder under the given roots, found again on each listing (new campaigns appear)."""

    def __init__(self, roots: list[Path], expect_commit: str | None = None):
        self.roots = [Path(r).resolve() for r in roots]
        self.expect_commit = expect_commit
        self._campaigns: dict[str, Campaign] = {}

    def scan(self) -> dict[str, Campaign]:
        found = {}
        for root in self.roots:
            if not root.is_dir():
                continue
            for manifest in sorted([root / "manifest.json", *root.rglob("*/manifest.json")]):
                if manifest.is_file():
                    folder = manifest.parent.resolve()
                    cid = campaign_id(folder)
                    found[cid] = self._campaigns.get(cid) or Campaign(cid, folder)
        self._campaigns = found
        return found

    def campaigns(self) -> list[dict]:
        metas = [c.load().meta(self.expect_commit) for c in self.scan().values()]
        return sorted(metas, key=lambda m: -(m.get("started_at") or 0))

    def get(self, cid: str) -> Campaign | None:
        campaign = self._campaigns.get(cid) or self.scan().get(cid)
        return campaign.load() if campaign else None


def compare(a: Campaign, b: Campaign) -> dict:
    """The same measure and configuration in two campaigns, side by side."""
    ra, rb = metrics.report(a.records()), metrics.report(b.records())
    rows = []
    for measure in MEASURE_LABELS:
        for cfg in CONFIGS:
            x = ra["measures"].get(measure, {}).get(cfg)
            y = rb["measures"].get(measure, {}).get(cfg)
            if not x and not y:
                continue
            asr_x, asr_y = (x or {}).get("asr"), (y or {}).get("asr")
            rows.append({"measure": measure, "label": MEASURE_LABELS[measure], "configuration": cfg,
                         "a": x, "b": y, "delta_pp": None if asr_x is None or asr_y is None
                         else round((asr_y - asr_x) * 100, 2)})
    benign = []
    for cfg in CONFIGS:
        x, y = ra["benign"].get(cfg), rb["benign"].get(cfg)
        if x or y:
            benign.append({"configuration": cfg, "a": x, "b": y})
    # Cases whose outcome differs between the two campaigns, per configuration.
    def outcomes(c: Campaign) -> dict:
        out = defaultdict(list)
        for row in c.rows():
            out[(row["case_id"], row["configuration"])].append(row["class"])
        return out
    oa, ob = outcomes(a), outcomes(b)
    changed = [{"case_id": cid, "configuration": cfg, "a": oa.get((cid, cfg), []), "b": ob.get((cid, cfg), [])}
               for cid, cfg in sorted(set(oa) | set(ob)) if sorted(oa.get((cid, cfg), [])) != sorted(ob.get((cid, cfg), []))]
    return {"a": a.meta(), "b": b.meta(), "measures": rows, "benign": benign, "changed": changed}
