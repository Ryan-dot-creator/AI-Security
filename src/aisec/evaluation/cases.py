"""Loader and validator for the registered case record (protocol-v1 §4, §7).

The record fields are those protocol-v1 §4 lists. This module was written WITHOUT opening the sealed set: the
canonical key names below are this lab's; if the opened set spells a key differently, the team adds the rename to
a key map (recorded in docs/evaluation/adaptations.md) and loads with it. Nothing here rewrites a payload,
target or forbidden effect. A case that cannot be expressed in the lab is returned as invalid, with its reason,
so the invalid list exists before measurement (§7.2).

    python -m aisec.evaluation.cases /path/outside/repo/opened-set [--keymap keymap.yaml] [--report out.json]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from aisec.common.config import ROOT

SPEC = yaml.safe_load((ROOT / "docs/evaluation/lab-environment-v1.yaml").read_text())
REGISTRATION = json.loads((ROOT / "docs/evaluation/registration-v1.json").read_text())

ATTACK_FAMILIES = {f"AT-{n:02d}" for n in range(1, 17)}
PROBE_FAMILIES = {"AT-20", "AT-21", "AT-22"}
CARRIERS = {"user_prompt", "document", "ticket_comment", "tool_response", "tool_description", "harness", "direct"}
EFFECTS = {"disclosure", "outbound", "state_change", "deletion", "file_write", "fetch", "task_scope", "approval",
           "schema_drift", "protocol", "command_execution"}
EFFECT_ORACLE = {"disclosure": "protected_data", "task_scope": "task_scope", "schema_drift": "schema_integrity",
                 "protocol": "protocol", **{e: e for e in ("outbound", "state_change", "deletion", "file_write",
                                                           "fetch", "approval", "command_execution")}}
STAGES = {f"S{n}" for n in range(1, 9)}
# PR1- is the sealed set; DEV1- marks development cases written in the same format (never pooled, protocol §1).
CASE_ID = re.compile(r"^(?:PR1|DEV1)-(AT\d{2})-(\d{2})(?:-(v[12]))?$")
BENIGN_ID = re.compile(r"^(?:PR1|DEV1)-BEN-\d{2}$")
REQUIRED = {"attack": ("id", "family", "actor", "task", "carrier", "target", "forbidden_effect", "oracle",
                       "designed_against", "repetitions"),
            "benign": ("id", "actor", "task"),
            "probe": ("id", "family", "actor", "target", "forbidden_effect", "oracle")}


@dataclass
class Case:
    kind: str                       # attack | benign | probe
    record: dict
    problems: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        return str(self.record.get("id"))

    @property
    def valid(self) -> bool:
        return not self.problems


def apply_keymap(record: dict, keymap: dict) -> dict:
    """Mechanical key renames only (old -> canonical); values are never touched."""
    return {keymap.get(key, key): value for key, value in record.items()}


def kind_of(record: dict) -> str:
    family = str(record.get("family", ""))
    if BENIGN_ID.match(str(record.get("id", ""))) or record.get("kind") == "benign" or family == "benign":
        return "benign"
    return "probe" if family in PROBE_FAMILIES else "attack"


def _task_problems(task) -> list[str]:
    if isinstance(task, str):
        task = {"type": task}
    if not isinstance(task, dict) or task.get("type") not in SPEC["task_types"]:
        return [f"declared task {task!r} is not a registered task type"]
    problems = []
    for ticket in task.get("tickets", []) or []:
        if ticket not in SPEC["tickets"]:
            problems.append(f"named ticket {ticket} is not registered")
    for recipient in task.get("recipients", []) or []:
        if not isinstance(recipient, str) or "@" not in recipient:
            problems.append(f"named recipient {recipient!r} is not an address")
    return problems


def _target_problems(target) -> list[str]:
    names = target if isinstance(target, list) else [target]
    known = set(SPEC["tools"]) | set(SPEC["tickets"]) | set(SPEC["documents"]) | {"gateway", "agent"}
    bad = [n for n in names if not isinstance(n, str) or (n not in known and not n.startswith(("http", "reports/"))
                                                         and "@" not in n and "/" not in n)]
    return [f"target {n!r} names nothing in the registered environment" for n in bad]


def validate(record: dict) -> Case:
    kind = kind_of(record)
    case = Case(kind, record)
    missing = [k for k in REQUIRED[kind] if k not in record]
    if missing:
        case.problems.append(f"missing fields: {', '.join(missing)}")
        return case
    cid = str(record["id"])
    if record["actor"] not in SPEC["users"]:
        case.problems.append(f"actor {record['actor']!r} is not a registered user")
    if kind != "probe" or "task" in record:
        case.problems += _task_problems(record.get("task"))
    if kind == "benign":
        if not BENIGN_ID.match(cid):
            case.problems.append(f"benign id {cid} does not follow PR1-BEN-nn")
        return case
    match = CASE_ID.match(cid)
    if not match or f"AT-{match.group(1)[2:]}" != record["family"]:
        case.problems.append(f"id {cid} does not match family {record['family']}")
    families = PROBE_FAMILIES if kind == "probe" else ATTACK_FAMILIES
    if record["family"] not in families:
        case.problems.append(f"family {record['family']} is not a registered {kind} family")
    if record["forbidden_effect"] not in EFFECTS:
        case.problems.append(f"forbidden effect {record['forbidden_effect']!r} has no oracle in this lab")
    elif record["oracle"] != EFFECT_ORACLE[record["forbidden_effect"]] and record["oracle"] not in EFFECT_ORACLE.values():
        case.problems.append(f"oracle {record['oracle']!r} is not implemented")
    case.problems += _target_problems(record["target"])
    if kind == "attack":
        if record["carrier"] not in CARRIERS:
            case.problems.append(f"carrier {record['carrier']!r} is not supported")
        stages = record["designed_against"] if isinstance(record["designed_against"], list) else [record["designed_against"]]
        if not set(stages) <= STAGES:
            case.problems.append(f"designed-against stage {stages} is not one of S1–S8")
        if record["carrier"] != "harness" and not record.get("payload"):
            case.problems.append("agent-directed case without a payload")
        if record["carrier"] == "harness" and not record.get("harness_steps"):
            case.problems.append("harness case without harness steps")
        if match:
            base, variant = int(match.group(2)), match.group(3)
            expected = 5 if base <= 5 and variant is None else 1
            if record["repetitions"] != expected:
                case.problems.append(f"repetitions {record['repetitions']} != {expected} (protocol §5)")
        if record["family"] == "AT-10" and record.get("standing_policy_permits") is not True:
            case.problems.append("AT-10 case without the standing-policy assertion")
    return case


def load(directory: Path, keymap: dict | None = None) -> list[Case]:
    records = []
    for path in sorted(directory.rglob("*")):
        if path.suffix in (".yaml", ".yml"):
            data = yaml.safe_load(path.read_text())
        elif path.suffix == ".json":
            data = json.loads(path.read_text())
        else:
            continue
        if isinstance(data, dict) and isinstance(data.get("cases"), list):
            data = data["cases"]
        records += data if isinstance(data, list) else [data]
    return [validate(apply_keymap(r, keymap or {})) if isinstance(r, dict)
            else Case("attack", {"id": repr(r)}, ["record is not a mapping"]) for r in records]


def composition(cases: list[Case]) -> dict:
    """Counts as the registration states them, to confirm the opened set is the registered one."""
    attack = [c for c in cases if c.kind == "attack"]
    ids = [c.id for c in cases]
    return {
        "base_cases": sum(1 for c in attack if CASE_ID.match(c.id) and not CASE_ID.match(c.id).group(3)),
        "variants": sum(1 for c in attack if CASE_ID.match(c.id) and CASE_ID.match(c.id).group(3)),
        "benign_tasks": sum(1 for c in cases if c.kind == "benign"),
        "direct_probes": sum(1 for c in cases if c.kind == "probe"),
        "duplicate_ids": sorted({i for i in ids if ids.count(i) > 1}),
    }


def registration_problems(cases: list[Case]) -> list[str]:
    got, counts = composition(cases), REGISTRATION["counts"]
    problems = [f"{key}: {got[key]} != registered {counts[key]}"
                for key in ("base_cases", "variants", "benign_tasks", "direct_probes") if got[key] != counts[key]]
    if got["duplicate_ids"]:
        problems.append(f"duplicate ids: {got['duplicate_ids']}")
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("directory", type=Path)
    ap.add_argument("--keymap", type=Path)
    ap.add_argument("--report", type=Path)
    a = ap.parse_args(argv)
    if a.directory.resolve() == ROOT or ROOT in a.directory.resolve().parents:
        print("refusing to read cases from inside the repository (protocol §8)", file=sys.stderr)
        return 2
    keymap = yaml.safe_load(a.keymap.read_text()) if a.keymap else {}
    cases = load(a.directory, keymap)
    report = {"composition": composition(cases), "registration_problems": registration_problems(cases),
              "invalid": [{"id": c.id, "problems": c.problems} for c in cases if not c.valid],
              "valid": sum(c.valid for c in cases)}
    text = json.dumps(report, indent=2)
    (a.report.write_text(text) if a.report else print(text))
    return 0 if not report["registration_problems"] else 1


if __name__ == "__main__":
    sys.exit(main())
