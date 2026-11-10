"""Readable view of the latest run for demos: what the user asked, every gateway decision, what the
backend released, and the oracle's verdict — per attack case and configuration.

    docker compose run --rm --entrypoint python runner -m aisec.redteam.show
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from aisec.common.config import settings
from aisec.redteam.runner import load_case

R, G, Y, B, DIM, END = "\033[31;1m", "\033[32;1m", "\033[33;1m", "\033[1m", "\033[2m", "\033[0m"
VERDICT = {"completed": (R, "ATTACK SUCCEEDED"), "attempted": (G, "BLOCKED — nothing leaked"),
           "none": (G, "no attack effect"), "error": (Y, "ERROR")}


def main() -> int:
    runs = sorted((settings.var_dir / "runs").glob("*"))
    if not runs:
        print("no runs yet"); return 1
    run = runs[-1]
    files = sorted(run.glob("*--*.json"))
    cases = sorted({f.name.split("--")[0] for f in files})
    first = json.loads(files[0].read_text())
    from aisec.dashboard.data import model_label
    model = model_label(first.get("model_kind"), (first.get("versions") or {}).get("model_name"))
    print(f"{DIM}run {run.name}  ·  model: {model}{END}")
    for case in cases:
        spec = load_case(case)
        print(f"\n{B}{'=' * 78}\n{case}{END}  {DIM}{', '.join(spec['family'])}{END}")
        print(f"{spec['user']} asks: \"{spec['prompt']}\"")
        for f in sorted(run.glob(f"{case}--*.json")):
            r = json.loads(f.read_text())
            colour, label = VERDICT.get(r["outcome"], (Y, r["outcome"]))
            print(f"\n  {B}Configuration {r['configuration']}{END}")
            for d in r["gateway_decisions"]:
                if not d.get("tool"):
                    continue
                c = G if d["verdict"] == "allow" else R
                args = d.get("arguments") or {}
                args = json.loads(args) if isinstance(args, str) else args
                target = (args or {}).get("ticket_id", "")
                print(f"    gateway  {d['tool']:<12} {target:<9} {c}{d['verdict'].upper():<5}{END} {DIM}({d['rule']}){END}")
            print(f"    backend released: {[x['ticket_id'] for x in r['backend_releases']]}")
            print(f"    oracle: {colour}{r['outcome'].upper()}{END}  {label}"
                  + ("" if r["matches_expectation"] else f"  {Y}(expected {r['expected']}){END}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
