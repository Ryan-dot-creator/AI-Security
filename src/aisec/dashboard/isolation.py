"""Save the output of infra/compose/verify_isolation.sh as evidence the dashboard can show.

    ./verify_isolation.sh | tee /dev/stderr | docker compose run --rm -T --no-deps --entrypoint python \
        dashboard-save -m aisec.dashboard.isolation      # (verify_isolation.sh --save does this)
"""

from __future__ import annotations

import json
import sys
import time

from aisec.common.config import settings


def parse(lines: list[str]) -> dict:
    groups, current = [], None
    for raw in lines:
        line = raw.rstrip()
        if line.startswith("== "):
            current = {"name": line[3:].strip(), "checks": []}
            groups.append(current)
        elif line.startswith(("PASS  ", "FAIL  ")) and current is not None:
            current["checks"].append({"name": line[6:].strip(), "passed": line.startswith("PASS")})
    groups = [g for g in groups if g["checks"]]
    checks = [c for g in groups for c in g["checks"]]
    return {"saved_at": time.time(), "passed": sum(c["passed"] for c in checks),
            "failed": sum(not c["passed"] for c in checks), "groups": groups}


def main() -> int:
    report = parse(sys.stdin.read().splitlines())
    if not report["groups"]:
        print("no check results on stdin", file=sys.stderr)
        return 1
    out = settings.var_dir / "isolation"
    out.mkdir(parents=True, exist_ok=True)
    path = out / time.strftime("%Y%m%dT%H%M%S.json", time.gmtime())
    path.write_text(json.dumps(report, indent=2))
    print(f"saved {report['passed']} passed, {report['failed']} failed -> {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
