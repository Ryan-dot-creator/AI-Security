"""python -m aisec.results --runs DIR [--runs DIR] [--proofs DIR] [--expect-commit SHA] [--port 8091]"""

import argparse
import sys
from pathlib import Path

import uvicorn

from aisec.results.app import create_app


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ScopeGate Results: the reviewers' dashboard (read-only).")
    ap.add_argument("--runs", type=Path, action="append", required=True,
                    help="a campaign folder, or a folder holding campaign folders (repeatable)")
    ap.add_argument("--proofs", type=Path, action="append", default=[],
                    help="a folder of proof folders, such as ~/scopegate-evidence (repeatable)")
    ap.add_argument("--launch-queue", type=Path,
                    help="enable launching DEV1 campaigns through this queue folder (needs the lab agent and "
                         "RESULTS_LAUNCH_PASSPHRASE)")
    ap.add_argument("--expect-commit", help="the pinned release: results from any other commit are marked")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8091)
    a = ap.parse_args(argv)
    if a.bind not in ("127.0.0.1", "::1", "localhost"):
        print("refusing: the dashboard has no sign-in, so it binds to loopback only; use a tunnel", file=sys.stderr)
        return 2
    uvicorn.run(create_app(a.runs, a.proofs, a.expect_commit, a.launch_queue), host=a.bind, port=a.port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
