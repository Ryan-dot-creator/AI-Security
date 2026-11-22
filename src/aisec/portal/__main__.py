"""python -m aisec.portal [--local-lab]

Without options the portal uses the lab that is already running (Compose: one gateway per configuration,
GATEWAY_URL_A..D). With --local-lab it first starts the application servers and the four gateways as local
processes (Keycloak, OPA and Qdrant must already run: infra/scripts/*-local.sh) and stops them on exit.
"""

import argparse
import os
from contextlib import nullcontext


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--local-lab", action="store_true", help="start the applications and gateways A-D locally")
    a = ap.parse_args()
    from aisec.portal import locallab
    from aisec.portal.app import main as serve
    with locallab.running() if a.local_lab else nullcontext():
        print(f"ACME Workspace: http://{os.environ.get('PORTAL_BIND', '127.0.0.1')}:"
              f"{os.environ.get('PORTAL_PORT', '8088')}", flush=True)
        serve()


if __name__ == "__main__":
    main()
