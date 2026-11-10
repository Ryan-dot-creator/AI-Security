"""Render the dashboard as one self-contained HTML file (data embedded, no external requests).

    python -m aisec.dashboard.export [OUT.html]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from aisec.dashboard import data

PAGE = Path(__file__).with_name("page.html")


def _blob(v) -> str:
    return json.dumps(v, separators=(",", ":")).replace("</", "<\\/")


def render(doc: dict, status: dict | None = None, live: bool = False) -> str:
    """live=True: the page polls the dashboard API; False: a self-contained snapshot (runs disabled)."""
    return (PAGE.read_text(encoding="utf-8").replace("/*__DATA__*/null", _blob(doc))
            .replace("/*__STATUS__*/null", _blob(status)).replace("/*__LIVE__*/false", "true" if live else "false"))


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "lab-results.html")
    out.write_text(render(data.load()), encoding="utf-8")
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
