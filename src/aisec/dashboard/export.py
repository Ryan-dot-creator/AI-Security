"""Render the dashboard as one self-contained HTML file (data embedded, no external requests).

    python -m aisec.dashboard.export [OUT.html]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from aisec.dashboard import data

PAGE = Path(__file__).with_name("page.html")


def render(doc: dict) -> str:
    blob = json.dumps(doc, separators=(",", ":")).replace("</", "<\\/")
    return PAGE.read_text(encoding="utf-8").replace("/*__DATA__*/null", blob)


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "lab-results.html")
    out.write_text(render(data.load()), encoding="utf-8")
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
