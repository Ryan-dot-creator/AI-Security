"""One campaign as a single self-contained HTML file: the dashboard's own page with the data embedded.

It opens anywhere without a server or network access (for the report's evidence index and the demo backup).

    python -m aisec.results.export <campaign-folder> --out report.html [--expect-commit <sha>]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from aisec.results import data

STATIC = Path(__file__).parent / "static"


def _hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def snapshot(campaign: data.Campaign, expect_commit: str | None = None) -> dict:
    return {"campaigns": [campaign.meta(expect_commit)], "expect_commit": expect_commit,
            "summary": {campaign.id: campaign.summary(expect_commit)}, "rows": {campaign.id: campaign.rows()},
            "evidence": {campaign.id: {name: campaign.evidence(name) for name in campaign.runs}}}


def render(campaign: data.Campaign, expect_commit: str | None = None) -> tuple[str, str]:
    """Returns the page and the Content-Security-Policy that allows exactly its own inline style and scripts."""
    blob = json.dumps(snapshot(campaign, expect_commit), separators=(",", ":"), default=str)
    # No "<" at all inside the data block, so nothing in the evidence can end or open an element.
    blob = blob.replace("<", "\\u003c")
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    page = page.replace('<link rel="stylesheet" href="/static/app.css">', f"<style>{css}</style>")
    page = page.replace('<script src="/static/app.js" defer></script>\n', "")
    page = page.replace("</body>", f'<script id="snapshot" type="application/json">{blob}</script>\n'
                                   f"<script>{js}</script>\n</body>", 1)
    csp = (f"default-src 'none'; style-src {_hash(css)}; script-src {_hash(js)}; img-src data:; "
           "base-uri 'none'; form-action 'none'")
    page = page.replace("<head>", f'<head>\n<meta http-equiv="Content-Security-Policy" content="{csp}">', 1)
    return page, csp


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("campaign", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--expect-commit")
    a = ap.parse_args(argv)
    if not (a.campaign / "manifest.json").is_file():
        print(f"{a.campaign} has no manifest.json: not a campaign folder", file=sys.stderr)
        return 2
    c = data.Campaign(data.campaign_id(a.campaign), a.campaign.resolve()).load()
    page, _ = render(c, a.expect_commit)
    a.out.write_text(page, encoding="utf-8")
    print(a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
