"""Results dashboard (M7). Read-only: it reads run evidence and saved isolation checks from VAR_DIR and holds
no lab credentials. In the compose lab it is published on 127.0.0.1 only; on AWS reach it through an SSM
port-forwarding session (no inbound ports).

    python -m aisec.dashboard.app                 # http://127.0.0.1:8090
    python -m aisec.dashboard.export report.html  # one self-contained file (open it anywhere, print to PDF)
"""

from __future__ import annotations

import os

import uvicorn
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

from aisec.dashboard import data
from aisec.dashboard.export import render

app = FastAPI(title="AI Agent Security Lab — results", docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return render(data.load())


@app.get("/api/data")
def api_data() -> JSONResponse:
    return JSONResponse(data.load())


@app.get("/export", response_class=HTMLResponse)
def export() -> HTMLResponse:
    return HTMLResponse(render(data.load()), headers={"content-disposition": 'attachment; filename="lab-results.html"'})


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True}


def main() -> None:
    uvicorn.run(app, host=os.environ.get("BIND_HOST", "127.0.0.1"), port=int(os.environ.get("DASHBOARD_PORT", "8090")),
                log_level="warning")


if __name__ == "__main__":
    main()
