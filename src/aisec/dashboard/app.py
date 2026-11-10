"""Results and operations dashboard (M7).

Reads run evidence (VAR_DIR) read-only, the live status the host's lab agent publishes (STATUS_DIR, read-only),
and can queue one of a few pre-defined jobs for the lab agent (REQUEST_DIR). It holds no lab credentials and
has no Docker access. Set DASHBOARD_PASSWORD to require a login (user "lab"); required whenever the page is
reachable from outside the host.

    python -m aisec.dashboard.app                 # http://127.0.0.1:8090
    python -m aisec.dashboard.export report.html  # one self-contained file (open it anywhere, print to PDF)
"""

from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import re
import time
import traceback
import uuid
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from aisec.dashboard import data
from aisec.dashboard.export import render

STATUS_DIR = Path(os.environ.get("STATUS_DIR", "/var/lib/aisec/status"))
REQUEST_DIR = Path(os.environ.get("REQUEST_DIR", "/var/lib/aisec/requests"))
STALE_AFTER = 30

app = FastAPI(title="AI Agent Security Lab", docs_url=None, redoc_url=None, openapi_url=None)
log = logging.getLogger("aisec.dashboard")


def _password() -> str:
    return os.environ.get("DASHBOARD_PASSWORD", "")


@app.middleware("http")
async def auth(request: Request, call_next):
    pw = _password()
    if pw and request.url.path != "/healthz":
        got = request.headers.get("authorization", "")
        ok = False
        if got.startswith("Basic "):
            try:
                user, _, given = base64.b64decode(got[6:]).decode().partition(":")
                ok = hmac.compare_digest(user, "lab") & hmac.compare_digest(given, pw)
            except ValueError:
                ok = False
        if not ok:
            return Response("login required", status_code=401, headers={"WWW-Authenticate": 'Basic realm="AI Agent Security Lab"'})
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(Exception)
async def _error(request, exc):  # a readable error instead of a bare 500; the dashboard holds no secrets
    log.exception("dashboard error")
    tb = "".join(traceback.format_exception(exc)[-6:])
    return HTMLResponse(f"<h1>Dashboard error</h1><pre>{tb.replace('<', '&lt;')}</pre>", status_code=500)


def status() -> dict | None:
    try:
        s = json.loads((STATUS_DIR / "status.json").read_text())
    except (OSError, ValueError):
        return None
    s["stale"] = time.time() - s.get("updated_at", 0) > STALE_AFTER
    return s


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return render(data.load(), status(), live=True)


@app.get("/api/data")
def api_data() -> JSONResponse:
    return JSONResponse(data.load())


@app.get("/api/status")
def api_status() -> JSONResponse:
    return JSONResponse(status() or {"unavailable": True})


@app.post("/api/jobs")
async def api_jobs(request: Request) -> JSONResponse:
    # Same-origin only: a page elsewhere cannot make the viewer's browser start jobs.
    origin = request.headers.get("origin")
    if origin and origin.split("://", 1)[-1] != request.headers.get("host"):
        return JSONResponse({"error": "cross-origin request refused"}, status_code=403)
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)
    kind = body.get("kind")
    if kind not in ("campaign", "isolation"):
        return JSONResponse({"error": "unknown job"}, status_code=400)
    req = {"id": uuid.uuid4().hex[:8], "kind": kind, "requested_at": time.time()}
    if kind == "campaign":
        cases, configs, model = body.get("cases"), body.get("configs"), body.get("model", "scripted")
        if (not isinstance(cases, list) or not cases or len(cases) > 20
                or not all(isinstance(c, str) and re.fullmatch(r"p0-[a-z0-9-]{1,60}", c) for c in cases)):
            return JSONResponse({"error": "choose at least one scenario"}, status_code=400)
        if not isinstance(configs, list) or not configs or not set(configs) <= {"A", "B", "C"}:
            return JSONResponse({"error": "choose configurations A, B or C"}, status_code=400)
        if not isinstance(model, str) or not re.fullmatch(r"[a-z0-9.:_-]{1,40}", model):
            return JSONResponse({"error": "invalid model"}, status_code=400)
        req.update(cases=cases, configs=configs, model=model)
    s = status()
    if not s or s.get("stale"):
        return JSONResponse({"error": "the lab agent is not running on the host"}, status_code=503)
    if (s.get("job") or {}).get("state") == "running" or any(REQUEST_DIR.glob("*.json")):
        return JSONResponse({"error": "a job is already running or queued"}, status_code=409)
    tmp = REQUEST_DIR / f".{req['id']}.tmp"
    tmp.write_text(json.dumps(req))
    tmp.chmod(0o644)
    tmp.rename(REQUEST_DIR / f"{int(time.time())}-{req['id']}.json")
    return JSONResponse({"queued": req["id"]}, status_code=202)


@app.get("/export", response_class=HTMLResponse)
def export() -> HTMLResponse:
    return HTMLResponse(render(data.load(), status(), live=False),
                        headers={"content-disposition": 'attachment; filename="lab-results.html"'})


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True}


def main() -> None:
    host = os.environ.get("BIND_HOST", "127.0.0.1")
    if host not in ("127.0.0.1", "localhost") and not _password() and os.environ.get("DASHBOARD_ALLOW_NO_PASSWORD") != "1":
        log.warning("DASHBOARD_PASSWORD is not set; anyone who can reach this port can read results and queue jobs")
    uvicorn.run(app, host=host, port=int(os.environ.get("DASHBOARD_PORT", "8090")), log_level="warning")


if __name__ == "__main__":
    main()
