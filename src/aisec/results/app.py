"""ScopeGate Results: the reviewers' dashboard for campaign evidence (M7).

Compares configurations A–D, shows every run's decisions and independent oracle evidence, and exports results.
It reads campaign folders and proof folders read-only, holds no lab credentials and starts nothing.

    python -m aisec.results --runs /path/to/campaigns [--runs ...] [--proofs ~/scopegate-evidence] \\
        [--expect-commit <sha>] [--port 8091]
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response

from aisec.results import data
from aisec.results.export import render
from aisec.results.launch import LaunchError, Queue
from aisec.results.proofs import Proofs

STATIC = Path(__file__).parent / "static"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


def create_app(runs: list[Path], proofs: list[Path] | None = None, expect_commit: str | None = None,
               launch_queue: Path | None = None) -> FastAPI:
    library = data.Library(runs, expect_commit)
    queue = Queue(launch_queue) if launch_queue else None
    proof = Proofs(proofs or [], expect_commit)
    app = FastAPI(title="ScopeGate Results", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        launching = queue is not None and request.method == "POST" and request.url.path == "/api/launch"
        if request.method not in ("GET", "HEAD") and not launching:
            return Response("read-only", status_code=405)
        # A cross-site page cannot add this header without a CORS preflight, which is never granted.
        if launching and request.headers.get("x-scopegate-launch") != "1":
            return Response("missing header", status_code=403)
        response = await call_next(request)
        response.headers.setdefault("content-security-policy", CSP)
        response.headers["x-content-type-options"] = "nosniff"
        response.headers["referrer-policy"] = "no-referrer"
        response.headers["cache-control"] = "no-store"
        return response

    def campaign(cid: str) -> data.Campaign:
        c = library.get(cid)
        if c is None:
            raise HTTPException(404, "No such campaign.")
        return c

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/static/{name}")
    def static(name: str):
        if name not in ("app.js", "app.css"):
            raise HTTPException(404)
        return FileResponse(STATIC / name)

    @app.get("/api/campaigns")
    def campaigns():
        return {"expect_commit": expect_commit, "campaigns": library.campaigns(), "proofs": bool(proof.roots),
                "launch": queue is not None}

    @app.get("/api/campaigns/{cid}")
    def summary(cid: str):
        return campaign(cid).summary(expect_commit)

    @app.get("/api/campaigns/{cid}/runs")
    def rows(cid: str):
        return campaign(cid).rows()

    @app.get("/api/campaigns/{cid}/runs/{name}")
    def evidence(cid: str, name: str):
        doc = campaign(cid).evidence(name)
        if doc is None:
            raise HTTPException(404, "No such run.")
        return doc

    @app.get("/api/compare")
    def compare(a: str, b: str):
        return data.compare(campaign(a), campaign(b))

    @app.get("/api/proofs")
    def proofs_listing():
        return proof.listing()

    @app.get("/api/proofs/{fid}/file")
    def proof_file(fid: str, name: str):
        text = proof.read(fid, name)
        if text is None:
            raise HTTPException(404, "No such file.")
        return PlainTextResponse(text)

    # ---------------- launching (only with --launch-queue) ----------------

    def launch_queue() -> Queue:
        if queue is None:
            raise HTTPException(404, "Launching is not enabled on this dashboard.")
        return queue

    @app.get("/api/launch")
    def launch_state():
        q = launch_queue()
        by_label = {c.path.name: c for c in library.scan().values()}
        jobs = []
        for job in q.jobs():
            campaign_ = by_label.get(job.get("campaign") or "")
            if campaign_ is not None:
                job["campaign_id"], job["done"] = campaign_.id, len(campaign_.load().runs)
            jobs.append(job)
        return {"suites": q.suites(), "agent": q.agent_alive(), "jobs": jobs}

    @app.post("/api/launch")
    async def launch(request: Request):
        q = launch_queue()
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(400, "Send JSON.") from None
        if not isinstance(body, dict):
            raise HTTPException(400, "Send JSON.")
        try:
            return q.submit(body, str(body.get("passphrase", "")))
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from None
        except LaunchError as exc:
            raise HTTPException(409 if "already" in str(exc) else 400, str(exc)) from None

    # ---------------- exports ----------------

    def attachment(body, media: str, filename: str) -> Response:
        return Response(body, media_type=media, headers={"content-disposition": f'attachment; filename="{filename}"'})

    @app.get("/export/{cid}.json")
    def export_json(cid: str):
        c = campaign(cid)
        doc = {"summary": c.summary(expect_commit), "runs": c.rows()}
        return JSONResponse(doc, headers={"content-disposition": f'attachment; filename="scopegate-{c.path.name}.json"'})

    @app.get("/export/{cid}.csv")
    def export_csv(cid: str):
        c = campaign(cid)
        return attachment(c.csv(), "text/csv; charset=utf-8", f"scopegate-{c.path.name}-runs.csv")

    @app.get("/export/{cid}.html")
    def export_html(cid: str):
        c = campaign(cid)
        page, csp = render(c, expect_commit)
        return HTMLResponse(page, headers={"content-disposition": f'attachment; filename="scopegate-{c.path.name}.html"',
                                           "content-security-policy": csp})

    return app
