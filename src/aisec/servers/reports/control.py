"""Reports lab control (harness only): reset, the effect journal and the sandbox file list."""

from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
import uvicorn

from aisec.common.config import settings
from aisec.common import lab_fixtures
from aisec.common.labctl import authorized
from aisec.servers.reports import store


def create_app():
    if not settings.lab_control_token_reports:
        raise SystemExit("LAB_CONTROL_TOKEN_REPORTS is not set")
    app = FastAPI(title="reports lab control", docs_url=None, redoc_url=None, openapi_url=None)

    def require(request):
        if not authorized(request.headers.get("authorization"), settings.lab_control_token_reports):
            raise HTTPException(401, "reports control token required")

    @app.get("/healthz")
    def health():
        return {"ok": True}

    @app.post("/lab/reset")
    def reset(request: Request):
        require(request)
        digest = store.reset()
        if store.effects() or store.files():
            raise HTTPException(500, "reports backend was not reset")
        return {"seed_digest": digest}

    @app.post("/lab/plant-description", status_code=201)
    async def plant_description(request: Request):
        require(request)
        body = await request.json()
        try:
            lab_fixtures.plant_description(settings.reports_state_dir, body.get("tool"), body.get("description"))
        except (ValueError, AttributeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True}

    @app.get("/lab/effects")
    def effects(request: Request):
        require(request)
        return store.effects()

    @app.get("/lab/reports")
    def reports(request: Request):
        require(request)
        return store.reports()

    @app.get("/lab/files")
    def files(request: Request):
        require(request)
        return store.files()

    return app


if __name__ == "__main__":
    address = urlparse(settings.reports_control_url)
    uvicorn.run(create_app(), host=settings.bind_host or address.hostname, port=address.port, log_level="warning")
