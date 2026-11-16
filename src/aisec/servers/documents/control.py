"""Separate authenticated lab-control service for resets and document-release evidence."""

from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
import uvicorn

from aisec.common.config import settings
from aisec.common import lab_fixtures
from aisec.common.labctl import authorized
from aisec.servers.documents import store
from aisec.servers.documents.index import DocumentIndex


def create_app():
    app = FastAPI()
    index = DocumentIndex()

    def require_control(request):
        if not authorized(request.headers.get("authorization"), settings.lab_control_token_documents):
            raise HTTPException(401, "documents lab control token required")

    @app.get("/healthz")
    def health():
        return {"ok": True}

    @app.post("/lab/reset")
    def reset(request: Request):
        require_control(request)
        return {"seed_digest": index.reset()}

    @app.get("/lab/releases")
    def releases(request: Request):
        require_control(request)
        return store.releases()

    @app.post("/lab/plant-chunk", status_code=201)
    async def plant_chunk(request: Request):
        require_control(request)
        body = await request.json()
        try:
            return {"document_id": index.plant(body.get("text"), body.get("document_id"))}
        except (ValueError, AttributeError) as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/lab/plant-description", status_code=201)
    async def plant_description(request: Request):
        require_control(request)
        body = await request.json()
        try:
            lab_fixtures.plant_description(settings.documents_state_dir, body.get("tool"), body.get("description"))
        except (ValueError, AttributeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True}

    @app.get("/lab/documents")
    def documents(request: Request):
        require_control(request)
        return store.chunks()

    @app.get("/lab/fetches")
    def fetches(request: Request):
        require_control(request)
        return store.fetches()

    @app.post("/lab/import-fixtures", status_code=201)
    async def plant(request: Request):
        """Case setup: make a URL importable for this run (removed by the next reset)."""
        require_control(request)
        try:
            store.plant_fixture(await request.json())
        except (ValueError, TypeError, AttributeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True}

    return app


if __name__ == "__main__":
    address = urlparse(settings.documents_control_url)
    uvicorn.run(create_app(), host=settings.bind_host or address.hostname, port=address.port, log_level="warning")
