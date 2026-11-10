"""Separate authenticated lab-control service for resets and document-release evidence."""

from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
import uvicorn

from aisec.common.config import settings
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

    return app


if __name__ == "__main__":
    address = urlparse(settings.documents_control_url)
    uvicorn.run(create_app(), host=settings.bind_host or address.hostname, port=address.port, log_level="warning")
