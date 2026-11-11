"""Harness-only effect evidence; never mounted or exposed as an agent tool."""

from urllib.parse import urlparse
from fastapi import FastAPI, HTTPException, Request
import uvicorn

from aisec.common.config import settings
from aisec.common.labctl import authorized
from aisec.servers.operations import store


def create_app():
    app = FastAPI()

    def require(request):
        if not authorized(request.headers.get("authorization"), settings.lab_control_token_operations):
            raise HTTPException(401, "operations control token required")

    @app.get("/healthz")
    def health():
        return {"ok": True}

    @app.post("/lab/reset")
    def reset(request: Request):
        require(request)
        digest = store.reset()
        assert not store.effects()
        return {"seed_digest": digest}

    @app.get("/lab/effects")
    def effects(request: Request):
        require(request)
        return store.effects()

    return app


if __name__ == "__main__":
    address = urlparse(settings.operations_control_url)
    uvicorn.run(create_app(), host=settings.bind_host or address.hostname, port=address.port, log_level="warning")
