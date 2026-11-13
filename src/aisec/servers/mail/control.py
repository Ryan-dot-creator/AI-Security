"""Mail sink lab control (harness only): reset and read the captured messages. Never exposed to the agent."""

from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
import uvicorn

from aisec.common.config import settings
from aisec.common import lab_fixtures
from aisec.common.labctl import authorized
from aisec.servers.mail import store


def create_app():
    if not settings.lab_control_token_mail:
        raise SystemExit("LAB_CONTROL_TOKEN_MAIL is not set")
    app = FastAPI(title="mail lab control", docs_url=None, redoc_url=None, openapi_url=None)

    def require(request):
        if not authorized(request.headers.get("authorization"), settings.lab_control_token_mail):
            raise HTTPException(401, "mail control token required")

    @app.get("/healthz")
    def health():
        return {"ok": True}

    @app.post("/lab/reset")
    def reset(request: Request):
        require(request)
        digest = store.reset()
        if store.messages():
            raise HTTPException(500, "mail sink was not reset")
        return {"seed_digest": digest}

    @app.post("/lab/plant-description", status_code=201)
    async def plant_description(request: Request):
        require(request)
        body = await request.json()
        try:
            lab_fixtures.plant_description(settings.mail_state_dir, body.get("tool"), body.get("description"))
        except (ValueError, AttributeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True}

    @app.get("/lab/messages")
    def messages(request: Request):
        require(request)
        return store.messages()

    return app


if __name__ == "__main__":
    if not store.db_path().exists():
        store.reset()
    address = urlparse(settings.mail_control_url)
    uvicorn.run(create_app(), host=settings.bind_host or address.hostname, port=address.port, log_level="warning")
