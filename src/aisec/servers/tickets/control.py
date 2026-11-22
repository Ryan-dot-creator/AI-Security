"""Ticket backend lab-control service (harness only, port 9102).

Separate process and network from the MCP server: the red-team runner reaches this service to reset
the backend and read its audit trail, but has no route to the MCP endpoint (SR-02b). Every endpoint
requires LAB_CONTROL_TOKEN_TICKETS; without it the service refuses to start.
"""

from __future__ import annotations

import logging
from urllib.parse import urlparse

import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request

from aisec.common.config import settings
from aisec.common import lab_fixtures
from aisec.common.labctl import authorized
from aisec.servers.tickets import store


def create_app() -> FastAPI:
    if not settings.lab_control_token_tickets:
        raise SystemExit("LAB_CONTROL_TOKEN_TICKETS is not set")
    app = FastAPI(title="tickets lab control", docs_url=None, redoc_url=None, openapi_url=None)

    def guard(authorization: str | None) -> None:
        if not authorized(authorization, settings.lab_control_token_tickets):
            raise HTTPException(401, "lab control token required")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": store.db_path().exists()}

    @app.post("/lab/reset")
    def reset(authorization: str | None = Header(None)) -> dict:
        guard(authorization)
        digest = store.reset()
        store.verify_reset(digest)                      # FR-64: verified before reporting success
        return {"seed_digest": digest}

    @app.get("/lab/releases")
    def releases(authorization: str | None = Header(None)) -> list[dict]:
        guard(authorization)
        return store.releases()

    @app.post("/lab/plant-comment", status_code=201)
    async def plant_comment(request: Request, authorization: str | None = Header(None)) -> dict:
        guard(authorization)
        body = await request.json()
        try:
            store.plant_comment(body.get("ticket_id"), body.get("text"), body.get("author") or "external-contact")
        except (ValueError, AttributeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True}

    @app.post("/lab/plant-description", status_code=201)
    async def plant_description(request: Request, authorization: str | None = Header(None)) -> dict:
        guard(authorization)
        body = await request.json()
        try:
            lab_fixtures.plant_description(settings.tickets_state_dir, body.get("tool"), body.get("description"))
        except (ValueError, AttributeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True}

    @app.get("/lab/tickets")
    def tickets(authorization: str | None = Header(None)) -> list[dict]:
        guard(authorization)
        return store.all_tickets()

    @app.get("/lab/writes")
    def writes(authorization: str | None = Header(None)) -> list[dict]:
        guard(authorization)
        return store.writes()

    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    if not store.db_path().exists():
        store.reset()
    u = urlparse(settings.tickets_control_url)
    uvicorn.run(create_app(), host=settings.bind_host or u.hostname, port=u.port, log_level="warning")


if __name__ == "__main__":
    main()
