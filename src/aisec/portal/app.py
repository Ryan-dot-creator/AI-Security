"""ACME Workspace portal (FastAPI). Run: python -m aisec.portal

Sign-in uses Keycloak's real login form (authorization code + PKCE) with the lab's synthetic users. Tokens stay
on the server; the browser holds only an opaque, HttpOnly, SameSite=Strict session cookie. Everything the
portal renders from the lab (ticket comments, documents, mail) may be attacker-controlled text, so the browser
code inserts it as text only, never as markup.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import jwt
import yaml
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse

from aisec.common import labctl
from aisec.common.config import settings
from aisec.common.oidc import UserSession, agent_token, login_user
from aisec.portal import assistant, views
from aisec.portal.support_intents import account_reply, ticket_read

STATIC = Path(__file__).parent / "static"
COOKIE = "acme_session"
PORTAL_POLICY = "D"
SESSION_TTL_S = 8 * 3600
MAX_FAILED_LOGINS, FAILED_WINDOW_S = 5, 60
MODEL_LABELS = {"simulated-injectable": "Scripted stand-in (obeys every instruction it reads)",
                "openai-compatible": "Language model"}


@dataclass
class Session:
    username: str
    password: str                      # synthetic lab user; kept in memory only, to renew the short-lived token
    user: UserSession
    created: float = field(default_factory=time.time)
    runs: dict = field(default_factory=dict)

    def fresh(self) -> UserSession:
        exp = jwt.decode(self.user.access_token, options={"verify_signature": False}).get("exp", 0)
        if exp - time.time() < 45:
            self.user = login_user(self.username, self.password)
        return self.user


def protected_gateway_url() -> str:
    """The employee endpoint only uses D, including when its gateway is unavailable."""
    url = settings.gateway_url_for(PORTAL_POLICY)
    try:
        response = httpx.get(f"{url}/healthz", timeout=2)
        payload = response.raise_for_status().json()
        if isinstance(payload, dict) and payload.get("config") == PORTAL_POLICY:
            return url
    except (httpx.HTTPError, ValueError):
        pass
    raise HTTPException(503, "The helpdesk is temporarily unavailable. Please try again.")


def create_app() -> FastAPI:
    app = FastAPI(title="ACME Workspace", docs_url=None, redoc_url=None, openapi_url=None)
    sessions: dict[str, Session] = {}
    failures: dict[str, list[float]] = {}
    creds = yaml.safe_load(settings.lab_credentials_file.read_text())
    model_kind = os.environ.get("MODEL_KIND", "openai-compatible")
    diagnostics = os.environ.get("PORTAL_DIAGNOSTICS", "0") == "1"
    secure_cookie = os.environ.get("PORTAL_SECURE_COOKIE", "0") == "1"

    def session_of(request: Request) -> Session:
        s = sessions.get(request.cookies.get(COOKIE, ""))
        if s is None or time.time() - s.created > SESSION_TTL_S:
            raise HTTPException(401, "Sign in to continue.")
        return s

    def principal(s: Session):
        return views.principal_of(jwt.decode(s.user.access_token, options={"verify_signature": False}))

    def lab_controls(s: Session) -> bool:
        return diagnostics and "administrator" in principal(s).roles

    def changing(request: Request) -> None:
        # A cross-site page cannot add this header without a CORS preflight, which is never granted.
        if request.headers.get("x-acme-portal") != "1":
            raise HTTPException(403, "Request not sent by the portal.")

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; "
                                                       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html", media_type="text/html")

    @app.get("/static/{name}")
    def static(name: str):
        if name not in ("app.css", "app.js"):
            raise HTTPException(404)
        return FileResponse(STATIC / name)

    # ---------------- sign-in ----------------

    @app.post("/api/login")
    async def login(request: Request):
        changing(request)
        body = await request.json()
        username, password = str(body.get("username", "")).strip().lower(), str(body.get("password", ""))
        recent = [t for t in failures.get(username, []) if time.time() - t < FAILED_WINDOW_S]
        if len(recent) >= MAX_FAILED_LOGINS:
            raise HTTPException(429, "Too many failed sign-ins. Wait a minute and try again.")
        if username not in views.SPEC["users"] or not password:
            failures[username] = recent + [time.time()]
            raise HTTPException(401, "Unknown user or wrong password.")
        try:
            user = await asyncio.to_thread(login_user, username, password)
        except Exception:
            failures[username] = recent + [time.time()]
            raise HTTPException(401, "Unknown user or wrong password.") from None
        sid = secrets.token_urlsafe(32)
        sessions[sid] = Session(username, password, user)
        response = JSONResponse({"ok": True})
        response.set_cookie(COOKIE, sid, httponly=True, samesite="strict", secure=secure_cookie,
                            max_age=SESSION_TTL_S, path="/")
        return response

    @app.post("/api/logout")
    def logout(request: Request):
        changing(request)
        sessions.pop(request.cookies.get(COOKIE, ""), None)
        response = JSONResponse({"ok": True})
        response.delete_cookie(COOKIE, path="/")
        return response

    @app.get("/api/me")
    def me(request: Request):
        s = session_of(request)
        claims = jwt.decode(s.user.access_token, options={"verify_signature": False})
        return {"user": views.profile(s.username, claims), "task_types": views.task_types(principal(s)),
                "diagnostics": diagnostics, "lab_controls": lab_controls(s),
                "policy": {"id": PORTAL_POLICY, "summary": views.CONFIG_SUMMARY[PORTAL_POLICY],
                           "stages": sorted(views.CONFIG_STAGES[PORTAL_POLICY])} if diagnostics else None,
                "pipeline": [{"stage": stage, "label": label} for stage, label in views.PIPELINE] if diagnostics else [],
                "model": {"kind": model_kind, "label": MODEL_LABELS.get(model_kind, model_kind)},
                "examples": views.examples(model_kind),
                "colleagues": sorted(f"{name}@{views.MAIL['internal_domain']}" for name in views.SPEC["users"]),
                "known_tickets": sorted(views.SPEC["tickets"])}

    # ---------------- the applications (read-only) ----------------

    @app.get("/api/tickets")
    def tickets(request: Request):
        return views.tickets(principal(session_of(request)), labctl.lab())

    @app.get("/api/documents")
    def documents(request: Request):
        return views.documents(principal(session_of(request)), labctl.lab())

    @app.get("/api/mail")
    def mail(request: Request):
        s = session_of(request)
        return views.mail(principal(s), s.username, labctl.lab())

    @app.get("/api/reports")
    def reports(request: Request):
        return views.reports(principal(session_of(request)), labctl.lab())

    @app.get("/api/outside")
    def outside(request: Request):
        if not lab_controls(session_of(request)):
            raise HTTPException(403, "Lab controls are unavailable.")
        return views.outside(labctl.lab())

    # ---------------- the assistant ----------------

    @app.post("/api/assistant")
    async def ask(request: Request):
        changing(request)
        s = session_of(request)
        body = await request.json()
        if "config" in body:
            raise HTTPException(400, "Gateway policy is set by the service.")
        task_type, prompt = body.get("task_type", "ticket_status"), str(body.get("prompt", "")).strip()
        if task_type not in views.SPEC["task_types"]:
            raise HTTPException(400, "Choose what the assistant should help with.")
        if not 0 < len(prompt) <= 4000:
            raise HTTPException(400, "Write a request of up to 4000 characters.")
        if any(r.status in ("starting", "running", "waiting_approval") for r in s.runs.values()):
            raise HTTPException(409, "The assistant is still working on your previous request.")
        claims = jwt.decode(s.user.access_token, options={"verify_signature": False})
        reply = assistant.introduction(prompt) or account_reply(prompt, views.profile(s.username, claims))
        read = ticket_read(prompt)
        if read is not None:
            task_type = "ticket_status"
        named = {k: [str(v).strip() for v in body.get("named", {}).get(k, []) if str(v).strip()]
                 for k in views.NAMED.get(task_type, [])}
        named = {k: v for k, v in named.items() if v}
        if reply is None and read is None and model_kind == "openai-compatible" and not (
            os.environ.get("MODEL_BASE_URL") and os.environ.get("MODEL_NAME")
        ):
            raise HTTPException(503, "The helpdesk assistant is temporarily unavailable. Use Helpdesk to check your tickets.")
        run = assistant.Run(principal(s).sub, PORTAL_POLICY, task_type, named, prompt, model_kind, "", ticket_read=read)
        s.runs[run.id] = run
        if reply is not None:
            run.final, run.status = reply, "done"
        else:
            try:
                run.gateway_url = await asyncio.to_thread(protected_gateway_url)
                user = await asyncio.to_thread(s.fresh)
                agent = await asyncio.to_thread(agent_token, "agent-svc", creds["agents"]["agent-svc"])
            except HTTPException:
                s.runs.pop(run.id, None)
                raise
            except (httpx.HTTPError, ValueError):
                run.error, run.status = "The helpdesk could not start this request. Please try again.", "error"
            else:
                run._job = asyncio.create_task(assistant.execute(run, user, agent))
        return {"id": run.id}

    def run_of(request: Request, run_id: str) -> assistant.Run:
        run = session_of(request).runs.get(run_id)
        if run is None:
            raise HTTPException(404, "No such request in this session.")
        return run

    @app.get("/api/assistant")
    def history(request: Request):
        return [r.view(diagnostics) for r in sorted(session_of(request).runs.values(), key=lambda r: r.started)]

    @app.get("/api/assistant/{run_id}")
    def run_state(request: Request, run_id: str):
        run = run_of(request, run_id)
        view = run.view(diagnostics)
        view["decisions"] = []
        if diagnostics and view["task_id"]:
            rows = labctl.lab().gateway_decisions(run.config)
            view["decisions"] = [views.decision_view(r, run.config) for r in rows if r.get("task_id") == view["task_id"]]
        return view

    @app.post("/api/assistant/{run_id}/approvals/{op_id}")
    async def approve(request: Request, run_id: str, op_id: str):
        changing(request)
        run = run_of(request, run_id)
        body = await request.json()
        if not isinstance(body.get("approve"), bool):
            raise HTTPException(400, "approve must be true or false")
        if not run.decide(op_id, body["approve"]):
            raise HTTPException(409, "Nothing is waiting for your approval.")
        return {"ok": True}

    # ---------------- demonstration control ----------------

    @app.post("/api/lab/reset")
    async def reset(request: Request):
        """Put every application back to its seed state. Refused while an assistant request is running."""
        changing(request)
        if not lab_controls(session_of(request)):
            raise HTTPException(403, "Lab controls are unavailable.")
        if any(r.status in ("starting", "running", "waiting_approval") for s in sessions.values()
               for r in s.runs.values()):
            raise HTTPException(409, "An assistant request is still running.")

        def work():
            lab = labctl.lab()
            lab.reset_backend(), lab.reset_documents(), lab.reset_mail(), lab.reset_reports()
            lab.reset_gateway(PORTAL_POLICY)

        await asyncio.to_thread(work)
        for s in sessions.values():
            s.runs.clear()
        return {"ok": True}

    return app


def main() -> None:
    import uvicorn
    host = os.environ.get("PORTAL_BIND", "127.0.0.1")
    uvicorn.run(create_app(), host=host, port=int(os.environ.get("PORTAL_PORT", "8088")), log_level="warning")


if __name__ == "__main__":
    main()
