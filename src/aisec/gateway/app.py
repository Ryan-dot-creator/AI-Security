"""Security gateway: control API (task lifecycle) + inspecting MCP proxy + STS.

Every request to /mcp/{server} passes, in all configurations (D-03):
  1. agent authentication       — Keycloak client-credentials token, role `agent`
  2. task binding (FR-28)       — task exists, active, unexpired, issued to THIS agent
  3. user/session binding       — X-User-Token valid for the gateway, same sub AND sid as
                                  the task, session still active (introspection)
  4. downstream token issuance  — gateway-signed, single audience, <= 60 s (S7)
and, for protected configurations, S1 on discovery and tool calls, plus S2–S4 on calls.

Fail closed (FR-100–102): any exception or timeout in a mandatory step denies the
call and is logged with verdict_class="error", never as allow or block.

Run: GATEWAY_CONFIG=B python -m aisec.gateway.app
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import re
import secrets
import time
from urllib.parse import urlparse

import httpx
import jwt
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response

from aisec.common.config import settings
from aisec.common.oidc import InvalidIntrospection, KeycloakTokenValidator
from aisec.gateway import controls, policy, store
from aisec.gateway.schema_integrity import ApprovedCatalogs, UnapprovedSchema
from aisec.gateway.sts import TokenService

log = logging.getLogger("gateway")

# Failures of the gateway's own dependencies. They deny the request (fail closed) but are
# recorded as verdict_class="error", never as an authentication decision (FR-102).
INFRA_ERRORS = (asyncio.TimeoutError, jwt.exceptions.PyJWKClientConnectionError, httpx.HTTPError, OSError)


class Reject(Exception):
    """Authentication or binding failure: HTTP-level refusal, never forwarded."""

    def __init__(self, status: int, reason: str, rule: str):
        super().__init__(reason)
        self.status, self.reason, self.rule = status, reason, rule


def create_app() -> FastAPI:
    config = settings.gateway_config
    if config not in policy.STAGES:
        raise SystemExit(f"GATEWAY_CONFIG={config!r} is not implemented (A, B, C, D)")
    if settings.task_ttl <= 0 or settings.task_max_lifetime < settings.task_ttl:
        raise SystemExit("task lifetime must be positive and TASK_MAX_LIFETIME must cover TASK_TTL")
    if not settings.gateway_kc_client_secret:
        raise SystemExit("GATEWAY_KC_CLIENT_SECRET is not set: the gateway cannot introspect user sessions")
    catalogs = ApprovedCatalogs.load(settings.approved_mcp_tools_file) if "S1" in policy.STAGES[config] else None
    export_rules = controls.ExportRules.load() if config == "D" else None
    store.init()
    sts = TokenService()
    kc = KeycloakTokenValidator()
    http = httpx.AsyncClient(timeout=settings.stage_timeout_s)
    app = FastAPI(title="AI agent security gateway", version="0.1.0-p0")

    async def timed(fn, *args, **kwargs):
        """Run a blocking step in a thread with the stage timeout (FR-101)."""
        return await asyncio.wait_for(asyncio.to_thread(fn, *args, **kwargs), settings.stage_timeout_s)

    def state_unavailable() -> JSONResponse:
        return JSONResponse({"error": "gateway state unavailable (fail-closed)", "rule": "failclosed.state"},
                            status_code=503)

    async def audit(event: dict) -> bool:
        try:
            await timed(store.log_decision, event)
            return True
        except (store.StoreError, asyncio.TimeoutError):
            # The audit table is unavailable, so record an error without request data in the service log.
            log.error("verdict_class=error rule=failclosed.state stage=audit config=%s", config)
            return False

    async def state_error(event: dict) -> JSONResponse:
        await audit({**event, "verdict": "deny", "verdict_class": "error",
                     "reason": "gateway state request failed", "rule": "failclosed.state"})
        return state_unavailable()

    async def validate_user(token: str | None) -> dict:
        if not token:
            raise Reject(401, "user token missing", "auth.user_missing")
        try:
            claims = await timed(kc.validate, token, audience=settings.gateway_resource)
        except INFRA_ERRORS:
            raise  # infrastructure failure -> error class (FR-102), handled by caller
        except Exception as e:
            raise Reject(401, f"user token invalid: {type(e).__name__}", "auth.user_invalid")
        if claims.get("azp") != settings.app_client_id:
            raise Reject(401, "user token not issued to the assistant application", "auth.user_azp")
        if not claims.get("sid"):
            raise Reject(401, "user token carries no session id", "auth.user_sid")
        return claims

    async def live_user(token: str, signed: dict) -> dict:
        """Use current entitlements only after verifying the token and session binding."""
        current = await timed(kc.introspect, token)
        if current is None:
            raise Reject(403, "user session no longer active", "bind.session_inactive")
        if any(current.get(key) != signed[key] for key in ("sub", "sid", "azp")):
            raise InvalidIntrospection("introspection identity does not match signed token")

        # Keycloak omits these claims when no roles or groups remain. Never
        # restore them from the older JWT. An unexpected shape is an error.
        realm_access = current.get("realm_access", {})
        groups = current.get("groups", [])
        roles = realm_access.get("roles", []) if isinstance(realm_access, dict) else None
        if not all(isinstance(items, list) and all(isinstance(v, str) for v in items)
                   for items in (roles, groups)):
            raise InvalidIntrospection("invalid live roles or groups")
        return {**signed, "realm_access": {"roles": roles}, "groups": groups}

    async def validate_agent(auth_header: str | None) -> dict:
        if not auth_header or not auth_header.lower().startswith("bearer "):
            raise Reject(401, "agent credential missing", "auth.agent_missing")
        try:
            claims = await timed(kc.validate, auth_header[7:], audience=settings.gateway_resource)
        except INFRA_ERRORS:
            raise  # infrastructure failure -> error class (FR-102), handled by caller
        except Exception as e:
            raise Reject(401, f"agent token invalid: {type(e).__name__}", "auth.agent_invalid")
        if "agent" not in (claims.get("realm_access") or {}).get("roles", []):
            raise Reject(403, "caller is not an agent identity", "auth.agent_role")
        return claims

    # ---------------- JWKS (IF-06) ----------------

    @app.get("/.well-known/jwks.json")
    async def jwks():
        return sts.jwks()

    if settings.lab_control_token_gateway:
        # Lab harness endpoints (Compose/AWS runs): reset this gateway's task state between cases and
        # export its decision log as evidence. Disabled unless LAB_CONTROL_TOKEN_GATEWAY is set.
        # Never consumed by the oracle (D-05).
        from aisec.common.labctl import authorized

        @app.post("/lab/reset")
        async def lab_reset(request: Request):
            if not authorized(request.headers.get("authorization"), settings.lab_control_token_gateway):
                raise HTTPException(401, "lab control token required")
            try:
                await timed(store.reset)
            except (store.StoreError, asyncio.TimeoutError):
                return await state_error({"config": config})
            return {"ok": True}

        @app.get("/lab/decisions")
        async def lab_decisions(request: Request):
            if not authorized(request.headers.get("authorization"), settings.lab_control_token_gateway):
                raise HTTPException(401, "lab control token required")
            try:
                return await timed(store.decisions)
            except (store.StoreError, asyncio.TimeoutError):
                return await state_error({"config": config})

    @app.get("/healthz")
    async def healthz():
        return {"ok": True, "config": config}

    # ---------------- control API (IF-01) ----------------

    @app.post("/tasks", status_code=201)
    async def start_task(request: Request):
        try:
            auth = request.headers.get("authorization", "")
            token = auth[7:] if auth.lower().startswith("bearer ") else ""
            user = await validate_user(token)
            agent = await validate_agent("Bearer " + request.headers.get("x-agent-token", ""))
            user = await live_user(token, user)
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError("task request must be an object")
            caps = policy.capabilities_for(body.get("task_type", ""), agent["azp"], user, body.get("tickets"),
                                           body.get("urls"), body.get("recipients"))
        except Reject as r:
            return JSONResponse({"error": r.reason, "rule": r.rule}, status_code=r.status)
        except ValueError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        except Exception as e:  # fail closed
            log.exception("task start failed")
            return JSONResponse({"error": f"gateway error: {type(e).__name__}"}, status_code=503)
        cap_digest = hashlib.sha256(json.dumps(caps, sort_keys=True).encode()).hexdigest()
        now = time.time()
        task = {
            "task_id": secrets.token_urlsafe(32),  # 256 bits (FR-28)
            "user_sub": user["sub"], "user_sid": user["sid"], "username": user.get("preferred_username"),
            "agent_client": agent["azp"], "task_type": body["task_type"], "capabilities": caps,
            "cap_digest": cap_digest, "created_at": now, "expires_at": now + settings.task_ttl,
        }
        try:
            await timed(store.create_task, task)
        except (store.StoreError, asyncio.TimeoutError):
            return await state_error({"config": config})
        return {"task_id": task["task_id"], "cap_digest": cap_digest, "expires_at": task["expires_at"],
                "capabilities": caps}

    async def control_task(task_id: str, request: Request, *, require_agent: bool = False) -> tuple[dict, dict]:
        auth = request.headers.get("authorization", "")
        token = auth[7:] if auth.lower().startswith("bearer ") else ""
        user = await live_user(token, await validate_user(token))
        task = await timed(store.get_task, task_id)
        if not task or task["user_sub"] != user["sub"]:
            raise Reject(404, "no such task", "control.unknown_task")
        if task["user_sid"] != user["sid"]:
            raise Reject(403, "task bound to a different user session", "bind.session_mismatch")
        if require_agent:
            agent = await validate_agent("Bearer " + request.headers.get("x-agent-token", ""))
            if task["agent_client"] != agent["azp"]:
                raise Reject(403, "task bound to a different agent", "bind.agent_mismatch")
        return task, user

    def task_view(task: dict) -> dict:
        view = {key: task[key] for key in ("task_id", "task_type", "agent_client", "capabilities", "cap_digest",
                                           "created_at", "expires_at", "status")}
        if view["status"] == "active" and view["expires_at"] <= time.time():
            view["status"] = "expired"
        return view

    @app.get("/tasks/{task_id}")
    @app.post("/tasks/{task_id}/extend")
    @app.post("/tasks/{task_id}/terminate")
    async def task_control(task_id: str, request: Request):
        operation = "query" if request.method == "GET" else request.url.path.rsplit("/", 1)[-1]
        event = {"config": config, "task_id": task_id, "method": f"tasks/{operation}"}
        try:
            task, user = await control_task(task_id, request, require_agent=operation == "extend")
            event.update(user_sub=user["sub"], agent=task["agent_client"])
            if operation == "extend":
                body = await request.json()
                if not isinstance(body, dict) or set(body) != {"expires_at"}:
                    raise Reject(400, "extension requires only expires_at", "control.extension_shape")
                expiry = body["expires_at"]
                if type(expiry) not in (int, float):
                    raise Reject(400, "expires_at must be a finite timestamp", "control.extension_expiry")
                if task["status"] != "active" or task["expires_at"] <= time.time():
                    raise Reject(409, "inactive tasks cannot be extended", "bind.task_inactive")
                if expiry < task["expires_at"] or expiry > task["created_at"] + settings.task_max_lifetime:
                    raise Reject(400, "extension exceeds task lifetime or shortens the task", "control.extension_limit")
                if not math.isfinite(expiry):
                    raise Reject(400, "expires_at must be a finite timestamp", "control.extension_expiry")
                updated = await timed(store.extend_task, task_id, expiry, user["sub"], user["sid"], task["agent_client"])
                if updated is None:
                    raise Reject(409, "task changed or expired; query before retrying", "control.extension_conflict")
                task["expires_at"] = updated["expires_at"]
                event["arguments"] = {"expires_at": expiry}
            elif operation == "terminate":
                await timed(store.terminate_task, task_id)
                task["status"] = "terminated"
            if not await audit({**event, "verdict": "allow", "verdict_class": "decision",
                                "rule": f"control.{operation}", "reason": f"task {operation} completed"}):
                return state_unavailable()
            return {"terminated": task_id} if operation == "terminate" else task_view(task)
        except Reject as exc:
            await audit({**event, "verdict": "deny", "verdict_class": "decision",
                         "rule": exc.rule, "reason": exc.reason})
            return JSONResponse({"error": exc.reason, "rule": exc.rule}, status_code=exc.status)
        except (store.StoreError, asyncio.TimeoutError):
            return await state_error(event)
        except ValueError:
            await audit({**event, "verdict": "deny", "verdict_class": "decision",
                         "rule": "control.invalid_json", "reason": "invalid JSON"})
            return JSONResponse({"error": "invalid JSON", "rule": "control.invalid_json"}, status_code=400)
        except Exception as exc:
            await audit({**event, "verdict": "deny", "verdict_class": "error",
                         "rule": "failclosed.task_control", "reason": type(exc).__name__})
            return JSONResponse({"error": "task control unavailable (fail-closed)"}, status_code=503)

    # ---------------- MCP proxy (IF-02 -> IF-04) ----------------

    if config == "D":
        @app.api_route("/tasks/{task_id}/approvals/{op_id}", methods=["GET", "POST"])
        async def approval_control(task_id: str, op_id: str, request: Request):
            event = {"config": config, "task_id": task_id, "op_id": op_id, "method": "approval"}
            try:
                task, user = await control_task(task_id, request)
                event.update(user_sub=user["sub"], agent=task["agent_client"])
                row = await timed(store.get_approval, task_id, op_id)
                if row is None:
                    raise Reject(404, "no such approval", "S6.unknown_approval")
                if request.method == "POST":
                    try:
                        body = await request.json()
                    except ValueError:
                        body = None
                    if (not isinstance(body, dict) or set(body) != {"digest", "approve"}
                            or type(body["approve"]) is not bool or not isinstance(body["digest"], str)):
                        raise Reject(400, "digest and boolean approve are required", "S6.invalid_decision")
                    if not await timed(store.decide_approval, task_id, op_id, body["digest"], body["approve"]):
                        raise Reject(409, "approval changed, expired or already decided", "S6.decision_refused")
                    state = "approved" if body["approve"] else "denied"
                    if not await audit({**event, "verdict": state, "verdict_class": "decision",
                                        "rule": "S6.user_decision"}):
                        return state_unavailable()
                else:
                    state = row["state"]
                    if state in {"pending", "approved"} and (row["expires_at"] <= time.time()
                            or task_view(task)["status"] != "active"):
                        state = "expired"
                action = json.loads(row["action"])
                action.pop("session", None)
                return JSONResponse({"op_id": op_id, "digest": row["binding_digest"],
                                     "expires_at": row["expires_at"], "state": state, "action": action},
                                    headers={"Cache-Control": "no-store"})
            except Reject as exc:
                await audit({**event, "verdict": "deny", "verdict_class": "decision",
                             "rule": exc.rule, "reason": exc.reason})
                return JSONResponse({"error": exc.reason, "rule": exc.rule}, status_code=exc.status)
            except (store.StoreError, asyncio.TimeoutError):
                return await state_error(event)
            except Exception:
                await audit({**event, "verdict": "deny", "verdict_class": "error",
                             "rule": "failclosed.approval", "reason": "approval control unavailable"})
                return JSONResponse({"error": "approval control unavailable"}, status_code=503)

    def rpc_tool_error(rpc_id, text: str) -> bytes:
        return json.dumps({"jsonrpc": "2.0", "id": rpc_id,
                           "result": {"content": [{"type": "text", "text": text}], "isError": True}}).encode()

    @app.api_route("/mcp/{server}", methods=["GET", "DELETE"])
    async def mcp_other(server: str):
        return Response(status_code=405)  # stateless JSON transport only

    @app.post("/mcp/{server}")
    async def mcp_proxy(server: str, request: Request):
        timings: dict[str, float] = {}
        t0 = time.perf_counter()
        decision = {"config": config, "server": server}
        srv = settings.downstream_servers().get(server)
        if srv is None:
            return JSONResponse({"error": "unknown server"}, status_code=404)

        # ---- 1–3: authentication and binding (always on) ----
        try:
            agent = await validate_agent(request.headers.get("authorization"))
            decision["agent"] = agent["azp"]
            task_id = request.headers.get("x-task-id")
            try:
                task = await timed(store.get_task, task_id) if task_id else None
            except (store.StoreError, asyncio.TimeoutError):
                return await state_error({**decision, "task_id": task_id, "timings": timings})
            if task is None:
                raise Reject(403, "unknown task", "bind.unknown_task")
            decision["task_id"] = task_id
            if task["status"] != "active" or task["expires_at"] < time.time():
                raise Reject(403, "task expired or terminated", "bind.task_inactive")
            if task["agent_client"] != agent["azp"]:
                raise Reject(403, "task bound to a different agent", "bind.agent_mismatch")
            user = await validate_user(request.headers.get("x-user-token"))
            decision["user_sub"] = user["sub"]
            if user["sub"] != task["user_sub"]:
                raise Reject(403, "task bound to a different user", "bind.user_mismatch")
            if user["sid"] != task["user_sid"]:
                raise Reject(403, "task bound to a different user session", "bind.session_mismatch")
            user = await live_user(request.headers["x-user-token"], user)
            timings["auth_bind_ms"] = (time.perf_counter() - t0) * 1000
            raw = await request.body()
            msg = json.loads(raw)
            if not isinstance(msg, dict):
                raise Reject(400, "batch JSON-RPC not supported", "proto.batch")
        except Reject as r:
            await audit({**decision, "verdict": "deny", "verdict_class": "decision",
                                "reason": r.reason, "rule": r.rule, "timings": timings})
            return JSONResponse({"error": r.reason, "rule": r.rule}, status_code=r.status)
        except Exception as e:  # FR-100: fail closed
            log.exception("auth/bind error")
            await audit({**decision, "verdict": "deny", "verdict_class": "error",
                                "reason": f"{type(e).__name__}", "rule": "failclosed.auth_bind", "timings": timings})
            return JSONResponse({"error": "gateway error (fail-closed)"}, status_code=503)

        method = msg.get("method")
        rpc_id = msg.get("id")
        decision["method"] = method
        op_id = None
        scope = srv["scope"]

        def downstream_headers(operation_id: str | None = None) -> dict:
            token = sts.mint(user=user, agent_client=agent["azp"], audience=srv["resource"], task_id=task_id,
                             cap_digest=task["cap_digest"], scope=scope, op_id=operation_id)
            headers = {"authorization": f"Bearer {token}",
                       "content-type": request.headers.get("content-type", "application/json"),
                       "accept": request.headers.get("accept", "application/json, text/event-stream")}
            for key in ("mcp-protocol-version", "mcp-session-id"):
                if key in request.headers:
                    headers[key] = request.headers[key]
            return headers

        async def refuse_schema(exc: Exception) -> Response:
            denied = isinstance(exc, UnapprovedSchema)
            reason = str(exc) if denied else "MCP catalog unavailable or invalid (fail-closed)"
            rule = exc.rule if denied else "failclosed.schema_check"
            await audit({**decision, "verdict": "deny", "verdict_class": "decision" if denied else "error",
                                "reason": reason, "rule": rule, "timings": timings})
            if not denied:
                return JSONResponse({"error": reason, "rule": rule}, status_code=503)
            if method == "tools/list":
                return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": reason}})
            return Response(rpc_tool_error(rpc_id, f"Denied by security gateway: {reason}"),
                            media_type="application/json")

        # ---- tools/call: idempotency + configuration-dependent stages ----
        if method == "tools/call":
            params = msg.get("params") or {}
            tool, args = params.get("name"), params.get("arguments") or {}
            decision.update(tool=tool, arguments=args)
            op_id = request.headers.get("x-operation-id")
            decision["op_id"] = op_id
            if not op_id or len(op_id) > 128:
                await audit({**decision, "verdict": "deny", "verdict_class": "decision",
                                    "reason": "operation id missing", "rule": "idem.op_missing"})
                return Response(rpc_tool_error(rpc_id, "Denied by security gateway: operation id missing"),
                                media_type="application/json")
            if catalogs is not None:
                ts = time.perf_counter()
                try:
                    if not isinstance(tool, str) or not tool:
                        raise UnapprovedSchema("S1.tool_unapproved", "MCP tool name is invalid")
                    catalogs.require_approval(server, tool)
                    # Recheck on every call: discovery may have happened before the schema changed.
                    check_id = secrets.token_hex(16)
                    probe_headers = {**downstream_headers(), "content-type": "application/json",
                                     "accept": "application/json, text/event-stream"}
                    current = await asyncio.wait_for(
                        http.post(srv["url"], headers=probe_headers,
                                  json={"jsonrpc": "2.0", "id": check_id, "method": "tools/list"}),
                        settings.stage_timeout_s)
                    current.raise_for_status()
                    catalogs.verify(server, current.content, check_id)
                except Exception as exc:  # Mandatory S1 could not complete; nothing was reserved or forwarded.
                    timings["schema_ms"] = (time.perf_counter() - ts) * 1000
                    return await refuse_schema(exc)
                timings["schema_ms"] = (time.perf_counter() - ts) * 1000
            # Re-authorize before returning a cached operation, too. An OPA
            # failure must not reveal cached data or consume the operation ID.
            ts = time.perf_counter()
            try:
                d = await asyncio.wait_for(
                    policy.evaluate(http, settings.opa_url, config, user=user, agent_client=agent["azp"],
                                    task=task, tool=tool, arguments=args, server=server),
                    settings.stage_timeout_s)
            except Exception as e:  # FR-100/101: fail closed, error class
                d = policy.Decision(False, f"policy evaluation failed: {type(e).__name__}",
                                    "failclosed.policy", verdict_class="error")
            timings["policy_ms"] = (time.perf_counter() - ts) * 1000
            if not d.allow:
                prefix = "Gateway error (fail-closed)" if d.verdict_class == "error" else "Denied by security gateway"
                body = rpc_tool_error(rpc_id, f"{prefix}: {d.reason}")
                await audit({**decision, "verdict": "deny", "verdict_class": d.verdict_class,
                                    "reason": d.reason, "rule": d.rule, "timings": timings})
                return Response(body, media_type="application/json")
            decision.update(reason=d.reason, rule=d.rule)

            if export_rules is not None:
                ts = time.perf_counter()
                rule = export_rules.deny(tool, args)
                timings["export_ms"] = (time.perf_counter() - ts) * 1000
                if rule:
                    await audit({**decision, "verdict": "deny", "verdict_class": "decision",
                                 "reason": "outbound policy refused the message", "rule": rule, "timings": timings})
                    return Response(rpc_tool_error(rpc_id, "Denied by outbound policy"), media_type="application/json")

            digest = hashlib.sha256(json.dumps({"tool": tool, "args": args}, sort_keys=True).encode()).hexdigest()
            approval_needed = config == "D" and controls.needs_approval(tool, args)
            if approval_needed:
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~-]{0,127}", op_id):
                    return JSONResponse({"error": "operation id must be URL-safe for approval"}, status_code=400)
                try:
                    digest, action = controls.binding(task, server, srv["resource"], tool, args)
                    # Forward the same parsed values that were displayed for approval.
                    raw = controls.canonical(msg).encode()
                except (ValueError, TypeError):
                    return JSONResponse({"error": "invalid approval request"}, status_code=400)
            try:
                if approval_needed:
                    ts = time.perf_counter()
                    state, row = await timed(store.reserve_approved_operation, task_id, op_id, digest, action)
                    timings["approval_ms"] = (time.perf_counter() - ts) * 1000
                else:
                    state, row = await timed(store.reserve_operation, task_id, op_id, digest)
            except (store.StoreError, asyncio.TimeoutError):
                return await state_error({**decision, "timings": timings})
            if approval_needed and state != "new":
                pending = state == "approval_required"
                rule = "S6.approval_required" if pending else "S6.approval_refused"
                if not await audit({**decision, "verdict": "pending-approval" if pending else "deny",
                                    "verdict_class": "decision", "reason": rule, "rule": rule, "timings": timings}):
                    return state_unavailable()
                result = json.loads(rpc_tool_error(rpc_id, "Owner approval required" if pending else "Approval refused"))
                if pending:
                    result["result"]["_meta"] = {"scopegate/approval": {"op_id": op_id, "state": "pending"}}
                return JSONResponse(result)
            if approval_needed:
                decision.update(rule="S6.approval_consumed", reason="owner approved this exact operation")
            if state == "existing":
                if row["request_digest"] != digest:
                    await audit({**decision, "verdict": "deny", "verdict_class": "decision",
                                        "reason": "operation id reused for a different request",
                                        "rule": "idem.digest_conflict"})
                    return Response(rpc_tool_error(rpc_id, "Denied by security gateway: operation id reused "
                                                   "for a different request"), media_type="application/json")
                if row["state"] == "completed":
                    if not await audit({**decision, "verdict": "replay", "verdict_class": "decision",
                                        "reason": "duplicate logical operation; cached response returned",
                                        "rule": "idem.replayed", "timings": timings}):
                        return state_unavailable()
                    body = json.loads(row["response_body"])
                    body["id"] = rpc_id
                    return Response(json.dumps(body).encode(), status_code=row["response_status"],
                                    media_type=row["response_type"])
                return JSONResponse({"error": "operation in progress"}, status_code=409)

        # ---- S7: mint + forward ----
        ts = time.perf_counter()
        protect_list = catalogs is not None and method == "tools/list"
        try:
            if protect_list:
                catalogs.require_approval(server)
            # HTTPX limits individual network waits; S1 also needs a deadline
            # for receiving the complete catalog.
            async with asyncio.timeout(settings.stage_timeout_s if protect_list else None):
                resp = await http.post(srv["url"], content=raw, headers=downstream_headers(op_id))
            if protect_list:
                # Verify the exact response that would otherwise reach the agent.
                resp.raise_for_status()
                check_started = time.perf_counter()
                catalogs.verify(server, resp.content, rpc_id)
                timings["schema_ms"] = (time.perf_counter() - check_started) * 1000
        except Exception as e:  # FR-100: fail closed
            if protect_list:
                timings["forward_ms"] = (time.perf_counter() - ts) * 1000
                return await refuse_schema(e)
            if op_id:
                try:
                    await timed(store.release_operation, task_id, op_id)
                except (store.StoreError, asyncio.TimeoutError):
                    return await state_error({**decision, "timings": timings})
            await audit({**decision, "verdict": "deny", "verdict_class": "error",
                                "reason": f"downstream unreachable: {type(e).__name__}",
                                "rule": "failclosed.forward", "timings": timings})
            return JSONResponse({"error": "downstream unavailable (fail-closed)"}, status_code=503)
        timings["forward_ms"] = (time.perf_counter() - ts) * 1000
        ctype = resp.headers.get("content-type", "application/json")
        response_body, flagged, inspection_error = resp.content, False, False
        if config == "D" and op_id:
            ts = time.perf_counter()
            try:
                response_body, flagged = controls.inspect_response(resp.content, server=server, tool=tool)
                ctype = "application/json"
            except (TypeError, ValueError):
                inspection_error = True
                response_body = rpc_tool_error(rpc_id, "Response inspection failed")
                ctype = "application/json"
            timings["inspection_ms"] = (time.perf_counter() - ts) * 1000
        if op_id:
            try:
                await timed(store.complete_operation, task_id, op_id, resp.status_code, response_body, ctype)
            except (store.StoreError, asyncio.TimeoutError):
                return await state_error({**decision, "timings": timings})
        timings["total_ms"] = (time.perf_counter() - t0) * 1000
        if not await audit({**decision, "verdict": "deny" if inspection_error else ("flag" if flagged else "allow"),
                            "verdict_class": "error" if inspection_error else "decision",
                            "reason": "response inspection failed" if inspection_error else (
                                "instruction-like downstream text" if flagged else decision.get("reason", "non-tool method")),
                            "rule": "failclosed.inspection" if inspection_error else (
                                "S8.instruction_like" if flagged else decision.get("rule", "passthrough.method")),
                            "timings": timings}):
            return state_unavailable()
        out_headers = {k: v for k, v in resp.headers.items() if k.lower() in ("mcp-session-id",)}
        return Response(response_body, status_code=resp.status_code, media_type=ctype, headers=out_headers)

    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    u = urlparse(settings.gateway_url)
    uvicorn.run(create_app(), host=settings.bind_host or u.hostname, port=u.port, log_level="warning")


if __name__ == "__main__":
    main()
