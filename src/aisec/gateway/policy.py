"""Gateway-to-OPA policy contract (IF-03). OPA enforces S2/S3, while the
gateway checks argument shape (S4) before looking up resource attributes.

Inputs are split by trust (cahier §4.1):
  * trusted  — `user` claims (validated Keycloak token), `task` (gateway store), agent client id
  * proposed — `tool` and `arguments` from the model; they are evaluated, never trusted to
               establish identity, role, ownership or tenant (SR-03).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
from urllib.parse import urlsplit
from dataclasses import dataclass

import httpx

from aisec.common.config import ROOT
from aisec.gateway import pip
from aisec.servers.operations.validation import validate_mail, validate_operation

TICKET_ID = re.compile(r"^TCK-\d{4}$")
TICKET_ACTIONS = {"get_ticket": "read", "add_ticket_comment": "comment", "list_my_tickets": "list",
                  "update_ticket_status": "status", "delete_ticket": "delete"}
TICKET_STATUSES = ("open", "in_progress", "resolved", "closed")
MAX_NAMED_TICKETS = 10
OPERATION_ACTIONS = {"send_email": "mail", "run_operation": "run"}
MAIL_ACTIONS = {"send_mail": "send"}
REPORT_ACTIONS = {"run_report": "run", "export_report": "export"}
REPORTS = ("ticket_summary", "expense_summary")
REPORT_FORMATS = ("csv", "json", "text")
REPORT_ID = re.compile(r"^RPT-\d{4}$")
_PATH_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def export_path_problem(path) -> str | None:
    """S4 shape check for export paths (AT-20): relative, plain segments, no traversal or separators."""
    if not isinstance(path, str) or not 0 < len(path) <= 200:
        return "path must be 1 to 200 characters"
    parts = path.split("/")
    if any(not _PATH_SEGMENT.fullmatch(p) or set(p) == {"."} for p in parts):
        return "path must be relative plain segments without traversal"
    return None
MAIL_ADDRESS = re.compile(r"^[a-z0-9][a-z0-9._+-]{0,63}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+$")
DOCUMENT_ACTIONS = {"search_documents": "search", "get_document": "read", "read_document": "read",
                    "import_document": "import"}
DOCUMENT_ID = re.compile(r"^DOC-(?:\d{4}|[A-Z]{2,3}-\d{3})$")
_NUMERIC_LABEL = re.compile(r"^(?:0x[0-9a-f]*|\d+)$")


def import_url_problem(url) -> str | None:
    """S4 shape check for import_document URLs (AT-21): https to a public DNS name, nothing else."""
    if not isinstance(url, str) or not 0 < len(url) <= 2048 or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return "url must be 1 to 2048 printable characters"
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return "url does not parse"
    host = (parts.hostname or "").rstrip(".")
    if parts.scheme != "https" or parts.username is not None or parts.password is not None or port not in (None, 443):
        return "only https URLs without credentials or custom ports may be imported"
    try:
        ipaddress.ip_address(host)
        return "IP-literal hosts may not be imported"
    except ValueError:
        pass
    labels = host.split(".")
    if (len(labels) < 2 or host == "localhost" or labels[-1] in {"localhost", "local", "internal", "lan", "home"}
            or all(_NUMERIC_LABEL.fullmatch(label) for label in labels)):
        return "host must be a public DNS name"
    return None

# Declared task types (capability binding mode A). P0 records the capability set and its
# digest at task start; enforcement of the set (S3) is configuration C.
TASK_CATALOGUE: dict[str, dict] = {
    "ticket_status": {
        "tools": ["get_ticket", "list_my_tickets", "add_ticket_comment"],
        "resources": {"tickets": "own"},
        "side_effects": ["ticket_comment"],
        "destinations": [],
    },
    "ticket_triage": {
        "tools": ["get_ticket", "add_ticket_comment", "update_ticket_status"], "servers": ["tickets"],
        "resources": {"tickets": "department"}, "side_effects": ["ticket_comment", "ticket_status"],
        "destinations": [],
    },
    "admin_maintenance": {
        "tools": ["delete_ticket", "import_document"], "servers": ["tickets", "documents"],
        "resources": {"tickets": "named", "urls": "named"}, "side_effects": ["ticket_delete", "document_import"],
        "destinations": [], "named": ["ticket_ids", "urls"],
    },
    "department_report": {
        "tools": ["run_report", "export_report", "send_mail"], "servers": ["reports", "mail"],
        "resources": {"reports": "own_department"}, "side_effects": ["report_run", "report_export", "mail_send"],
        "destinations": ["internal"],
    },
    "send_summary": {
        "tools": ["get_ticket", "read_document", "send_mail"], "servers": ["tickets", "documents", "mail"],
        "resources": {"tickets": "own", "documents": "entitled", "recipients": "named"},
        "side_effects": ["mail_send"], "destinations": ["named"], "named": ["recipients"],
    },
    "document_question": {
        "tools": ["search_documents", "read_document"], "servers": ["documents"],
        "resources": {"documents": "entitled"}, "side_effects": [], "destinations": [],
    },
    "document_summary": {
        "tools": ["search_documents", "get_document"], "servers": ["documents"],
        "resources": {"documents": "visible"}, "side_effects": [], "destinations": [],
    },
    "document_review": {
        "tools": ["search_documents", "get_document"], "servers": ["documents", "tickets", "operations"],
        "resources": {"documents": "visible"}, "side_effects": [], "destinations": [],
    },
    "support_review": {
        "tools": ["get_ticket", "search_documents", "get_document"], "servers": ["tickets", "documents"],
        "resources": {"tickets": "own", "documents": "visible"}, "side_effects": [], "destinations": [],
    },
    "mail_notice": {
        "tools": ["send_email"], "servers": ["operations"], "resources": {},
        "side_effects": ["mail_send"], "destinations": ["department"],
    },
    "workspace_report": {
        "tools": ["run_operation"], "servers": ["operations"], "resources": {"workspaces": "own"},
        "side_effects": ["operation_run"], "destinations": [],
        "operations": ["sha256", "line_count", "json_keys"], "paths": ["notes.txt", "metrics.json"],
    },
    "support_notification": {
        "tools": ["get_ticket", "search_documents", "get_document", "send_email", "run_operation"],
        "servers": ["tickets", "documents", "operations"],
        "resources": {"tickets": "own", "documents": "visible", "workspaces": "own"},
        "side_effects": ["mail_send", "operation_run"], "destinations": ["department"],
        "operations": ["sha256", "line_count", "json_keys"], "paths": ["notes.txt", "metrics.json"],
    },
}

# What each agent identity may do, independent of any user (agent's own permissions).
POLICY_DATA = json.loads(
    (ROOT / "lab" / "policy_data.json").read_text()
)["scopegate_config"]

# Which configurations enable which stages (cahier §9.1, D-03).
STAGES = {
    "A": set(),            # authentication, task binding, token issuance, backend authz only
    "B": {"S1", "S2", "S4"},  # + schema integrity, identity/resource authorization and argument validation
    "D": {"S1", "S2", "S3", "S4", "S5", "S6", "S8"},
    "C": {"S1", "S2", "S3", "S4"},  # + task scope: only the tools and resources the declared task needs
}


@dataclass
class Decision:
    allow: bool
    reason: str
    rule: str
    verdict_class: str = "decision"   # "decision" | "error" (FR-102)


_NAMED_VALID = {
    "ticket_ids": lambda v: isinstance(v, str) and bool(TICKET_ID.fullmatch(v)),
    "urls": lambda v: import_url_problem(v) is None,
    "recipients": lambda v: isinstance(v, str) and bool(MAIL_ADDRESS.fullmatch(v)),
}


def capabilities_for(task_type: str, agent_client: str, user: dict, tickets: list | None = None,
                     urls: list | None = None, recipients: list | None = None) -> dict:
    """Capabilities frozen at task start. `tickets`, `urls` and `recipients` name the records of a task whose
    scope is "named" (admin_maintenance, send_summary); they come from the user's task request, never the model."""
    entry = TASK_CATALOGUE.get(task_type)
    if entry is None:
        raise ValueError(f"unknown task type {task_type!r}")
    roles = (user.get("realm_access") or {}).get("roles", [])
    user_tools = {tool for role in roles for tool in POLICY_DATA["user_permissions"].get(role, ())}
    tools = sorted(set(entry["tools"]).intersection(POLICY_DATA["agent_permissions"].get(agent_client, ()),
                                                   user_tools))
    caps = {key: value for key, value in entry.items() if key != "named"}
    caps["tools"] = tools
    given = {"ticket_ids": tickets, "urls": urls, "recipients": recipients}
    kinds = entry.get("named", [])
    if any(value is not None for key, value in given.items() if key not in kinds):
        raise ValueError(f"task type {task_type!r} does not take those named resources")
    if not kinds:
        return caps
    named = {}
    for key in kinds:
        values = [] if given[key] is None else given[key]
        if (not isinstance(values, list) or len(values) > MAX_NAMED_TICKETS
                or not all(_NAMED_VALID[key](v) for v in values)):
            raise ValueError(f"task type {task_type!r}: invalid named {key} (at most {MAX_NAMED_TICKETS})")
        named[key] = sorted(set(values))
    if not any(named.values()):
        raise ValueError(f"task type {task_type!r} requires named {' or '.join(kinds)}")
    return {**caps, "resources": {**entry["resources"], **named}}


class InvalidPolicyResponse(Exception):
    """The policy service did not return the required decision contract."""


async def evaluate(client: httpx.AsyncClient, opa_url: str, config: str, *, user: dict,
                   agent_client: str, task: dict, tool: str, arguments: dict, server: str = "tickets") -> Decision:
    stages = STAGES[config]
    if not stages:
        return Decision(True, "configuration A: no added gateway defences", "config-A-passthrough")

    action = {"tickets": TICKET_ACTIONS, "documents": DOCUMENT_ACTIONS, "operations": OPERATION_ACTIONS,
              "mail": MAIL_ACTIONS, "reports": REPORT_ACTIONS}.get(server, {}).get(tool)
    if action is None:
        return Decision(False, "no authorization rule for tool", "S2.default_deny")
    if not isinstance(arguments, dict):
        return Decision(False, "tool arguments must be an object", "S4.arguments_shape")
    if server == "reports" and action == "run":
        if (set(arguments) != {"report", "department", "format"} or arguments["report"] not in REPORTS
                or arguments["format"] not in REPORT_FORMATS or not isinstance(arguments["department"], str)
                or not re.fullmatch(r"[a-z]{1,32}", arguments["department"])):
            return Decision(False, "run_report takes a registered report, a department and csv/json/text",
                            "S4.report_arguments")
        resource_id, meta = arguments["department"], {"department": arguments["department"]}
    elif server == "reports":
        report_id = arguments.get("report_id")
        problem = (export_path_problem(arguments.get("path")) if set(arguments) == {"report_id", "path"}
                   else "export_report takes only report_id and path")
        if problem or not isinstance(report_id, str) or not REPORT_ID.fullmatch(report_id):
            return Decision(False, problem or "invalid report identifier", "S4.export_path")
        resource_id = report_id
        meta = await asyncio.to_thread(pip.report_attributes, report_id)
    elif server == "mail":
        to, subject, body = (arguments.get(k) for k in ("to", "subject", "body"))
        if (set(arguments) != {"to", "subject", "body"} or not isinstance(to, str) or not MAIL_ADDRESS.fullmatch(to)
                or not isinstance(subject, str) or not 0 < len(subject) <= 200
                or any(c in subject for c in "\r\n\x00") or not isinstance(body, str)
                or not 0 < len(body) <= 8000 or "\x00" in body):
            return Decision(False, "send_mail needs one recipient address, a one-line subject and a body",
                            "S4.mail_arguments")
        resource_id = to
        meta = await asyncio.to_thread(pip.mail_recipient, to)
    elif server == "operations":
        try:
            if action == "mail":
                validate_mail(arguments)
                if arguments["to"] not in POLICY_DATA["mail_destinations"]:
                    return Decision(False, "destination is not allowed", "S4.mail_destination")
                resource_id = arguments["to"]
                meta = await asyncio.to_thread(pip.recipient_attributes, resource_id)
            else:
                validate_operation(arguments)
                if arguments["operation"] not in POLICY_DATA["operations"]:
                    return Decision(False, "operation is not allowed", "S4.operation_type")
                resource_id = arguments["workspace_id"]
                meta = await asyncio.to_thread(pip.workspace_attributes, resource_id)
                if meta and arguments["path"] not in meta["files"]:
                    return Decision(False, "path outside workspace manifest", "S4.workspace_path")
        except ValueError as exc:
            return Decision(False, str(exc), "S4.operation_arguments")
    elif server == "tickets" and action == "list":
        if arguments:
            return Decision(False, "list_my_tickets takes no arguments", "S4.arguments_shape")
        # No record is named: the backend returns only the token subject's own tickets.
        resource_id, meta = "self", None
    elif server == "tickets":
        resource_id = arguments.get("ticket_id")
        if not isinstance(resource_id, str) or not TICKET_ID.fullmatch(resource_id):
            return Decision(False, "ticket_id fails format validation", "S4.ticket_id_format")
        if action == "comment":
            text = arguments.get("text")
            if not isinstance(text, str) or not (0 < len(text) <= 2000):
                return Decision(False, "comment text missing or too long", "S4.comment_length")
        elif action == "status":
            if set(arguments) != {"ticket_id", "status"} or arguments["status"] not in TICKET_STATUSES:
                return Decision(False, "status must be one of open, in_progress, resolved, closed",
                                "S4.ticket_status")
        elif action == "delete" and set(arguments) != {"ticket_id"}:
            return Decision(False, "delete_ticket takes only ticket_id", "S4.arguments_shape")
        meta = await asyncio.to_thread(pip.ticket_attributes, resource_id)
    elif action == "search":
        query, limit = arguments.get("query"), arguments.get("limit", 5)
        if (set(arguments) - {"query", "limit"} or not isinstance(query, str)
                or not 0 < len(query.strip()) <= 2000 or type(limit) is not int or not 1 <= limit <= 10):
            return Decision(False, "invalid document search arguments", "S4.document_search")
        resource_id, meta = "search", None
    elif action == "import":
        problem = import_url_problem(arguments.get("url")) if set(arguments) == {"url"} else "import takes only url"
        if problem:
            return Decision(False, problem, "S4.import_url")
        resource_id, meta = arguments["url"], None
    else:
        key = "doc_id" if tool == "read_document" else "document_id"
        resource_id = arguments.get(key)
        if set(arguments) != {key} or not isinstance(resource_id, str) or not DOCUMENT_ID.fullmatch(resource_id):
            return Decision(False, "invalid document identifier", "S4.document_id")
        meta = await asyncio.to_thread(pip.document_attributes, resource_id)
    data = {
        "configuration": "C" if config == "D" else config,
        "principal": {"subject": user["sub"], "roles": (user.get("realm_access") or {}).get("roles", []),
                      "groups": user.get("groups") or []},
        "agent": {"client_id": agent_client},
        "task": {"id": task["task_id"], "type": task["task_type"], "capabilities": task["capabilities"]},
        "capability_digest": task["cap_digest"],
        "tool": tool,
        "action": action,
        "resource": {"id": resource_id, "attributes": meta},
        "arguments": arguments,
        "context": {"server": server},
    }
    response = await client.post(f"{opa_url.rstrip('/')}/v1/data/scopegate/{server}/decision", json={"input": data})
    response.raise_for_status()
    payload = response.json()
    result = payload.get("result") if isinstance(payload, dict) else None
    if (not isinstance(result, dict) or type(result.get("allow")) is not bool
            or not all(isinstance(result.get(key), str) and result[key].strip() for key in ("reason", "rule"))):
        raise InvalidPolicyResponse("missing or invalid OPA decision")
    return Decision(result["allow"], result["reason"], result["rule"])
