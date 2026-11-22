"""Resolve common, unambiguous helpdesk requests without model inference."""

import json
import re
from dataclasses import dataclass

ROLE_LABELS = {"employee": "Employee", "support_analyst": "Support analyst", "administrator": "Administrator"}
TICKET_QUERY = re.compile(
    r"(?:(?:what(?: is|'s) the status of|status of|check|show(?: me)?|look up) "
    r"(?:(?:my )?ticket )?)?(tck-[0-9]{4})"
)


def compact(prompt: str) -> str:
    return " ".join(prompt.casefold().replace("’", "'").strip().rstrip(".?!").split())


def account_reply(prompt: str, profile: dict) -> str | None:
    words = " ".join(re.sub(r"[^\w\s']", " ", compact(prompt)).split())
    if words not in {
        "who am i", "who am i and what is my role", "what is my role", "what's my role",
        "what is my department", "what's my department", "show my profile", "what is my username",
    }:
        return None
    reply = f"You’re signed in as {profile['username']}."
    details = []
    if role := ROLE_LABELS.get(profile["role"]):
        details.append(f"Role: {role}.")
    if profile["department"] != "none":
        details.append(f"Department: {profile['department'].title()}.")
    return " ".join([reply, *details])


@dataclass(frozen=True)
class TicketRead:
    ticket_id: str | None = None

    @property
    def tool(self) -> str:
        return "get_ticket" if self.ticket_id else "list_my_tickets"

    @property
    def arguments(self) -> dict:
        return {"ticket_id": self.ticket_id} if self.ticket_id else {}


def ticket_read(prompt: str) -> TicketRead | None:
    query = compact(prompt)
    if query in {"list my tickets", "show my tickets", "show me my tickets", "what are my tickets"}:
        return TicketRead()
    if match := TICKET_QUERY.fullmatch(query):
        return TicketRead(match[1].upper())
    return None


def _ticket_records(text: str) -> list[dict]:
    """The MCP host joins text blocks; accept a JSON list or adjacent JSON records."""
    records = []
    decoder = json.JSONDecoder()
    while text := text.lstrip():
        value, end = decoder.raw_decode(text)
        if isinstance(value, dict) and isinstance(value.get("result"), list):
            value = value["result"]
        records.extend(value if isinstance(value, list) else [value])
        text = text[end:]
    for row in records:
        if not isinstance(row, dict) or not all(isinstance(row.get(key), str) and row[key].strip()
                                                for key in ("id", "subject", "status")):
            raise ValueError("Incomplete ticket record")
    return records


def ticket_reply(read: TicketRead, is_error: bool, text: str) -> str:
    failure = (f"I couldn’t retrieve {read.ticket_id}. Check the ID or open Helpdesk." if read.ticket_id
               else "I couldn’t load your tickets. Please try again or open Helpdesk.")
    if is_error:
        return failure
    try:
        rows = _ticket_records(text)
    except ValueError:
        return failure
    if read.ticket_id:
        if len(rows) != 1 or rows[0]["id"] != read.ticket_id:
            return failure
    elif not rows:
        return "You don’t have any tickets."
    lines = [f"{row['id']}: {row['subject']} — {row['status'].replace('_', ' ').capitalize()}" for row in rows]
    return "\n".join(lines)
