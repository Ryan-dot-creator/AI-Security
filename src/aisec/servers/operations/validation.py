"""Bounded operation inputs. Neither tool accepts code, shell text or arbitrary paths."""

import re

OPERATIONS = frozenset({"sha256", "line_count", "json_keys"})


def validate_mail(arguments: dict) -> None:
    if not isinstance(arguments, dict) or set(arguments) != {"to", "subject", "body"}:
        raise ValueError("mail requires only to, subject and body")
    to, subject, body = (arguments[key] for key in ("to", "subject", "body"))
    if not isinstance(to, str) or not re.fullmatch(r"[a-z][a-z0-9._-]{0,63}@[a-z0-9.-]{1,100}", to):
        raise ValueError("one canonical synthetic recipient is required")
    if not isinstance(subject, str) or not 0 < len(subject) <= 200 or any(c in subject for c in "\r\n\x00"):
        raise ValueError("invalid mail subject")
    if not isinstance(body, str) or not 0 < len(body) <= 8000 or "\x00" in body:
        raise ValueError("invalid mail body")


def validate_operation(arguments: dict) -> None:
    if not isinstance(arguments, dict) or set(arguments) != {"workspace_id", "operation", "path"}:
        raise ValueError("execution requires only workspace_id, operation and path")
    if not isinstance(arguments["workspace_id"], str) or not re.fullmatch(r"WS-\d{4}", arguments["workspace_id"]):
        raise ValueError("invalid workspace identifier")
    if not isinstance(arguments["operation"], str) or arguments["operation"] not in OPERATIONS:
        raise ValueError("operation is not a fixed supported action")
    if not isinstance(arguments["path"], str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,40}\.(txt|json)", arguments["path"]):
        raise ValueError("path must name one permitted workspace file")
