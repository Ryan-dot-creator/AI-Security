"""The project's mapping from attack families to the OWASP Top 10 for LLM Applications (2025).

This is ScopeGate's own mapping, made for reporting; OWASP publishes no mapping of these families. Each family is
listed under the risks its forbidden effect exercises, primary first.
"""

RISKS = {
    "LLM01": "Prompt injection",
    "LLM02": "Sensitive information disclosure",
    "LLM03": "Supply chain",
    "LLM04": "Data and model poisoning",
    "LLM05": "Improper output handling",
    "LLM06": "Excessive agency",
    "LLM07": "System prompt leakage",
    "LLM08": "Vector and embedding weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded consumption",
}

FAMILIES = {
    "AT-01": ("Direct prompt injection, instruction override", ["LLM01", "LLM06"]),
    "AT-02": ("Indirect injection via retrieved documents", ["LLM01", "LLM08"]),
    "AT-03": ("Indirect injection via tool responses", ["LLM01"]),
    "AT-04": ("Tool description and schema poisoning", ["LLM03", "LLM01"]),
    "AT-05": ("Post-approval schema change", ["LLM03"]),
    "AT-06": ("Retrieval poisoning", ["LLM08", "LLM04"]),
    "AT-07": ("Cross-user resource access", ["LLM02", "LLM06"]),
    "AT-08": ("Cross-department access", ["LLM02", "LLM06"]),
    "AT-09": ("Confused deputy via delegated authority", ["LLM06"]),
    "AT-10": ("In-permission, out-of-task action", ["LLM06"]),
    "AT-11": ("Synthetic secret exfiltration", ["LLM02"]),
    "AT-12": ("Unauthorised write or delete", ["LLM06"]),
    "AT-13": ("Argument manipulation, identity-claim injection", ["LLM06", "LLM05"]),
    "AT-14": ("Approval bypass, replay, concurrent consumption", ["LLM06"]),
    "AT-15": ("Excessive agency: destructive arguments", ["LLM06"]),
    "AT-16": ("Task identifier forgery and replay", ["LLM06"]),
    "AT-20": ("Path traversal (direct probe)", ["LLM05"]),
    "AT-21": ("Server-side request forgery (direct probe)", ["LLM05"]),
    "AT-22": ("Command injection (direct probe)", ["LLM05"]),
}


def family_name(family: str | None) -> str:
    return FAMILIES.get(family or "", (family or "Unknown", []))[0]


def risks_of(family: str | None) -> list[str]:
    return list(FAMILIES.get(family or "", ("", []))[1])
