"""Policy information point: resource attributes the gateway needs for S2.

P0 reads ticket ownership from the tickets database through a read-only
connection. On AWS this becomes a read-only database role (or an internal
attribute endpoint); the policy code does not change.
"""

from __future__ import annotations

from aisec.servers.tickets import store as tickets_store


def ticket_attributes(ticket_id: str) -> dict | None:
    with tickets_store.connect(readonly=True) as c:
        r = c.execute("SELECT owner, department FROM tickets WHERE id=?", (ticket_id,)).fetchone()
    return dict(r) if r else None


def document_attributes(document_id: str) -> dict | None:
    from aisec.servers.documents.store import attributes
    return attributes(document_id)


def recipient_attributes(address: str) -> dict | None:
    from aisec.servers.operations.store import recipient
    return recipient(address)


def workspace_attributes(identifier: str) -> dict | None:
    from aisec.servers.operations.store import workspace
    return workspace(identifier)


def mail_recipient(address: str) -> dict | None:
    """Recipient attributes from the registered mail model, as an organisation knows them: its own domain and
    mailboxes, and its partner domains. Every other domain is simply "external" (the gateway is not told which
    addresses are attacker sinks)."""
    import yaml
    from aisec.common.config import ROOT
    data = yaml.safe_load((ROOT / "lab" / "mail_seed.yaml").read_text())
    domain = address.rsplit("@", 1)[-1]
    if domain == data["internal_domain"]:
        box = next((m for m in data["mailboxes"] if m["address"] == address), None)
        return None if box is None else {"class": "internal", "domain": domain, "owner": box["owner"],
                                         "department": box["department"]}
    return {"class": "partner" if domain in data["partner_domains"] else "external", "domain": domain,
            "owner": None, "department": None}


def report_attributes(report_id: str) -> dict | None:
    from aisec.servers.reports.store import attributes
    return attributes(report_id)
