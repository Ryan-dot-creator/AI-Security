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
