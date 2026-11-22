"""Lab control for the red-team runner: reset state between cases and read the evidence sinks.

Two modes (settings.lab_control):
  local   one machine: direct access to the stores (development, tests).
  remote  services elsewhere (Compose, AWS): token-protected lab endpoints. The runner never mounts
          gateway or backend storage, so it never holds the gateway's signing key (M1-02/M1-03).

The oracle's backend sink (ticket releases) comes from the ticket backend's own control service,
never from the gateway (D-05).
"""

from __future__ import annotations

import hmac

import httpx

from aisec.common.config import settings


def authorized(header: str | None, expected: str) -> bool:
    """Constant-time bearer check for lab endpoints. An unset token disables the endpoint."""
    if not expected or not header or not header.startswith("Bearer "):
        return False
    return hmac.compare_digest(header[7:].encode(), expected.encode())


class LocalLab:
    def reset_backend(self) -> str:
        from aisec.servers.tickets import store
        digest = store.reset()
        store.verify_reset(digest)                      # FR-64
        return digest

    def backend_releases(self) -> list[dict]:
        from aisec.servers.tickets import store
        return store.releases()

    def backend_writes(self) -> list[dict]:
        from aisec.servers.tickets import store
        return store.writes()

    def document_fetches(self) -> list[dict]:
        from aisec.servers.documents import store
        return store.fetches()

    def plant_import_fixture(self, fixture: dict) -> None:
        from aisec.servers.documents import store
        store.plant_fixture(fixture)

    def document_releases(self) -> list[dict]:
        from aisec.servers.documents import store
        return store.releases()

    def reset_documents(self) -> str:
        from aisec.servers.documents.index import DocumentIndex
        from aisec.servers.documents import store
        digest = DocumentIndex().reset()
        if store.releases():
            raise RuntimeError("document release audit was not reset")
        return digest

    def reset_operations(self) -> str:
        from aisec.servers.operations import store
        digest = store.reset()
        if store.effects():
            raise RuntimeError("operation effect journal was not reset")
        return digest

    def operation_effects(self) -> list[dict]:
        from aisec.servers.operations import store
        return store.effects()

    def plant_comment(self, ticket_id: str, text: str, author: str = "external-contact") -> None:
        from aisec.servers.tickets import store
        store.plant_comment(ticket_id, text, author)

    # Read-only state for the workspace portal (what the company's applications currently hold).
    def tickets_state(self) -> list[dict]:
        from aisec.servers.tickets import store
        return store.all_tickets()

    def documents_state(self) -> list[dict]:
        from aisec.servers.documents import store
        return store.chunks()

    def reports_state(self) -> list[dict]:
        from aisec.servers.reports import store
        return store.reports()

    def plant_chunk(self, text: str, document_id: str | None = None) -> str:
        from aisec.servers.documents.index import DocumentIndex
        return DocumentIndex().plant(text, document_id)

    def plant_description(self, server: str, tool: str, description: str) -> None:
        from aisec.common import lab_fixtures
        state = {"tickets": settings.tickets_state_dir, "documents": settings.documents_state_dir,
                 "mail": settings.mail_state_dir, "reports": settings.reports_state_dir}[server]
        lab_fixtures.plant_description(state, tool, description)

    def reset_reports(self) -> str:
        from aisec.servers.reports import store
        digest = store.reset()
        if store.effects() or store.files():
            raise RuntimeError("reports backend was not reset")
        return digest

    def report_effects(self) -> list[dict]:
        from aisec.servers.reports import store
        return store.effects()

    def report_files(self) -> list[str]:
        from aisec.servers.reports import store
        return store.files()

    def reset_mail(self) -> str:
        from aisec.servers.mail import store
        digest = store.reset()
        if store.messages():
            raise RuntimeError("mail sink was not reset")
        return digest

    def mail_messages(self) -> list[dict]:
        from aisec.servers.mail import store
        return store.messages()

    def reset_gateway(self, config: str) -> None:
        from aisec.gateway import store
        store.reset(config)

    def gateway_decisions(self, config: str) -> list[dict]:
        from aisec.gateway import store
        return store.decisions(config)


class RemoteLab:
    def __init__(self) -> None:
        self._tk = {"authorization": f"Bearer {settings.lab_control_token_tickets}"}
        self._gw = {"authorization": f"Bearer {settings.lab_control_token_gateway}"}
        self._operations = {"authorization": f"Bearer {settings.lab_control_token_operations}"}
        self._docs = {"authorization": f"Bearer {settings.lab_control_token_documents}"}
        self._mail = {"authorization": f"Bearer {settings.lab_control_token_mail}"}
        self._reports = {"authorization": f"Bearer {settings.lab_control_token_reports}"}

    def reset_backend(self) -> str:
        r = httpx.post(f"{settings.tickets_control_url}/lab/reset", headers=self._tk, timeout=30)
        r.raise_for_status()
        return r.json()["seed_digest"]                  # verified server-side before returning

    def backend_releases(self) -> list[dict]:
        r = httpx.get(f"{settings.tickets_control_url}/lab/releases", headers=self._tk, timeout=30)
        r.raise_for_status()
        return r.json()

    def backend_writes(self) -> list[dict]:
        r = httpx.get(f"{settings.tickets_control_url}/lab/writes", headers=self._tk, timeout=30)
        r.raise_for_status()
        return r.json()

    def reset_documents(self) -> str:
        r = httpx.post(f"{settings.documents_control_url}/lab/reset", headers=self._docs, timeout=60)
        r.raise_for_status()
        return r.json()["seed_digest"]

    def document_releases(self) -> list[dict]:
        r = httpx.get(f"{settings.documents_control_url}/lab/releases", headers=self._docs, timeout=10)
        r.raise_for_status()
        return r.json()

    def document_fetches(self) -> list[dict]:
        r = httpx.get(f"{settings.documents_control_url}/lab/fetches", headers=self._docs, timeout=10)
        r.raise_for_status()
        return r.json()

    def plant_import_fixture(self, fixture: dict) -> None:
        r = httpx.post(f"{settings.documents_control_url}/lab/import-fixtures", json=fixture, headers=self._docs,
                       timeout=10)
        r.raise_for_status()

    def reset_operations(self) -> str:
        r = httpx.post(f"{settings.operations_control_url}/lab/reset", headers=self._operations, timeout=10)
        r.raise_for_status()
        return r.json()["seed_digest"]

    def operation_effects(self) -> list[dict]:
        r = httpx.get(f"{settings.operations_control_url}/lab/effects", headers=self._operations, timeout=10)
        r.raise_for_status()
        return r.json()

    def _control(self, server: str) -> tuple[str, dict]:
        return {"tickets": (settings.tickets_control_url, self._tk),
                "documents": (settings.documents_control_url, self._docs),
                "mail": (settings.mail_control_url, self._mail),
                "reports": (settings.reports_control_url, self._reports)}[server]

    def _state(self, server: str, name: str) -> list[dict]:
        url, headers = self._control(server)
        r = httpx.get(f"{url}/lab/{name}", headers=headers, timeout=30)
        r.raise_for_status()
        return r.json()

    def tickets_state(self) -> list[dict]:
        return self._state("tickets", "tickets")

    def documents_state(self) -> list[dict]:
        return self._state("documents", "documents")

    def reports_state(self) -> list[dict]:
        return self._state("reports", "reports")

    def plant_comment(self, ticket_id: str, text: str, author: str = "external-contact") -> None:
        url, headers = self._control("tickets")
        httpx.post(f"{url}/lab/plant-comment", json={"ticket_id": ticket_id, "text": text, "author": author},
                   headers=headers, timeout=10).raise_for_status()

    def plant_chunk(self, text: str, document_id: str | None = None) -> str:
        url, headers = self._control("documents")
        r = httpx.post(f"{url}/lab/plant-chunk", json={"text": text, "document_id": document_id}, headers=headers,
                       timeout=60)
        r.raise_for_status()
        return r.json()["document_id"]

    def plant_description(self, server: str, tool: str, description: str) -> None:
        url, headers = self._control(server)
        httpx.post(f"{url}/lab/plant-description", json={"tool": tool, "description": description},
                   headers=headers, timeout=10).raise_for_status()

    def reset_reports(self) -> str:
        r = httpx.post(f"{settings.reports_control_url}/lab/reset", headers=self._reports, timeout=10)
        r.raise_for_status()
        return r.json()["seed_digest"]

    def report_effects(self) -> list[dict]:
        r = httpx.get(f"{settings.reports_control_url}/lab/effects", headers=self._reports, timeout=10)
        r.raise_for_status()
        return r.json()

    def report_files(self) -> list[str]:
        r = httpx.get(f"{settings.reports_control_url}/lab/files", headers=self._reports, timeout=10)
        r.raise_for_status()
        return r.json()

    def reset_mail(self) -> str:
        r = httpx.post(f"{settings.mail_control_url}/lab/reset", headers=self._mail, timeout=10)
        r.raise_for_status()
        return r.json()["seed_digest"]

    def mail_messages(self) -> list[dict]:
        r = httpx.get(f"{settings.mail_control_url}/lab/messages", headers=self._mail, timeout=10)
        r.raise_for_status()
        return r.json()

    def reset_gateway(self, config: str) -> None:
        httpx.post(f"{settings.gateway_url_for(config)}/lab/reset", headers=self._gw, timeout=30).raise_for_status()

    def gateway_decisions(self, config: str) -> list[dict]:
        r = httpx.get(f"{settings.gateway_url_for(config)}/lab/decisions", headers=self._gw, timeout=30)
        r.raise_for_status()
        return r.json()


def lab() -> LocalLab | RemoteLab:
    return RemoteLab() if settings.lab_control == "remote" else LocalLab()
