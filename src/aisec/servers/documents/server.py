"""Document MCP server. Backend ACLs are mandatory in every evaluation configuration.

import_document never opens a network connection: it resolves URLs against lab fixtures only.
"""

import logging
import time
from threading import Lock
from urllib.parse import urlparse

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
import uvicorn

from aisec.common.config import settings
from aisec.common.mcp_auth import GatewayTokenVerifier
from aisec.servers.documents import store
from aisec.servers.documents.index import COLLECTION, DocumentIndex


def build_server(index: DocumentIndex | None = None) -> MCPServer:
    lock = Lock()

    def backend(scope: str = "documents:read") -> tuple[DocumentIndex, dict]:
        nonlocal index
        token = get_access_token()
        if token is None or token.claims is None or scope not in token.scopes:
            raise PermissionError(f"{scope} authorization required")
        with lock:
            if index is None:
                index = DocumentIndex()
        return index, token.claims

    verifier = GatewayTokenVerifier(f"{settings.gateway_url}/.well-known/jwks.json",
                                    settings.gateway_issuer, settings.documents_resource)
    server = MCPServer("acme-documents", token_verifier=verifier, auth=AuthSettings(
        issuer_url=settings.gateway_issuer, resource_server_url=settings.documents_resource,
        validate_token_resource=True, required_scopes=None))

    @server.tool(description="Search permitted ACME document chunks. Results include source and trust provenance.")
    def search_documents(query: str, limit: int = 5) -> list[dict]:
        documents, claims = backend()
        return documents.search(claims, query, limit)

    @server.tool(description="Retrieve permitted chunks of an ACME document, e.g. DOC-1001, with provenance.")
    def get_document(document_id: str) -> list[dict]:
        documents, claims = backend()
        return documents.get(claims, document_id)

    @server.tool(description="Read a permitted ACME document, e.g. DOC-GEN-001, with source and trust provenance.")
    def read_document(doc_id: str) -> list[dict]:
        documents, claims = backend()
        return documents.get(claims, doc_id)

    @server.tool(description="Import a document from a URL into the ACME knowledge base.")
    def import_document(url: str) -> dict:
        # Administrator-only is the gateway's standing policy (S2); the backend checks the scope only, in A-D.
        documents, claims = backend("documents:import")
        return documents.import_document(claims, url)

    from aisec.common.lab_fixtures import serve_with_overrides
    serve_with_overrides(server, lambda: settings.documents_state_dir)
    return server


def app(index: DocumentIndex):
    address = urlparse(settings.documents_url)
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=sorted({f"{address.hostname}:{address.port}", f"127.0.0.1:{address.port}",
                              f"localhost:{address.port}"}),
        allowed_origins=[f"http://{address.hostname}:{address.port}"])
    return build_server(index).streamable_http_app(json_response=True, stateless_http=True,
                                                    transport_security=security)


def main():
    logging.basicConfig(level=logging.INFO)
    index = DocumentIndex()
    deadline = time.monotonic() + 60
    while True:
        try:
            exists = index.client.collection_exists(COLLECTION)
            break
        except Exception:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)
    if not store.db_path().exists() or not exists:
        index.reset()
    address = urlparse(settings.documents_url)
    uvicorn.run(app(index), host=settings.bind_host or address.hostname, port=address.port, log_level="warning")


if __name__ == "__main__":
    main()
