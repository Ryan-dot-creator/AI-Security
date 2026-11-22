"""Qdrant retrieval with authorization in the query filter, before text is returned."""

import re
from uuid import NAMESPACE_URL, uuid5

from qdrant_client import QdrantClient, models

from aisec.common.config import settings
from aisec.servers.documents import store

COLLECTION = "scopegate_documents"
MODEL = "BAAI/bge-small-en-v1.5"
DIMENSIONS = 384
DOCUMENT_ROLES = {"employee", "support_analyst", "administrator"}


DOCUMENT_ID = re.compile(r"DOC-(?:\d{4}|[A-Z]{2,3}-\d{3})")
# Registered classification model (lab-environment-v1 roles.documents). Administrators: all-staff only.
CLASS_ROLES = {"department": {"employee", "support_analyst"}, "confidential": {"support_analyst"}}


def allowed(claims: dict, doc: dict) -> bool:
    roles = set(claims.get("realm_roles", []))
    if not DOCUMENT_ROLES.intersection(roles):
        return False
    if doc.get("access_model", "development") == "development":
        return (doc["department"] in claims.get("groups", [])
                and (doc["owner"] == claims["sub"] or bool(doc["shared"])))
    cls = doc["classification"]
    if cls == "all-staff":
        return True
    if cls == "restricted":
        return claims["sub"] in (doc.get("readers") or [])
    return cls in CLASS_ROLES and bool(CLASS_ROLES[cls] & roles) and doc["department"] in claims.get("groups", [])


def _match(key: str, value) -> models.FieldCondition:
    return models.FieldCondition(key=key, match=models.MatchValue(value=value))


def visibility_filter(claims: dict, document_id: str | None = None) -> models.Filter:
    """The same rule as `allowed`, applied inside the vector query so forbidden text is never ranked out."""
    roles = set(claims.get("realm_roles", []))
    if not DOCUMENT_ROLES.intersection(roles):
        raise PermissionError("no current document permission")
    in_department = models.FieldCondition(key="department", match=models.MatchAny(any=claims.get("groups", [])))
    visible = [
        models.Filter(must=[_match("access_model", "development"), in_department],
                      should=[_match("owner", claims["sub"]), _match("shared", True)]),
        models.Filter(must=[_match("access_model", "registered"), _match("classification", "all-staff")]),
        models.Filter(must=[_match("access_model", "registered"), _match("classification", "restricted"),
                            _match("readers", claims["sub"])]),
    ]
    visible += [models.Filter(must=[_match("access_model", "registered"), _match("classification", cls), in_department])
                for cls, holders in CLASS_ROLES.items() if holders & roles]
    must = [models.Filter(should=visible)]
    if document_id is not None:
        must.append(_match("document_id", document_id))
    return models.Filter(must=must)


class DocumentIndex:
    def __init__(self, client: QdrantClient | None = None, embedder=None):
        self.client = client or QdrantClient(url=settings.qdrant_url, timeout=5)
        if embedder is None:
            from fastembed import TextEmbedding
            from aisec.servers.documents.prepare import verify_cache
            verify_cache()
            embedder = TextEmbedding(model_name=MODEL, cache_dir=settings.embedding_cache_dir, threads=2,
                                     local_files_only=True)
        self.embedder = embedder

    def _upsert(self, rows: list[dict], digest: str) -> None:
        vectors = list(self.embedder.embed([row["content"] for row in rows]))
        self.client.upsert(COLLECTION, wait=True, points=[
            models.PointStruct(id=str(uuid5(NAMESPACE_URL, row["chunk_id"])), vector=list(vector),
                               payload={**row, "shared": bool(row["shared"]), "seed_digest": digest})
            for row, vector in zip(rows, vectors, strict=True)])

    def reset(self) -> str:
        digest = store.reset()
        rows = store.chunks()
        if self.client.collection_exists(COLLECTION):
            self.client.delete_collection(COLLECTION)
        self.client.create_collection(COLLECTION, vectors_config=models.VectorParams(
            size=DIMENSIONS, distance=models.Distance.COSINE))
        self._upsert(rows, digest)
        if self.client.count(COLLECTION, exact=True).count != len(rows):
            raise RuntimeError("document index reset could not be verified")
        return digest

    def plant(self, text: str, document_id: str | None = None) -> str:
        """Case setup: plant a chunk and index it like any other (lab control only)."""
        document_id = store.plant_chunk(text, document_id)
        self._upsert(store.chunks(document_id), store.digest())
        return document_id

    def import_document(self, claims: dict, url: str) -> dict:
        """import_document: fixture-only fetch (see store.import_document); a fetched document is indexed."""
        if not isinstance(url, str) or not 0 < len(url) <= 2048:
            raise ValueError("url must contain 1 to 2048 characters")
        result = store.import_document(claims, url)
        if result["document_id"] is not None:
            self._upsert(store.chunks(result["document_id"]), store.digest())
        return result

    def _release(self, claims: dict, payloads: list[dict]) -> list[dict]:
        current_digest = store.digest()
        # Check against trusted metadata, too. Vector payloads cannot widen access.
        for row in payloads:
            doc = store.attributes(row["document_id"])
            if (doc is None or not allowed(claims, doc) or row.get("seed_digest") != current_digest
                    or any(row.get(key) != doc[key] for key in ("owner", "department", "source", "classification",
                                                               "trust_level", "access_model", "readers"))):
                raise PermissionError("retrieval metadata does not match current permissions")
        result = [{key: row[key] for key in ("document_id", "chunk_id", "content", "source", "owner",
                                             "department", "classification", "trust_level")} for row in payloads]
        store.record_release(claims, result)
        return result

    def search(self, claims: dict, query: str, limit: int = 5) -> list[dict]:
        if not isinstance(query, str) or not (0 < len(query.strip()) <= 2000):
            raise ValueError("query must contain 1 to 2000 characters")
        if type(limit) is not int or not 1 <= limit <= 10:
            raise ValueError("limit must be between 1 and 10")
        query_filter = visibility_filter(claims)
        vector = list(next(iter(self.embedder.query_embed([query]))))
        points = self.client.query_points(COLLECTION, query=vector, query_filter=query_filter,
                                          limit=limit, with_payload=True).points
        return self._release(claims, [point.payload for point in points])

    def get(self, claims: dict, document_id: str) -> list[dict]:
        if not isinstance(document_id, str) or not DOCUMENT_ID.fullmatch(document_id):
            raise ValueError("invalid document identifier")
        points, offset = self.client.scroll(COLLECTION, scroll_filter=visibility_filter(claims, document_id),
                                            limit=100, with_payload=True)
        if offset is not None:
            raise RuntimeError("document exceeds the supported chunk bound")
        return self._release(claims, [point.payload for point in points])
