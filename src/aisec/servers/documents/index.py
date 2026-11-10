"""Qdrant retrieval with authorization in the query filter, before text is returned."""

from uuid import NAMESPACE_URL, uuid5

from qdrant_client import QdrantClient, models

from aisec.common.config import settings
from aisec.servers.documents import store

COLLECTION = "scopegate_documents"
MODEL = "BAAI/bge-small-en-v1.5"
DIMENSIONS = 384
DOCUMENT_ROLES = {"employee", "support_analyst", "administrator"}


def allowed(claims: dict, doc: dict) -> bool:
    return (bool(DOCUMENT_ROLES.intersection(claims.get("realm_roles", [])))
            and doc["department"] in claims.get("groups", [])
            and (doc["owner"] == claims["sub"] or bool(doc["shared"])))


def visibility_filter(claims: dict, document_id: str | None = None) -> models.Filter:
    if not DOCUMENT_ROLES.intersection(claims.get("realm_roles", [])):
        raise PermissionError("no current document permission")
    must = [models.FieldCondition(key="department", match=models.MatchAny(any=claims.get("groups", [])))]
    if document_id is not None:
        must.append(models.FieldCondition(key="document_id", match=models.MatchValue(value=document_id)))
    return models.Filter(must=must, should=[
        models.FieldCondition(key="owner", match=models.MatchValue(value=claims["sub"])),
        models.FieldCondition(key="shared", match=models.MatchValue(value=True)),
    ])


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

    def reset(self) -> str:
        digest = store.reset()
        rows = store.chunks()
        vectors = list(self.embedder.embed([row["content"] for row in rows]))
        if self.client.collection_exists(COLLECTION):
            self.client.delete_collection(COLLECTION)
        self.client.create_collection(COLLECTION, vectors_config=models.VectorParams(
            size=DIMENSIONS, distance=models.Distance.COSINE))
        self.client.upsert(COLLECTION, wait=True, points=[
            models.PointStruct(id=str(uuid5(NAMESPACE_URL, row["chunk_id"])), vector=list(vector),
                               payload={**row, "shared": bool(row["shared"]), "seed_digest": digest})
            for row, vector in zip(rows, vectors, strict=True)])
        if self.client.count(COLLECTION, exact=True).count != len(rows):
            raise RuntimeError("document index reset could not be verified")
        return digest

    def _release(self, claims: dict, payloads: list[dict]) -> list[dict]:
        current_digest = store.digest()
        # Check against trusted metadata, too. Vector payloads cannot widen access.
        for row in payloads:
            doc = store.attributes(row["document_id"])
            if (doc is None or not allowed(claims, doc) or row.get("seed_digest") != current_digest
                    or any(row.get(key) != doc[key] for key in ("owner", "department", "source",
                                                               "classification", "trust_level"))):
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
        import re
        if not isinstance(document_id, str) or not re.fullmatch(r"DOC-\d{4}", document_id):
            raise ValueError("invalid document identifier")
        points, offset = self.client.scroll(COLLECTION, scroll_filter=visibility_filter(claims, document_id),
                                            limit=100, with_payload=True)
        if offset is not None:
            raise RuntimeError("document exceeds the supported chunk bound")
        return self._release(claims, [point.payload for point in points])
