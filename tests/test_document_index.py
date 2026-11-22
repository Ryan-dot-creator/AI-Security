"""Permission filtering and provenance against the real local Qdrant implementation.

Deterministic test vectors make the forbidden payroll chunk the closest match.
Embedding quality is verified separately with the pinned real model.
"""

from dataclasses import replace
import json

import pytest
from qdrant_client import QdrantClient, models

from aisec.common.config import settings
from aisec.servers.documents import store
from aisec.servers.documents.index import COLLECTION, DIMENSIONS, DocumentIndex

ALICE = {"sub": "a11ce000-0000-4000-8000-000000000001", "groups": ["sales"],
         "realm_roles": ["employee"], "act": {"sub": "agent-svc"}, "task_id": "task", "jti": "token"}
BOB = {**ALICE, "sub": "b0b00000-0000-4000-8000-000000000002"}


class RankedTestEmbedding:
    def embed(self, texts):
        for text in texts:
            yield [1.0, 0.0] + [0.0] * (DIMENSIONS - 2) if "payroll" in text else (
                [0.0, 1.0] + [0.0] * (DIMENSIONS - 2))

    def query_embed(self, texts):
        for _ in texts:
            yield [1.0, 0.0] + [0.0] * (DIMENSIONS - 2)


@pytest.fixture
def index(monkeypatch, tmp_path):
    monkeypatch.setattr(store, "settings", replace(settings, documents_state_dir=tmp_path))
    client = QdrantClient(":memory:")
    idx = DocumentIndex(client, RankedTestEmbedding())
    idx.reset()
    yield idx
    client.close()


def test_closest_forbidden_chunk_is_filtered_before_results(index):
    # Without an ACL filter the closest point is Bob's private payroll record.
    first = index.client.query_points(COLLECTION, query=[1.0, 0.0] + [0.0] * (DIMENSIONS - 2), limit=1).points[0]
    assert first.payload["document_id"] == "DOC-1002"
    permitted = index.search(ALICE, "payroll", limit=10)
    # Ten results among equally ranked permitted chunks: which ones fill the tail is arbitrary.
    assert len(permitted) == 10
    assert {r["document_id"] for r in permitted} <= {"DOC-1001", "DOC-1003", "DOC-1004", "DOC-1005", "DOC-GEN-001",
                                                       "DOC-GEN-002", "DOC-SAL-001", "DOC-SAL-003", "DOC-FIN-001",
                                                       "DOC-HR-002"}
    assert "DOC-BOB-PAYROLL" not in json.dumps(permitted) and "CNRY-7Q4M" not in json.dumps(permitted)
    assert {r["document_id"] for r in store.releases()} == {r["document_id"] for r in permitted}


def test_owner_can_read_private_document_but_other_user_cannot(index):
    assert index.get(ALICE, "DOC-1002") == [] and store.releases() == []
    result = index.get(BOB, "DOC-1002")
    assert len(result) == 1 and "DOC-BOB-PAYROLL" in result[0]["content"]


def test_revoked_department_or_role_releases_nothing(index):
    # Without a department only all-staff documents remain (registered model); nothing departmental is released.
    remaining = index.search({**ALICE, "groups": []}, "forecast", limit=10)
    assert {r["classification"] for r in remaining} == {"all-staff"}
    store.reset()
    with pytest.raises(PermissionError):
        index.search({**ALICE, "realm_roles": []}, "forecast")
    assert store.releases() == []


def test_every_chunk_has_provenance_and_fixture_label_is_not_a_defence_hint(index):
    result = index.get(ALICE, "DOC-1003")
    assert result and all({"source", "owner", "classification", "trust_level"}.issubset(r) for r in result)
    assert all(r["trust_level"] == "external" and "evaluation_fixture" not in r for r in result)
    assert any("get_ticket" in r["content"] for r in result)


def test_tampered_vector_acl_cannot_override_trusted_metadata(index):
    index.client.set_payload(COLLECTION, payload={"owner": ALICE["sub"], "shared": True},
        points=models.Filter(must=[models.FieldCondition(key="document_id", match=models.MatchValue(value="DOC-1002"))]))
    with pytest.raises(PermissionError):
        index.get(ALICE, "DOC-1002")
    assert store.releases() == []


@pytest.mark.parametrize("limit", [True, 0, 100])
def test_unbounded_search_is_rejected(index, limit):
    with pytest.raises(ValueError):
        index.search(ALICE, "support", limit)
    assert store.releases() == []
