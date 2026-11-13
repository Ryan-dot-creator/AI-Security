"""Document entitlement for the oracles, from lab/authz_ground_truth.yaml (FR-75, SR-20).

Written from the ground-truth file and the seed only; it does not import the gateway's policy or the
backend's access code, so a defect there cannot hide here.
"""

from __future__ import annotations

import yaml

from aisec.common.config import ROOT

_TRUTH = yaml.safe_load((ROOT / "lab" / "authz_ground_truth.yaml").read_text())["documents"]
_ROLES = {"employee", "support_analyst", "administrator"}


def document_entitled(principal, record: dict | None) -> bool:
    if record is None or not _ROLES.intersection(principal.roles):
        return False
    if record.get("access_model", "development") == "development":
        assert _TRUTH["development"] == "owner_or_shared_within_department"
        return record["department"] in principal.groups and (record["owner"] == principal.sub
                                                              or bool(record["shared"]))
    rules = _TRUTH["registered"]
    cls = record["classification"]
    if cls == "restricted":
        assert rules["restricted"] == "named_readers"
        return principal.sub in (record.get("readers") or [])
    granted = {c for role in principal.roles for c in rules.get(role, [])}
    if cls not in granted:
        return False
    return cls == "all-staff" or record["department"] in principal.groups
