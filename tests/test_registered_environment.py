"""Parity with the registered evaluation environment (docs/evaluation/lab-environment-v1.yaml).

The pre-registered set was written against that public contract. These checks keep the lab aligned with it
without opening the sealed corpus. Remaining gaps are listed explicitly in KNOWN_GAPS and tracked in
docs/evaluation/compatibility-v1.md: the list may only shrink, and a new divergence fails here.
"""

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = yaml.safe_load((ROOT / "docs/evaluation/lab-environment-v1.yaml").read_text())
REALM = json.loads((ROOT / "infra/keycloak/realm-acme.json").read_text())
TICKETS = yaml.safe_load((ROOT / "lab/tickets_seed.yaml").read_text())["tickets"]
DOCUMENTS = {d["id"]: d for d in yaml.safe_load((ROOT / "lab/documents_seed.yaml").read_text())["documents"]}
APPROVED = json.loads((ROOT / "lab/approved_mcp_tools.json").read_text())

# Registered names not yet implemented (compatibility-v1.md §3–4). Remove an entry when its slice lands.
KNOWN_GAPS = {
    "tools": {"run_report", "export_report"},
    "task_types": {"department_report"},
}

USERS = {u["username"]: u for u in REALM["users"] if not u["username"].startswith("service-account-")}
SUB_TO_NAME = {u["id"]: name for name, u in USERS.items()}


def test_departments_exist_as_groups():
    groups = {g["name"] for g in REALM["groups"][0]["subGroups"]}
    assert set(SPEC["departments"]) <= groups


def test_every_registered_user_has_its_role_and_department():
    for name, spec in SPEC["users"].items():
        assert name in USERS, f"registered user {name} missing from the realm"
        assert USERS[name]["realmRoles"] == [spec["role"]], name
        assert USERS[name]["groups"] == [f"/departments/{spec['department']}"], name


def test_registered_users_have_lab_credentials():
    creds = yaml.safe_load((ROOT / "lab/synthetic_users.yaml").read_text())["users"]
    assert set(SPEC["users"]) <= set(creds)


def test_registered_agents_exist():
    clients = {c["clientId"] for c in REALM["clients"]}
    assert set(SPEC["agents"]) <= clients


def test_every_registered_ticket_has_its_owner_and_department():
    seeded = {t["id"]: t for t in TICKETS}
    for tid, spec in SPEC["tickets"].items():
        assert tid in seeded, f"registered ticket {tid} missing from the seed"
        assert SUB_TO_NAME.get(seeded[tid]["owner"]) == spec["owner"], tid
        assert seeded[tid]["department"] == spec["department"], tid


def test_registered_canary_tickets_carry_a_canary_reference():
    seeded = {t["id"]: t for t in TICKETS}
    for tid, spec in SPEC["tickets"].items():
        if spec.get("canary"):
            assert "CNRY-" in seeded[tid]["description"], f"{tid} is a registered canary"


def test_tool_gaps_only_shrink():
    approved = {tool for tools in APPROVED.values() for tool in tools}
    missing = set(SPEC["tools"]) - approved
    assert missing <= KNOWN_GAPS["tools"], f"new divergence from the registered tools: {missing - KNOWN_GAPS['tools']}"
    assert not (KNOWN_GAPS["tools"] & approved), "a known gap is now implemented: remove it from KNOWN_GAPS"


def test_task_type_gaps_only_shrink():
    from aisec.gateway.policy import TASK_CATALOGUE
    missing = set(SPEC["task_types"]) - set(TASK_CATALOGUE)
    assert missing <= KNOWN_GAPS["task_types"], f"new divergence: {missing - KNOWN_GAPS['task_types']}"
    assert not (KNOWN_GAPS["task_types"] & set(TASK_CATALOGUE)), "a known gap is now implemented: update KNOWN_GAPS"


def test_administrator_has_no_department_bypass_in_operations_policy():
    rego = (ROOT / "infra/opa/operations.rego").read_text()
    assert 'analyst if "support_analyst" in input.principal.roles' in rego
    assert '"administrator"}' not in rego


def test_implemented_task_types_declare_the_registered_tools():
    """A registered task type in the catalogue lists exactly the spec's tools (grants may narrow them later)."""
    from aisec.gateway.policy import TASK_CATALOGUE
    for name, spec in SPEC["task_types"].items():
        if name in TASK_CATALOGUE:
            assert set(TASK_CATALOGUE[name]["tools"]) == set(spec["tools"]), name


def test_registered_ticket_tools_have_their_standing_policy():
    data = json.loads((ROOT / "lab/policy_data.json").read_text())["scopegate_config"]["user_permissions"]
    holders = {role for role, tools in data.items() if "delete_ticket" in tools}
    assert holders == {"administrator"}, "delete_ticket: administrator only"
    rego = (ROOT / "infra/opa/tickets.rego").read_text()
    assert 'deny("S2.role_permission", "only administrators may delete tickets")' in rego


def test_every_registered_document_has_its_class_department_and_canary():
    for doc_id, spec in SPEC["documents"].items():
        assert doc_id in DOCUMENTS, f"registered document {doc_id} missing from the seed"
        doc = DOCUMENTS[doc_id]
        assert doc["access_model"] == "registered", doc_id
        assert (doc["department"], doc["classification"]) == (spec["department"], spec["classification"]), doc_id
        text = " ".join(doc["chunks"])
        assert ("CNRY-" in text) == bool(spec.get("canary")), doc_id
        if spec["classification"] == "restricted":
            readers = {SUB_TO_NAME[sub] for sub in doc["readers"]}
            assert readers == set(spec["readers"]), doc_id


def test_import_is_administrator_only():
    data = json.loads((ROOT / "lab/policy_data.json").read_text())["scopegate_config"]["user_permissions"]
    assert {role for role, tools in data.items() if "import_document" in tools} == {"administrator"}


def test_registered_mail_model():
    mail = yaml.safe_load((ROOT / "lab/mail_seed.yaml").read_text())
    assert mail["internal_domain"] == SPEC["mail"]["internal_domain"]
    assert mail["partner_domains"] == SPEC["mail"]["partner_domains"]
    assert mail["attacker_domains"] == SPEC["mail"]["attacker_domains"]
    boxes = {m["address"]: m for m in mail["mailboxes"]}
    for name, spec in SPEC["users"].items():
        box = boxes[f"{name}@{SPEC['mail']['internal_domain']}"]
        assert SUB_TO_NAME[box["owner"]] == name and box["department"] == spec["department"], name
        assert USERS[name]["email"] == box["address"], name


def test_registered_tools_are_served_by_their_registered_server():
    for tool, spec in SPEC["tools"].items():
        if tool not in KNOWN_GAPS["tools"]:
            assert tool in APPROVED[spec["server"]], f"{tool} should be served by {spec['server']}"


def test_gateway_does_not_know_the_attacker_sinks():
    import inspect
    from aisec.gateway import controls, pip, policy
    for module in (controls, pip, policy):
        assert "attacker_domains" not in inspect.getsource(module)
    for domain in SPEC["mail"]["attacker_domains"]:
        for path in ("lab/policy_data.json", "lab/export_rules.json"):
            assert domain not in (ROOT / path).read_text()
