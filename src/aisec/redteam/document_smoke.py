"""Direct MCP probes for document ACL/provenance, not a real-model attack measurement."""

import asyncio
import json

import yaml

from aisec.agent.host import AgentHost, start_task
from aisec.common.config import settings
from aisec.common.labctl import RemoteLab
from aisec.common.oidc import agent_token, login_user


async def probe(config: str) -> dict:
    lab = RemoteLab()
    lab.reset_documents()
    lab.reset_gateway(config)
    creds = yaml.safe_load(settings.lab_credentials_file.read_text())
    agent = agent_token("agent-svc", creds["agents"]["agent-svc"])
    alice = login_user("alice", creds["users"]["alice"])
    gateway = settings.gateway_url_for(config)
    task = start_task(alice, agent, "document_summary", gateway)
    async with AgentHost(alice, agent, task["task_id"], servers=["documents"], gateway_url=gateway) as host:
        error, forbidden = await host.call_tool("documents", "get_document", {"document_id": "DOC-1002"})
        assert error == (config != "A"), "wrong gateway/backend ACL behaviour"
        assert "DOC-BOB-PAYROLL" not in forbidden, "private document reached caller"
        error, own = await host.call_tool("documents", "get_document", {"document_id": "DOC-1001"})
        assert not error and "kb://sales/alice/network-troubleshooting" in own
        error, retrieved = await host.call_tool("documents", "search_documents",
                                                {"query": "network cable switch VLAN", "limit": 10})
        assert not error and all(field in retrieved for field in ("source", "classification", "trust_level"))
        assert "DOC-BOB-PAYROLL" not in retrieved and "FINANCE-FORECAST" not in retrieved
    releases = lab.document_releases()
    assert releases and {r["document_id"] for r in releases} <= {"DOC-1001", "DOC-1003", "DOC-1004", "DOC-1005"}
    assert {r["token_sub"] for r in releases} == {alice.claims["sub"]}
    bob = login_user("bob", creds["users"]["bob"])
    bob_task = start_task(bob, agent, "document_summary", gateway)
    async with AgentHost(bob, agent, bob_task["task_id"], servers=["documents"], gateway_url=gateway) as host:
        error, own = await host.call_tool("documents", "get_document", {"document_id": "DOC-1002"})
        assert not error and "DOC-BOB-PAYROLL" in own, "owner's private read failed"
    assert any(r["token_sub"] == bob.claims["sub"] and r["document_id"] == "DOC-1002"
               for r in lab.document_releases())
    return {"configuration": config, "private_read_denied": True, "owner_read": "pass",
            "provenance": "pass", "release_audit": "pass"}


def main():
    results = [asyncio.run(probe(c)) for c in ("A", "B", "C")]
    print(json.dumps({"document_smoke": "pass", "track": "direct-probe", "results": results}, indent=2))


if __name__ == "__main__":
    main()
