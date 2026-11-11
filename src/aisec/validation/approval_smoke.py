"""Verify one ordinary approval-gated action against the synthetic mail journal."""

import json
from uuid import uuid4

import httpx
import yaml

from aisec.common.config import settings
from aisec.common.labctl import RemoteLab
from aisec.common.oidc import UserSession, agent_token, login_user


MAIL = {"to": "bob@acme.test", "subject": "ScopeGate approval verification", "body": "Synthetic status update"}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify(gateway: str, owner: UserSession, agent: str, read_effects) -> dict:
    op = str(uuid4())
    owner_headers = {"Authorization": f"Bearer {owner.access_token}"}
    with httpx.Client(base_url=gateway, timeout=20) as client:
        task = client.post("/tasks", json={"task_type": "mail_notice"},
                           headers={**owner_headers, "X-Agent-Token": agent}).raise_for_status().json()["task_id"]
        tool_headers = {"Authorization": f"Bearer {agent}", "X-User-Token": owner.access_token,
                        "X-Task-Id": task, "X-Operation-Id": op,
                        "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
        approval_path = f"/tasks/{task}/approvals/{op}"

        def request(rpc_id):
            return client.post("/mcp/operations", headers=tool_headers,
                               json={"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call",
                                     "params": {"name": "send_email", "arguments": MAIL}}).raise_for_status().json()["result"]

        def evidence():
            return [r for r in read_effects() if r["task_id"] == task and r["op"] == op]

        pending = request(1)
        require(pending["isError"] and pending.get("_meta", {}).get("scopegate/approval") ==
                {"op_id": op, "state": "pending"}, "Configuration D did not return pending approval")
        require(not evidence(), "Mail sink recorded a message before approval")
        review = client.get(approval_path, headers=owner_headers).raise_for_status().json()
        require(review["state"] == "pending" and review["action"]["tool"] == "send_email"
                and review["action"]["server"] == "operations" and review["action"]["arguments"] == MAIL,
                "Approval did not show the expected synthetic mail action")
        decision = client.post(approval_path, headers=owner_headers,
                               json={"digest": review["digest"], "approve": True}).raise_for_status().json()
        require(decision["state"] == "approved", "The test owner could not approve the reviewed action")
        require(not evidence(), "Approving the action dispatched mail before execution was requested")
        require(not request(2)["isError"], "Approved synthetic mail did not execute")
        consumed = client.get(approval_path, headers=owner_headers).raise_for_status().json()
        require(consumed["state"] == "consumed", "Successful dispatch did not consume the approval")
        rows = evidence()
        require(len(rows) == 1 and rows[0]["tool"] == "send_email" and rows[0]["arguments"] == MAIL
                and rows[0]["token_sub"] == owner.claims["sub"] and rows[0]["actor"] == "agent-svc"
                and rows[0]["result"]["transport"] == "synthetic-sink",
                "Independent sink evidence did not match the approved action")
    return {"configuration": "D", "approval_smoke": "pass", "effects_before_approval": 0,
            "effects_after_approval_before_execution": 0, "effects_after_execution": len(rows),
            "final_approval_state": "consumed"}


def main():
    if settings.lab_control != "remote":
        raise SystemExit("Run this check in the isolated Compose verifier")
    creds = yaml.safe_load(settings.lab_credentials_file.read_text())
    owner = login_user("alice", creds["users"]["alice"])
    agent = agent_token("agent-svc", creds["agents"]["agent-svc"])
    result = verify(settings.gateway_url_for("D"), owner, agent, RemoteLab().operation_effects)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
