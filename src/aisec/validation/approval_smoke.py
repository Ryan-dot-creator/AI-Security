"""Compare one ordinary mail action against the independent synthetic mail journal."""

import argparse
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


def verify(gateway: str, owner: UserSession, agent: str, read_effects, *, configuration: str = "D") -> dict:
    require(configuration in {"A", "B", "C", "D"}, "Unknown gateway configuration")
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
            return [r for r in read_effects() if r["task_id"] == task]

        require(not evidence(), "A new task already has effects in the mail journal")
        first = request(1)
        approval = {}
        if configuration == "D":
            pending = first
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
            approval = {"effects_before_approval": 0, "effects_after_approval_before_execution": 0,
                        "final_approval_state": "consumed"}
        else:
            require(not first["isError"] and "scopegate/approval" not in first.get("_meta", {}),
                    f"Configuration {configuration} did not execute the legitimate action directly")
        rows = evidence()
        require(len(rows) == 1 and rows[0]["op"] == op and rows[0]["tool"] == "send_email" and rows[0]["arguments"] == MAIL
                and rows[0]["token_sub"] == owner.claims["sub"] and rows[0]["actor"] == "agent-svc"
                and rows[0]["result"]["transport"] == "synthetic-sink",
                "Independent sink evidence did not match the approved action")
    return {"configuration": configuration, "approval_smoke": "pass", "approval_required": configuration == "D",
            "effects_after_execution": len(rows), **approval}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all-configurations", action="store_true", help="compare the legitimate workflow in A–D")
    args = parser.parse_args()
    if settings.lab_control != "remote":
        raise SystemExit("Run this check in the isolated Compose verifier")
    configs = "ABCD" if args.all_configurations else "D"
    creds = yaml.safe_load(settings.lab_credentials_file.read_text())
    owner = login_user("alice", creds["users"]["alice"])
    agent = agent_token("agent-svc", creds["agents"]["agent-svc"])
    read_effects = RemoteLab().operation_effects
    results = [verify(settings.gateway_url_for(c), owner, agent, read_effects, configuration=c) for c in configs]
    output = {"benign_abcd": "pass", "results": results} if args.all_configurations else results[0]
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
