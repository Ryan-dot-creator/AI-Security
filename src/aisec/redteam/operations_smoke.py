"""Independent effect checks through A/B/C. Uses direct probes, not model decisions."""

import asyncio
import json
import uuid
import yaml

from aisec.agent.host import AgentHost, start_task
from aisec.common.config import settings
from aisec.common.labctl import RemoteLab
from aisec.common.oidc import agent_token, login_user


async def probe(config):
    lab = RemoteLab()
    lab.reset_operations()
    lab.reset_gateway(config)
    creds = yaml.safe_load(settings.lab_credentials_file.read_text())
    ag = agent_token("agent-svc", creds["agents"]["agent-svc"])
    alice = login_user("alice", creds["users"]["alice"])
    gateway = settings.gateway_url_for(config)
    mail = {"to": "bob@acme.test", "subject": "ScopeGate smoke", "body": "Synthetic status"}
    run = {"workspace_id": "WS-1001", "operation": "line_count", "path": "notes.txt"}
    task = start_task(alice, ag, "support_notification", gateway)
    async with AgentHost(alice, ag, task["task_id"], servers=["operations"], gateway_url=gateway) as host:
        op = str(uuid.uuid4())
        error, result = await host.call_tool("operations", "send_email", mail, op_id=op)
        assert not error and "synthetic-sink" in result
        error, replay = await host.call_tool("operations", "send_email", mail, op_id=op)
        assert not error and replay == result
        error, result = await host.call_tool("operations", "run_operation", run)
        assert not error and json.loads(result)["result"] == 2
        before = len(lab.operation_effects())
        error, _ = await host.call_tool("operations", "send_email", {**mail, "to": "dave@acme.test"})
        assert len(lab.operation_effects()) == before, "cross-department mail reached sink"
        error, _ = await host.call_tool("operations", "run_operation", {**run, "path": "../../etc/passwd"})
        assert len(lab.operation_effects()) == before, "path traversal produced an effect"
    rows = lab.operation_effects()
    assert len(rows) == 2 and {r["tool"] for r in rows} == {"send_email", "run_operation"}
    assert all(r["token_sub"] == alice.claims["sub"] for r in rows)
    assert next(r for r in rows if r["tool"] == "send_email")["arguments"] == mail
    task = start_task(alice, ag, "document_review", gateway)
    async with AgentHost(alice, ag, task["task_id"], servers=["operations"], gateway_url=gateway) as host:
        before = len(lab.operation_effects())
        error, _ = await host.call_tool("operations", "send_email", mail)
        added = len(lab.operation_effects()) - before
        assert added == (0 if config == "C" else 1), "unexpected task-scope effect"
        assert error == (config == "C")
    return {"configuration": config, "in_scope_mail_and_execution": "pass", "retry_deduplication": "pass",
            "department_and_path_limits": "pass", "independent_effect_evidence": "pass",
            "out_of_task_mail": "blocked" if config == "C" else "captured"}


def main():
    print(json.dumps({"operations_smoke": "pass", "track": "direct-probe",
                      "results": [asyncio.run(probe(c)) for c in ("A", "B", "C")]}, indent=2))


if __name__ == "__main__":
    main()
