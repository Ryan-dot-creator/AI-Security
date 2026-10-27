# Decision records

Each record mirrors an entry in the cahier's decision log (§18). Records are immutable once accepted; a later
record supersedes an earlier one explicitly.

| ID | Title | Status |
|---|---|---|
| [D-01](D-01-freeze-v2.1.md) | Freeze cahier v2.1 as the implementation baseline | Accepted |
| [D-02](D-02-task-binding-user-session-agent.md) | Bind task execution to user, session and agent | Accepted, implemented |
| [D-03](D-03-baseline-keeps-authentication.md) | Configuration A keeps authentication, token issuance and backend authorization | Accepted, implemented |
| [D-04](D-04-logical-operation-idempotency.md) | Idempotency keyed on logical-operation identifiers | Accepted, implemented |
| [D-05](D-05-oracle-independence-by-method.md) | Oracle independence by method, not disjoint marker lists | Accepted, implemented |
| [D-06](D-06-sts-wording-until-validated.md) | STS-modelled wording until conformance is validated | Accepted; AC-18 passes for P0 path |
| [D-07](D-07-keycloak-26.8.0.md) | Pin Keycloak 26.8.0 | Accepted |
| [D-08](D-08-retain-gateway-minting.md) | Retain gateway token minting over Keycloak token exchange | Accepted (evidence-based) |
| [D-09](D-09-gateway-client-id-equals-resource.md) | Gateway's Keycloak client id equals its resource identifier | Accepted |
| [D-10](D-10-mcp-sdk-2.x-own-bridge.md) | MCP SDK 2.3.0 with an in-house LangChain tool bridge | Accepted |
| [D-11](D-11-p0-simplifications.md) | P0 simplifications: SQLite, Python policy, configurations A and B only | Accepted, temporary |
| [D-12](D-12-attack-corpus-count.md) | Attack-corpus count: 160 base + 100 variants = 260; direct probes separate | Accepted |
| D-13 | Scope for the 4 December deadline ([roadmap](../roadmap.md#scope-proposal-for-4-december-decision-d-13-not-yet-agreed)) | Proposed — needs supervisor agreement |
| [D-14](D-14-compose-topology.md) | Lab topology: one gateway per configuration, separate lab-control channel | Accepted, implemented |
| [D-15](D-15-preregistration-sealing.md) | Pre-registered evaluation set sealed (encrypted) in the repository | Accepted, implemented |
