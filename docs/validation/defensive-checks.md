# Defensive checks on pull requests

The **Defensive checks** workflow runs gateway and Compose cleanup tests when
a pull request changes source, tests, infrastructure, or lab configuration.
It uses controlled responses and temporary state to test catalog deadlines and
recovery, schema decisions, failed policy and identity checks, and cleanup of
the disposable Compose project. It needs no cloud credentials, GPU, or model.

To run the same checks from a checkout with Python 3.12:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[test]"
bash infra/scripts/check-defensive.sh
```

The cleanup tests simulate Docker. After those tests pass, a second job
starts a disposable Compose project and inspects its live network memberships,
internal network settings, and published ports. This verifies the Docker
topology, without probing network services. The job also checks gateway-state
volume membership, read-only backend data mounts, and the signing key's file
type, owner and mode. It does not read the contents of the key.
The same job checks a legitimate mail action in A–D. It reads the synthetic mail
journal to verify one effect per configuration and confirms that D has no
effect before approval and execution.
To run the same live check, use
`bash infra/scripts/verify-compose-isolated.sh --benign-abcd` from a clean
checkout and record the exact commit. Neither job measures model behavior.
