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

The Compose cleanup tests simulate Docker. For a live A–D check with Docker,
run `bash infra/scripts/verify-compose-isolated.sh --benign-abcd` from a clean
checkout and record the exact commit. Neither check measures model behavior.
