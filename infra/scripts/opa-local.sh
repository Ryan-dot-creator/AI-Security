#!/usr/bin/env bash
# Run the OPA 1.22.2 decision service for local tests. Use a separate terminal.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"
exec "${OPA_BIN:-opa}" run --server --addr=127.0.0.1:8181 \
  "$repo/infra/opa/tickets.rego" "$repo/lab/policy_data.json"
