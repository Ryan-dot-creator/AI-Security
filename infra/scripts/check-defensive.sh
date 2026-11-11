#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
exec "${PYTHON:-python3}" -m pytest -q --tb=short \
  tests/test_schema_integrity.py::test_discovery_deadline_denies_and_allows_recovery \
  tests/test_schema_integrity.py::test_description_change_after_discovery_never_reaches_model_or_execution \
  tests/test_schema_integrity.py::test_invalid_catalog_is_an_error_and_can_be_retried \
  tests/test_schema_integrity.py::test_unknown_tool_cannot_be_forwarded \
  tests/test_schema_integrity.py::test_invalid_opa_response_cannot_authorize_or_consume_operation \
  tests/test_schema_integrity.py::test_invalid_live_identity_denies_before_backend \
  tests/test_compose_verifier.py tests/test_compose_topology.py
