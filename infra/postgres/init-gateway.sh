#!/usr/bin/env bash
# Runs only when the official PostgreSQL image initializes an empty data volume.
set -euo pipefail
: "${GATEWAY_DB_PASSWORD:?set GATEWAY_DB_PASSWORD}"
if [[ "$GATEWAY_DB_PASSWORD" == "${POSTGRES_PASSWORD:-}" ]]; then
  echo "Gateway and PostgreSQL administrator passwords must be different." >&2
  exit 1
fi
psql --username "${POSTGRES_USER:-postgres}" --dbname "$POSTGRES_DB" -v ON_ERROR_STOP=1 <<'SQL'
\getenv gateway_password GATEWAY_DB_PASSWORD
CREATE ROLE scopegate_gateway LOGIN PASSWORD :'gateway_password'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
REVOKE CONNECT, TEMPORARY ON DATABASE scopegate FROM PUBLIC;
GRANT CONNECT, CREATE ON DATABASE scopegate TO scopegate_gateway;
SQL
