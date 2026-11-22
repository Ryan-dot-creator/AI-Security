#!/usr/bin/env bash
# Native Qdrant for local development; no public listener or telemetry.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"
data="$repo/var/qdrant"
mkdir -p "$data"
umask 077
cat >"$data/local.yaml" <<YAML
storage:
  storage_path: "$data/storage"
  snapshots_path: "$data/snapshots"
service:
  host: 127.0.0.1
  http_port: 6333
  grpc_port: 6334
cluster:
  enabled: false
telemetry_disabled: true
YAML
cd "$data"
exec "${QDRANT_BIN:-qdrant}" --config-path "$data/local.yaml"
