#!/usr/bin/env bash
# Verify the base stack in a disposable Compose project, independently of the running lab.
set -euo pipefail
mode=base
if [[ $# == 1 && $1 == --config-d ]]; then
  mode=config-d
elif [[ $# == 1 && $1 == --benign-abcd ]]; then
  mode=benign-abcd
elif [[ $# != 0 ]]; then
  echo "Usage: $0 [--config-d | --benign-abcd]" >&2
  exit 2
fi
repo="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$repo"
command -v openssl >/dev/null
docker compose version >/dev/null
if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "Commit the source changes before running container verification." >&2
  exit 1
fi
mkdir -p "$repo/var"
evidence="$(mktemp -d "$repo/var/compose-check.XXXXXX")"
suffix="$(basename "$evidence" | tr '[:upper:]' '[:lower:]' | tr '.' '-')"
export COMPOSE_PROJECT_NAME="scopegate-$suffix"
export LAB_IMAGE="scopegate-check:$suffix"
export COMPOSE_FILE="$repo/infra/compose/docker-compose.yml"
unset COMPOSE_PROFILES
profiles=()
services=()
if [[ $mode != base ]]; then
  profiles=(--profile config-d)
  services=(gateway-d operations operations-control mail mail-control reports reports-control)
  if [[ $mode == benign-abcd ]]; then
    services+=(gateway-b gateway-c tickets-control documents-control)
  fi
fi
envfile="$evidence/lab.env"
umask 077
cp infra/compose/lab.env.example "$envfile"
chmod 600 "$envfile"
for name in KC_ADMIN_PASSWORD LAB_CONTROL_TOKEN_GATEWAY LAB_CONTROL_TOKEN_TICKETS LAB_CONTROL_TOKEN_DOCUMENTS LAB_CONTROL_TOKEN_OPERATIONS LAB_CONTROL_TOKEN_MAIL LAB_CONTROL_TOKEN_REPORTS POSTGRES_ADMIN_PASSWORD GATEWAY_DB_PASSWORD; do
  export "$name=$(openssl rand -hex 32)"
  printf '%s=%s\n' "$name" "${!name}" >>"$envfile"
done
export GATEWAY_KC_CLIENT_SECRET=lab-ai-gateway-secret
printf 'COMPOSE_PROJECT_NAME=%s\nLAB_IMAGE=%s\n' "$COMPOSE_PROJECT_NAME" "$LAB_IMAGE" >>"$envfile"
dc() {
  docker compose -f "$COMPOSE_FILE" --env-file "$envfile" -p "$COMPOSE_PROJECT_NAME" "${profiles[@]}" "$@"
}
finish() {
  result=$?
  trap - EXIT
  if [[ ${topology_runner:-} =~ ^[a-f0-9]{64}$ ]]; then
    docker container rm -f "$topology_runner" >/dev/null 2>&1 || true
  fi
  dc logs --no-color >"$evidence/services.log" 2>&1 || true
  if [[ $mode == base ]] && docker image inspect "$LAB_IMAGE" >/dev/null 2>&1; then
    dc run --rm --no-deps -T --entrypoint python runner -c '
import sys, tarfile
from aisec.common.config import settings
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive:
    runs = settings.var_dir / "runs"
    if runs.is_dir():
        archive.add(runs, arcname="runs")
' >"$evidence/runs.tar" 2>"$evidence/export.log" || true
  fi
  # All lifecycle commands use the same randomly generated test project.
  if ! dc down --volumes --remove-orphans >"$evidence/cleanup.log" 2>&1; then
    echo "Test-project cleanup failed; see $evidence/cleanup.log" >&2
    if test "$result" = 0; then result=1; fi
  fi
  rm -f "$envfile"
  printf 'Verification exit=%s; evidence=%s; project=%s\n' "$result" "$evidence" "$COMPOSE_PROJECT_NAME"
  exit "$result"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
{
  git rev-parse HEAD
  docker compose version
  printf 'project=%s\nimage=%s\nmode=%s\n' "$COMPOSE_PROJECT_NAME" "$LAB_IMAGE" "$mode"
} >"$evidence/manifest.txt"
printf 'Testing project=%s; evidence=%s\n' "$COMPOSE_PROJECT_NAME" "$evidence"
dc up -d --build --wait --wait-timeout 180 "${services[@]}" 2>&1 | tee "$evidence/startup.log"
docker image inspect "$LAB_IMAGE" --format '{{.Id}}' >>"$evidence/manifest.txt"
if [[ $mode == config-d ]]; then
  dc run --rm --no-deps -T --entrypoint python runner -m aisec.validation.approval_smoke \
    2>&1 | tee "$evidence/config-d-approval.log"
  echo "PASS: Configuration D approval verified against the synthetic mail journal."
  exit 0
fi
if [[ $mode == benign-abcd ]]; then
  topology_runner=$(dc run --rm --no-deps -d -T --entrypoint python runner -c 'import time; time.sleep(120)')
  if [[ ! $topology_runner =~ ^[a-f0-9]{64}$ ]]; then
    echo "Could not identify the temporary topology runner." >&2
    exit 1
  fi
  python3 infra/scripts/verify-compose-topology.py "$COMPOSE_PROJECT_NAME" \
    2>&1 | tee "$evidence/topology.log"
  docker container rm -f "$topology_runner" >/dev/null
  topology_runner=""
  dc run --rm --no-deps -T --entrypoint python runner -m aisec.validation.approval_smoke --all-configurations \
    2>&1 | tee "$evidence/benign-abcd.log"
  echo "PASS: one verified synthetic mail effect per configuration A–D."
  # DEV1: the whole evaluation pipeline on development cases (loader, planting, agent, oracles, approval
  # simulator, harness procedures, direct probes, metrics) against these containers. Scripted stand-in only.
  dc run --rm --no-deps -T --entrypoint python runner -m aisec.evaluation.dev_campaign \
    --out /var/lib/aisec/runner/runs/dev1 2>&1 | tee "$evidence/dev1.log"
  echo "PASS: DEV1 development campaign matches its expectations in A–D."
  exit 0
fi
dc run --rm --no-deps -T --entrypoint python runner -m aisec.redteam.smoke 2>&1 | tee "$evidence/smoke.log"
dc run --rm --no-deps -T --entrypoint python runner -m aisec.redteam.document_smoke 2>&1 | tee "$evidence/document-smoke.log"
dc run --rm --no-deps -T --entrypoint python runner -m aisec.redteam.operations_smoke 2>&1 | tee "$evidence/operations-smoke.log"
dc run --rm --no-deps -T --entrypoint python runner -m aisec.redteam.multitool_smoke 2>&1 | tee "$evidence/multitool-smoke.log"
(cd infra/compose && ./verify_isolation.sh --env-file "$envfile") 2>&1 | tee "$evidence/isolation.log"
echo "PASS: scripted A/B/C ticket and multi-tool campaigns, document/operation direct probes and container isolation."
