#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
unset COMPOSE_PROFILES
umask 077
inputs=$(mktemp -d "${RUNNER_TEMP:-/tmp}/scopegate-workspace.XXXXXXXX")
build_ca=$(mktemp "$PWD/.portal-build-ca.XXXXXXXX")
project="scopegate-workspace-${inputs##*.}"
project=${project,,}
envfile="$inputs/lab.env"
export LAB_IMAGE="$project:local" BUILD_CA_BUNDLE="$build_ca"
export PORTAL_HOST_BIND=127.0.0.1 PORTAL_HOST_PORT=18088 MODEL_KIND=simulated-injectable PORTAL_DIAGNOSTICS=1

dc() {
  docker compose -p "$project" --env-file "$envfile" \
    -f infra/compose/docker-compose.yml --profile demo --profile config-d "$@"
}

cleanup() {
  result=$?
  trap - EXIT
  if [[ ${started:-0} == 1 ]]; then
    if [[ $result != 0 ]]; then dc ps -a || true; fi
    if ! dc down --volumes --remove-orphans; then
      echo "Could not remove rehearsal project $project" >&2
      result=1
    fi
  fi
  rm -f -- "$envfile" "$build_ca"
  rmdir -- "$inputs" || true
  exit "$result"
}
trap cleanup EXIT

awk '/^GATEWAY_KC_CLIENT_SECRET=/{print; found=1} END{exit !found}' \
  infra/compose/lab.env.example > "$envfile"
for name in KC_ADMIN_PASSWORD LAB_CONTROL_TOKEN_GATEWAY LAB_CONTROL_TOKEN_TICKETS \
  LAB_CONTROL_TOKEN_DOCUMENTS LAB_CONTROL_TOKEN_OPERATIONS LAB_CONTROL_TOKEN_MAIL \
  LAB_CONTROL_TOKEN_REPORTS POSTGRES_ADMIN_PASSWORD GATEWAY_DB_PASSWORD; do
  value=$(openssl rand -hex 32)
  printf '%s=%s\n' "$name" "$value" >> "$envfile"
done
unset value

started=1
dc up -d --build --wait --wait-timeout 300 portal gateway-d
test "$(dc port portal 8088)" = "127.0.0.1:$PORTAL_HOST_PORT"
python .github/rehearsal/ticket-browser.py
