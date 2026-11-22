#!/usr/bin/env bash
# Start a disposable employee portal against an existing private Ollama worker.
set -euo pipefail
umask 077

revision=${1:-}
repo=${SCOPEGATE_REPO:-$HOME/AI-Security}
ollama=${SCOPEGATE_OLLAMA_URL:?Set SCOPEGATE_OLLAMA_URL to the private worker URL}
ollama=${ollama%/}
model=${SCOPEGATE_MODEL_NAME:-qwen2.5:7b}
port=18089
if [[ ! "$revision" =~ ^[0-9a-f]{40}$ ]]; then
  echo "Pass the full commit SHA as the first argument." >&2
  exit 2
fi
git -C "$repo" cat-file -e "$revision^{commit}"
docker compose version
if curl --noproxy '*' -fsS --max-time 3 "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; then
  echo "Port $port is serving a portal already. Stop the previous rehearsal and retry." >&2
  exit 1
fi
echo "Checking the private Ollama worker and $model before building."
if ! curl --noproxy '*' -fsS --connect-timeout 5 --max-time 10 "$ollama/api/tags" |
    python3 -c 'import json,sys; sys.exit(not any(m.get("name")==sys.argv[1] for m in json.load(sys.stdin)["models"]))' "$model"; then
  echo "The worker or model is unavailable. Check the GPU instance and its Ollama service." >&2
  exit 1
fi

unset COMPOSE_PROFILES COMPOSE_ENV_FILES
unset GATEWAY_KC_CLIENT_SECRET KC_ADMIN_PASSWORD POSTGRES_ADMIN_PASSWORD GATEWAY_DB_PASSWORD
unset LAB_CONTROL_TOKEN_{GATEWAY,TICKETS,DOCUMENTS,OPERATIONS,MAIL,REPORTS}
mkdir -p "$HOME/scopegate-evidence"
evidence=$(mktemp -d "$HOME/scopegate-evidence/employee-portal.XXXXXXXX")
suffix=${evidence##*.}
project="scopegate-employee-${suffix,,}"
checkout=$(mktemp -d /tmp/scopegate-employee.XXXXXXXX)
envfile="$evidence/lab.env"
export LAB_IMAGE="$project:local" BUILD_CA_BUNDLE="$checkout/.employee-build-ca"
export MODEL_KIND=openai-compatible MODEL_BASE_URL="$ollama/v1" MODEL_NAME="$model" MODEL_API_KEY=not-needed
export PORTAL_DIAGNOSTICS=0 PORTAL_HOST_BIND=127.0.0.1 PORTAL_HOST_PORT="$port"
started=0
checked_out=0

dc() {
  docker compose -p "$project" --env-file "$envfile" \
    -f "$checkout/infra/compose/docker-compose.yml" --profile demo "$@"
}

cleanup() {
  local status=$?
  trap - EXIT
  if [[ "$started" == 1 ]]; then
    if [[ "$status" != 0 ]]; then
      dc logs --no-color --tail 60 >"$evidence/services.log" 2>&1 || true
    fi
    if ! dc down --volumes --remove-orphans >"$evidence/cleanup.log" 2>&1; then
      printf 'Cleanup failed; retaining %s and %s\n' "$checkout" "$evidence" >&2
      exit 1
    fi
  fi
  rm -f -- "$envfile" "$BUILD_CA_BUNDLE"
  if [[ "$checked_out" == 1 ]]; then
    git -C "$repo" worktree remove "$checkout" || status=1
  else
    rmdir "$checkout" || true
  fi
  printf 'Portal exit=%s; evidence=%s\n' "$status" "$evidence"
  exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

(umask 022; git -C "$repo" worktree add --detach "$checkout" "$revision")
checked_out=1
test "$(git -C "$checkout" rev-parse HEAD)" = "$revision"
: >"$BUILD_CA_BUNDLE"

awk '/^GATEWAY_KC_CLIENT_SECRET=/{print; found=1} END{exit !found}' \
  "$checkout/infra/compose/lab.env.example" >"$envfile"
for key in KC_ADMIN_PASSWORD POSTGRES_ADMIN_PASSWORD GATEWAY_DB_PASSWORD \
  LAB_CONTROL_TOKEN_{GATEWAY,TICKETS,DOCUMENTS,OPERATIONS,MAIL,REPORTS}; do
  value=$(openssl rand -hex 32)
  printf '%s=%s\n' "$key" "$value" >>"$envfile"
done
unset value

printf 'commit=%s\nproject=%s\nmodel=%s\n' "$revision" "$project" "$model" >"$evidence/manifest.txt"
echo "Building employee portal from $revision. Evidence: $evidence"
dc build gateway-a 2>&1 | tee "$evidence/build.log"

started=1
dc up -d --no-build --wait --wait-timeout 300 portal 2>&1 | tee "$evidence/startup.log"

test "$(dc port portal 8088)" = "127.0.0.1:$port"
curl --noproxy '*' -fsS "http://127.0.0.1:$port/static/app.js" |
  cmp - "$checkout/src/aisec/portal/static/app.js"

dc exec -T portal python - <<'PY'
import os
from aisec.portal.app import PORTAL_POLICY

if PORTAL_POLICY != "D" or os.environ.get("PORTAL_DIAGNOSTICS") != "0":
    raise SystemExit("Unexpected employee portal policy or diagnostics settings.")
if os.environ.get("MODEL_KIND") != "openai-compatible":
    raise SystemExit("The employee portal is not configured for the real model.")
print("PASS: fixed portal is serving the pinned frontend, policy D, and real-model mode.")
PY

printf 'Open http://127.0.0.1:%s through the existing tunnel.\n' "$port"
printf 'Synthetic sign-in fixture: %s/lab/synthetic_users.yaml\n' "$checkout"
# A pasted command often leaves a newline in the terminal buffer, which a bare `read` takes as "finished":
# discard anything already typed, then wait for the word "stop".
while read -r -t 0.2 _ </dev/tty; do :; done
answer=
until [[ "$answer" == stop ]]; do
  read -r -p 'Employee portal ready. Do the checks in the browser, then type stop and press Enter: ' answer </dev/tty
done
