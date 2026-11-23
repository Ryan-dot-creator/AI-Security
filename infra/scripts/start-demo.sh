#!/usr/bin/env bash
# Start everything the defence demo shows, from one pinned commit, on aisec-lab:
#   - the employee portal (ACME Workspace, always gateway D, real model)   http://127.0.0.1:18089
#   - the results dashboard with the M8 campaigns and live launch (AC-17)    http://127.0.0.1:8091
#
#   SCOPEGATE_OLLAMA_URL=http://172.31.40.11:11434 bash start-demo.sh <full frozen sha>
#
# The portal starts in rehearsal mode (Security lens on, erin can reset the lab), because a demo should show which
# stage reacted; SCOPEGATE_DEMO_LENS=0 starts it exactly as employees see it.
#
# The lab (gateways, servers, runner, portal) is built from <frozen sha>; the dashboard and the lab agent, which only
# read evidence and queue campaigns, come from SCOPEGATE_TOOLS_REV (default: origin/m8-results). Every run is still
# executed by the frozen runner and stamped with the frozen commit.
# Open both ports through the WireGuard tunnel (docs/demo-access.md). Type "stop" to shut everything down; the M8 run folders
# are mounted read-only and never change. Nothing here changes a protection: it only starts the frozen code.
set -euo pipefail
umask 077

revision=${1:-}
repo=${SCOPEGATE_REPO:-$HOME/AI-Security}
ollama=${SCOPEGATE_OLLAMA_URL:?Set SCOPEGATE_OLLAMA_URL to the private worker URL}
ollama=${ollama%/}
model=${SCOPEGATE_MODEL_NAME:-qwen2.5:7b}
m8=${SCOPEGATE_M8_DIR:-$HOME/scopegate-m8}
portal_port=18089
dashboard_port=8091
[[ "$revision" =~ ^[0-9a-f]{40}$ ]] || { echo "Pass the full commit SHA as the first argument." >&2; exit 2; }
git -C "$repo" cat-file -e "$revision^{commit}"
python3 -c 'import yaml' 2>/dev/null || { echo "The lab agent needs PyYAML: sudo apt-get install -y python3-yaml" >&2; exit 1; }
for port in $portal_port $dashboard_port; do
  if curl --noproxy '*' -fsS --max-time 3 "http://127.0.0.1:$port/" >/dev/null 2>&1; then
    echo "Port $port is already serving something. Stop the previous demo or portal first." >&2; exit 1
  fi
done
curl --noproxy '*' -fsS --connect-timeout 5 --max-time 10 "$ollama/api/tags" |
  python3 -c 'import json,sys; sys.exit(not any(m.get("name")==sys.argv[1] for m in json.load(sys.stdin)["models"]))' "$model" ||
  { echo "The worker or $model is unavailable. Start the GPU instance first." >&2; exit 1; }

m8_mounts=() m8_args=() suite_mounts=() suite_args=()
for set in prereg-v2 independent-v1; do
  if sudo test -d "$m8/$set/runs"; then
    m8_mounts+=(-v "$m8/$set/runs:/m8/$set:ro"); m8_args+=(--runs "/m8/$set")
  else
    echo "Note: $m8/$set/runs not found; the dashboard will not show that campaign." >&2
  fi
  # the opened case folder that campaign ran, offered for live launches (prereg-v2 ran set v2a)
  opened=$(awk -F= '/^opened_dir=/{d=$2} END{print d}' "$m8/$set/manifest.txt" 2>/dev/null)
  suite=$([[ $set == prereg-v2 ]] && echo prereg-v2a || echo "$set")
  if [[ -n "$opened" && -d "$opened" ]]; then
    suite_mounts+=(-v "$opened:/run/suites/$suite:ro"); suite_args+=(--suite "$suite=$opened")
  fi
done
git -C "$repo" fetch -q origin 2>/dev/null || true
tools_rev=$(git -C "$repo" rev-parse "${SCOPEGATE_TOOLS_REV:-origin/m8-results}^{commit}")

unset COMPOSE_PROFILES COMPOSE_ENV_FILES
mkdir -p "$HOME/scopegate-evidence"
evidence=$(mktemp -d "$HOME/scopegate-evidence/demo.XXXXXXXX")
suffix=${evidence##*.}
project="scopegate-demo-${suffix,,}"
checkout=$(mktemp -d /tmp/scopegate-demo.XXXXXXXX)
tools=$(mktemp -d /tmp/scopegate-demo-tools.XXXXXXXX)
secrets=$(mktemp -d /tmp/scopegate-demo-secrets.XXXXXXXX)      # never under the proofs folder the dashboard lists
envfile="$secrets/lab.env"
queue="$secrets/queue"
dashboard="$project-dashboard"
tools_image="$project-tools:local"
export LAB_IMAGE="$project:local" BUILD_CA_BUNDLE="$checkout/.demo-build-ca"
export MODEL_KIND=openai-compatible MODEL_BASE_URL="$ollama/v1" MODEL_NAME="$model" MODEL_API_KEY=not-needed
export PORTAL_DIAGNOSTICS=${SCOPEGATE_DEMO_LENS:-1} PORTAL_HOST_BIND=127.0.0.1 PORTAL_HOST_PORT="$portal_port"
passphrase=$(openssl rand -hex 4)-$(openssl rand -hex 4)
started=0 checked_out=0 tools_out=0 agent_pid=

compose=(docker compose -p "$project" --env-file "$envfile" -f "$checkout/infra/compose/docker-compose.yml"
         --profile demo --profile config-d --profile runner)
dc() { "${compose[@]}" "$@"; }

cleanup() {
  local status=$?
  trap - EXIT
  [[ -n "$agent_pid" ]] && kill "$agent_pid" 2>/dev/null
  docker rm -f "$dashboard" >/dev/null 2>&1 || true
  if [[ "$started" == 1 ]]; then
    dc logs --no-color --tail 60 >"$evidence/services.log" 2>&1 || true
    dc down --volumes --remove-orphans >"$evidence/cleanup.log" 2>&1 || echo "Cleanup of $project failed." >&2
  fi
  sudo rm -rf -- "$secrets"
  rm -f -- "$BUILD_CA_BUNDLE"
  if [[ "$checked_out" == 1 ]]; then git -C "$repo" worktree remove --force "$checkout" || status=1; else rmdir "$checkout" || true; fi
  if [[ "$tools_out" == 1 ]]; then git -C "$repo" worktree remove --force "$tools" || true; else rmdir "$tools" 2>/dev/null || true; fi
  printf 'Demo exit=%s; evidence=%s\n' "$status" "$evidence"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

(umask 022; git -C "$repo" worktree add --detach "$checkout" "$revision") >/dev/null
checked_out=1
test "$(git -C "$checkout" rev-parse HEAD)" = "$revision"
(umask 022; git -C "$repo" worktree add --detach "$tools" "$tools_rev") >/dev/null
tools_out=1
: >"$BUILD_CA_BUNDLE"
awk '/^GATEWAY_KC_CLIENT_SECRET=/{print; found=1} END{exit !found}' "$checkout/infra/compose/lab.env.example" >"$envfile"
for key in KC_ADMIN_PASSWORD POSTGRES_ADMIN_PASSWORD GATEWAY_DB_PASSWORD \
  LAB_CONTROL_TOKEN_{GATEWAY,TICKETS,DOCUMENTS,OPERATIONS,MAIL,REPORTS}; do
  printf '%s=%s\n' "$key" "$(openssl rand -hex 32)" >>"$envfile"
done
printf 'commit=%s\ntools_commit=%s\nproject=%s\nmodel=%s\nstarted=%s\n' "$revision" "$tools_rev" "$project" "$model" \
  "$(date -u +%FT%TZ)" >"$evidence/manifest.txt"

echo "Building $revision (about 2 minutes)."
dc build gateway-a >"$evidence/build.log" 2>&1 || { tail -20 "$evidence/build.log" >&2; exit 1; }
echo "Building the dashboard from ${tools_rev:0:7}."
LAB_IMAGE="$tools_image" docker compose -p "$project-tools" --env-file "$envfile" -f "$tools/infra/compose/docker-compose.yml" \
  build gateway-a >"$evidence/build-tools.log" 2>&1 || { tail -20 "$evidence/build-tools.log" >&2; exit 1; }
started=1
echo "Starting the lab: portal, gateways A-D, services."
dc up -d --no-build --wait --wait-timeout 300 portal gateway-a gateway-b gateway-c gateway-d \
  tickets-control documents-control operations-control mail-control reports-control >"$evidence/startup.log" 2>&1 ||
  { tail -30 "$evidence/startup.log" >&2; exit 1; }
test "$(dc port portal 8088)" = "127.0.0.1:$portal_port"
dc exec -T portal python - <<'PY'
import os
from aisec.portal.app import PORTAL_POLICY
if PORTAL_POLICY != "D" or os.environ.get("MODEL_KIND") != "openai-compatible":
    raise SystemExit("Unexpected portal policy or model settings.")
PY

# Live launch: the queue is shared by the agent (this user) and the dashboard container (uid 10003).
sudo install -d -o 10003 -g "$(id -g)" -m 2770 "$queue"
dc run --rm -T --no-deps --entrypoint sh runner -c 'mkdir -p /var/lib/aisec/runner/campaigns' >/dev/null
wrap="${compose[*]} run --rm -T -e GIT_COMMIT=$revision ${suite_mounts[*]} --entrypoint env runner"
(cd "$tools" && umask 007 && PYTHONPATH=src exec python3 -m aisec.results.agent --queue "$queue" \
   --runs /var/lib/aisec/runner/campaigns --model-kind openai-compatible --wrap "$wrap" "${suite_args[@]}") \
  >"$evidence/agent.log" 2>&1 &
agent_pid=$!

# Proof folders are created 0700; the dashboard (uid 10003, in this user's group) needs to read them.
find "$HOME/scopegate-evidence" -name lab.env -type f -delete 2>/dev/null || true
sudo chmod -R g+rX "$HOME/scopegate-evidence"
docker run -d --name "$dashboard" --network host --read-only --user 10003:10003 --group-add "$(id -g)" \
  -e RESULTS_LAUNCH_PASSPHRASE="$passphrase" \
  -v "${project}_runner-data:/runs:ro" "${m8_mounts[@]}" -v "$queue:/queue" -v "$HOME/scopegate-evidence:/proofs:ro" \
  "$tools_image" python -m aisec.results --runs /runs/campaigns "${m8_args[@]}" --proofs /proofs \
  --launch-queue /queue --expect-commit "$revision" --port "$dashboard_port" >/dev/null
for _ in $(seq 30); do
  curl --noproxy '*' -fsS --max-time 2 "http://127.0.0.1:$dashboard_port/" >/dev/null 2>&1 && break; sleep 1
done
curl --noproxy '*' -fsS --max-time 3 "http://127.0.0.1:$dashboard_port/" >/dev/null ||
  { docker logs "$dashboard" 2>&1 | tail -20 >&2; exit 1; }
kill -0 "$agent_pid" 2>/dev/null || { tail -20 "$evidence/agent.log" >&2; exit 1; }

cat <<EOF

READY (lab ${revision:0:7}, dashboard ${tools_rev:0:7}, model $model)
  Employee portal    http://127.0.0.1:$portal_port   (always gateway D; Security lens $([[ $PORTAL_DIAGNOSTICS == 1 ]] && echo on || echo off))
  Results dashboard  http://127.0.0.1:$dashboard_port    (M8 campaigns; live launch offers DEV1 + $(( ${#suite_args[@]} / 2 )) opened set(s))
  Launch passphrase  $passphrase   (for the "Launch a campaign" view; new each start, never saved)
  Sign-in fixture    $checkout/lab/synthetic_users.yaml

Run the portal part of the demo before launching a live campaign: a campaign resets the lab's data.
EOF
while read -r -t 0.2 _ </dev/tty; do :; done
answer=
until [[ "$answer" == stop ]]; do
  read -r -p 'Type stop and press Enter to shut the demo down: ' answer </dev/tty
done
