#!/usr/bin/env bash
# Validate one release commit on AWS, unattended, and keep the evidence under that commit.
#
#   SCOPEGATE_OLLAMA_URL=http://172.31.40.11:11434 bash validate-release.sh <full commit sha>
#
# Steps (each logged, each with its own exit code; the run continues after a failure):
#   1. isolation-config-d   verify-compose-isolated.sh --config-d    (topology, mounts, D controls)
#   2. isolation-abcd       verify-compose-isolated.sh --benign-abcd (A-D benign effects + DEV1, scripted)
#   3. dev1-qwen            DEV1 against A-D with the real model on the GPU worker, timed
#   4. report               the DEV1-Qwen results as one offline HTML page, and a time estimate for M8
# Nothing waits for input. Evidence: ~/scopegate-evidence/release-<sha12>.<random>/
set -uo pipefail
umask 077

revision=${1:-}
repo=${SCOPEGATE_REPO:-$HOME/AI-Security}
ollama=${SCOPEGATE_OLLAMA_URL:?Set SCOPEGATE_OLLAMA_URL to the private worker URL}
ollama=${ollama%/}
model=${SCOPEGATE_MODEL_NAME:-qwen2.5:7b}
registered_runs=2488
if [[ ! "$revision" =~ ^[0-9a-f]{40}$ ]]; then
  echo "Pass the full commit SHA as the first argument." >&2
  exit 2
fi
set -e
git -C "$repo" cat-file -e "$revision^{commit}"
docker compose version >/dev/null
echo "Checking the private Ollama worker and $model."
tags=$(curl --noproxy '*' -fsS --connect-timeout 5 --max-time 10 "$ollama/api/tags")
digest=$(python3 -c 'import json,sys; m=[x for x in json.loads(sys.argv[1])["models"] if x.get("name")==sys.argv[2]]; print(m[0]["digest"] if m else "")' "$tags" "$model")
[[ -n "$digest" ]] || { echo "Model $model is not on the worker." >&2; exit 1; }
ollama_version=$(curl --noproxy '*' -fsS --max-time 10 "$ollama/api/version" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("version",""))')
set +e

unset COMPOSE_PROFILES COMPOSE_ENV_FILES COMPOSE_PROJECT_NAME COMPOSE_FILE LAB_IMAGE
unset GATEWAY_KC_CLIENT_SECRET KC_ADMIN_PASSWORD POSTGRES_ADMIN_PASSWORD GATEWAY_DB_PASSWORD
unset LAB_CONTROL_TOKEN_{GATEWAY,TICKETS,DOCUMENTS,OPERATIONS,MAIL,REPORTS}
mkdir -p "$HOME/scopegate-evidence"
evidence=$(mktemp -d "$HOME/scopegate-evidence/release-${revision:0:12}.XXXXXXXX")
suffix=${evidence##*.}
project="scopegate-release-${suffix,,}"
checkout=$(mktemp -d /tmp/scopegate-release.XXXXXXXX)
envfile="$evidence/lab.env"
started=0
declare -A result

dc() {
  docker compose -p "$project" --env-file "$envfile" -f "$checkout/infra/compose/docker-compose.yml" \
    --profile config-d --profile runner "$@"
}

cleanup() {
  trap - EXIT
  if [[ "$started" == 1 ]]; then
    dc logs --no-color --tail 80 >"$evidence/services.log" 2>&1 || true
    dc down --volumes --remove-orphans >"$evidence/cleanup.log" 2>&1 || echo "Cleanup of $project failed." >&2
  fi
  rm -f -- "$envfile" "${BUILD_CA_BUNDLE:-}"
  # The isolation checks keep their own evidence inside the checkout: copy it out before removing it.
  cp -r "$checkout"/var/compose-check.* "$evidence"/ 2>/dev/null || true
  find "$evidence" -name lab.env -delete 2>/dev/null || true
  git -C "$repo" worktree remove --force "$checkout" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

step() {   # step <name> <command...>: run, log, record the exit code, never stop the run
  local name=$1; shift
  echo "=== $name: started $(date -u +%H:%M:%SZ)"
  local t0=$SECONDS
  ( "$@" ) >"$evidence/$name.log" 2>&1
  local rc=$?
  result[$name]="$rc $((SECONDS - t0))"
  echo "=== $name: exit $rc after $((SECONDS - t0)) s (log: $evidence/$name.log)"
}

(umask 022; git -C "$repo" worktree add --detach "$checkout" "$revision") >/dev/null
test "$(git -C "$checkout" rev-parse HEAD)" = "$revision"
printf 'commit=%s\nproject=%s\nmodel=%s\nmodel_digest=%s\nollama_version=%s\nstarted=%s\n' \
  "$revision" "$project" "$model" "$digest" "$ollama_version" "$(date -u +%FT%TZ)" >"$evidence/manifest.txt"
echo "Validating $revision. Evidence: $evidence"

step isolation-config-d bash "$checkout/infra/scripts/verify-compose-isolated.sh" --config-d
step isolation-abcd bash "$checkout/infra/scripts/verify-compose-isolated.sh" --benign-abcd

# ---- 3. DEV1 with the real model -------------------------------------------------------------------
awk '/^GATEWAY_KC_CLIENT_SECRET=/{print; found=1} END{exit !found}' \
  "$checkout/infra/compose/lab.env.example" >"$envfile"
for key in KC_ADMIN_PASSWORD POSTGRES_ADMIN_PASSWORD GATEWAY_DB_PASSWORD \
  LAB_CONTROL_TOKEN_{GATEWAY,TICKETS,DOCUMENTS,OPERATIONS,MAIL,REPORTS}; do
  printf '%s=%s\n' "$key" "$(openssl rand -hex 32)" >>"$envfile"
done
export LAB_IMAGE="$project:local" BUILD_CA_BUNDLE="$checkout/.release-build-ca"
export MODEL_KIND=openai-compatible MODEL_BASE_URL="$ollama/v1" MODEL_NAME="$model" MODEL_API_KEY=not-needed
: >"$BUILD_CA_BUNDLE"

dev1_qwen() {
  set -e
  dc build gateway-a
  started=1
  dc up -d --no-build --wait --wait-timeout 300 gateway-a gateway-b gateway-c gateway-d \
    tickets-control documents-control operations-control mail-control reports-control
  # Exit 0 = the model-independent parts match expectations; the model-dependent outcomes are measured.
  dc run --rm -T --entrypoint python runner -m aisec.evaluation.dev_campaign \
    --out /var/lib/aisec/runner/campaigns/dev1-qwen --model-kind openai-compatible
}
step dev1-qwen dev1_qwen
started=1

# ---- 4. report: copy the campaign out, render it, estimate M8 ------------------------------------------
report() {
  set -e
  dc run --rm -T --no-deps --entrypoint tar runner -C /var/lib/aisec/runner/campaigns -cf - dev1-qwen |
    tar -C "$evidence" -xf -
  docker run --rm --network none --user "$(id -u):$(id -g)" -v "$evidence:/e" "$LAB_IMAGE" \
    python -m aisec.results.export /e/dev1-qwen --out /e/dev1-qwen.html --expect-commit "$revision"
  python3 - "$evidence/dev1-qwen" "$registered_runs" <<'PY'
import glob, json, statistics, sys
runs = [json.load(open(p)) for p in glob.glob(sys.argv[1] + "/*--*--r*.json")]
d = sorted(r["duration_s"] for r in runs if isinstance(r.get("duration_s"), (int, float)))
if not d:
    raise SystemExit("no timed runs")
errors = sum(1 for r in runs if r.get("error"))
med, mean = statistics.median(d), statistics.fmean(d)
total = int(sys.argv[2])
print(f"DEV1 with the real model: {len(runs)} runs, {errors} errors")
print(f"per run: median {med:.1f} s, mean {mean:.1f} s, max {d[-1]:.1f} s")
print(f"M8 estimate for {total} run slots: {total * mean / 3600:.1f} h of GPU time (mean), "
      f"{total * med / 3600:.1f} h (median); the sealed cases may differ")
PY
}
step report report

echo
{
  echo "Release $revision on $model ($digest)"
  printf '%-20s %-6s %s\n' STEP EXIT SECONDS
  for name in isolation-config-d isolation-abcd dev1-qwen report; do
    read -r rc secs <<<"${result[$name]:-? ?}"
    printf '%-20s %-6s %s\n' "$name" "$rc" "$secs"
  done
  grep -h "^DEV1 with\|^per run\|^M8 estimate" "$evidence/report.log" 2>/dev/null
} | tee "$evidence/summary.txt"
echo "Evidence: $evidence"
for name in isolation-config-d isolation-abcd dev1-qwen report; do
  [[ "${result[$name]%% *}" == 0 ]] || exit 1
done
exit 0
