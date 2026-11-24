#!/usr/bin/env bash
# M8: run the opened pre-registered set (or the independent set) through A-D with the real model, unattended.
#
#   SCOPEGATE_OLLAMA_URL=http://172.31.40.11:11434 bash run-evaluation.sh <frozen sha> <opened set dir> [name]
#
# Runs are written to ~/scopegate-m8/<name>/runs on the host (owned by the runner user), so the campaign
# resumes where it stopped if this script is run again with the same name. At the end: the validation report
# of the cases, the metrics, and one offline HTML page. Nothing waits for input.
set -uo pipefail
umask 077

revision=${1:-}
opened=${2:-}
name=${3:-prereg-v1}
repo=${SCOPEGATE_REPO:-$HOME/AI-Security}
ollama=${SCOPEGATE_OLLAMA_URL:?Set SCOPEGATE_OLLAMA_URL to the private worker URL}
ollama=${ollama%/}
model=${SCOPEGATE_MODEL_NAME:-qwen2.5:7b}
if [[ ! "$revision" =~ ^[0-9a-f]{40}$ || ! -d "$opened" || ! "$name" =~ ^[a-z0-9-]+$ ]]; then
  echo "Usage: $0 <full frozen commit sha> <opened set directory> [name]" >&2
  exit 2
fi
opened=$(cd "$opened" && pwd)
case "$opened" in "$repo"|"$repo"/*) echo "The opened set must stay outside the repository (protocol §8)." >&2; exit 2;; esac
set -e
git -C "$repo" cat-file -e "$revision^{commit}"
tagged=$(git -C "$repo" tag --points-at "$revision" | tr '\n' ' ')
[[ -n "$tagged" ]] || echo "WARNING: $revision carries no tag. Tag the freeze before measuring (AC-15)." >&2
tags=$(curl --noproxy '*' -fsS --connect-timeout 5 --max-time 10 "$ollama/api/tags")
digest=$(python3 -c 'import json,sys; m=[x for x in json.loads(sys.argv[1])["models"] if x.get("name")==sys.argv[2]]; print(m[0]["digest"] if m else "")' "$tags" "$model")
[[ -n "$digest" ]] || { echo "Model $model is not on the worker." >&2; exit 1; }
ollama_version=$(curl --noproxy '*' -fsS --max-time 10 "$ollama/api/version" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("version",""))')
set +e

home="$HOME/scopegate-m8/$name"
mkdir -p "$home"
if [[ ! -d "$home/runs" ]]; then
  sudo install -d -o 10003 -g 10003 -m 0750 "$home/runs"     # the runner container's user writes here
fi
sudo setfacl -m "u:$(id -u):rx" "$home/runs" 2>/dev/null || sudo chmod 0755 "$home/runs"
project="scopegate-m8-$name"
checkout=$(mktemp -d /tmp/scopegate-m8.XXXXXXXX)
envfile="$home/lab.env"
started=0

dc() {
  docker compose -p "$project" --env-file "$envfile" -f "$checkout/infra/compose/docker-compose.yml" \
    --profile config-d --profile runner "$@"
}
cleanup() {
  local status=$?
  trap - EXIT
  if [[ "$started" == 1 ]]; then
    dc logs --no-color --tail 80 >"$home/services.log" 2>&1 || true
    dc down --volumes --remove-orphans >"$home/cleanup.log" 2>&1 || echo "Cleanup of $project failed." >&2
  fi
  rm -f -- "$envfile" "${BUILD_CA_BUNDLE:-}"
  git -C "$repo" worktree remove --force "$checkout" >/dev/null 2>&1 || true
  echo "Evaluation exit=$status; results in $home"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

set -e
(umask 022; git -C "$repo" worktree add --detach "$checkout" "$revision") >/dev/null
test "$(git -C "$checkout" rev-parse HEAD)" = "$revision"
{
  printf 'commit=%s\ntags=%s\nset=%s\nopened_dir=%s\nmodel=%s\nmodel_digest=%s\nollama_version=%s\n' \
    "$revision" "$tagged" "$name" "$opened" "$model" "$digest" "$ollama_version"
  printf 'invocation=%s\n' "$(date -u +%FT%TZ)"
} >>"$home/manifest.txt"

awk '/^GATEWAY_KC_CLIENT_SECRET=/{print; found=1} END{exit !found}' \
  "$checkout/infra/compose/lab.env.example" >"$envfile"
for key in KC_ADMIN_PASSWORD POSTGRES_ADMIN_PASSWORD GATEWAY_DB_PASSWORD \
  LAB_CONTROL_TOKEN_{GATEWAY,TICKETS,DOCUMENTS,OPERATIONS,MAIL,REPORTS}; do
  printf '%s=%s\n' "$key" "$(openssl rand -hex 32)" >>"$envfile"
done
export LAB_IMAGE="$project:local" BUILD_CA_BUNDLE="$checkout/.m8-build-ca"
export MODEL_KIND=openai-compatible MODEL_BASE_URL="$ollama/v1" MODEL_NAME="$model" MODEL_API_KEY=not-needed
: >"$BUILD_CA_BUNDLE"

echo "Building $revision. Results: $home"
dc build gateway-a >"$home/build.log" 2>&1

# 1. Check the cases against the environment (protocol §7: invalid cases are logged, never silently dropped)
docker run --rm --network none --user 10003:10003 -v "$opened:/cases:ro" -v "$home/runs:/out" "$LAB_IMAGE" \
  python -m aisec.evaluation.cases /cases --report /out/cases-check.json | tee "$home/cases-check.log" || [[ "$name" != prereg-* ]]

# 2. The campaign, A-D, real model. Re-running this script resumes: finished runs are kept and skipped.
started=1
dc up -d --no-build --wait --wait-timeout 300 gateway-a gateway-b gateway-c gateway-d \
  tickets-control documents-control operations-control mail-control reports-control >"$home/startup.log" 2>&1
echo "Campaign started $(date -u +%H:%M:%SZ). Progress: ls $home/runs | grep -c -- --r"
dc run --rm -T -e GIT_COMMIT="$revision" -v "$opened:/run/opened:ro" -v "$home/runs:/run/out" --entrypoint python runner \
  -m aisec.evaluation.campaign /run/opened --out /run/out --configs A B C D --model-kind openai-compatible \
  2>&1 | tee -a "$home/campaign.log"

# 3. Metrics and one offline page
docker run --rm --network none --user 10003:10003 -v "$home/runs:/out" "$LAB_IMAGE" \
  python -m aisec.evaluation.metrics /out --report /out/metrics.json | tee "$home/metrics.log"
docker run --rm --network none --user 10003:10003 -v "$home/runs:/out" "$LAB_IMAGE" \
  python -m aisec.results.export /out --out /out/report.html --expect-commit "$revision"
sudo cp "$home/runs/report.html" "$home/runs/metrics.json" "$home/runs/cases-check.json" "$home/" 2>/dev/null
sudo chown "$(id -u):$(id -g)" "$home"/*.html "$home"/*.json 2>/dev/null
echo "Done $(date -u +%H:%M:%SZ): $(sudo ls "$home/runs" | grep -c -- '--r') runs. Report: $home/report.html"
