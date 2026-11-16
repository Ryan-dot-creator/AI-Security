# Rehearse ACME Workspace on a pinned checkout

This runbook was checked against [PR #56](https://github.com/Ryan-dot-creator/AI-Security/pull/56) at `d896e820aa68bf711151f540addac8d7fadc8ca7`. To try that exact version without switching your normal checkout, run the following from your regular ScopeGate checkout:

```bash
git fetch origin m7-01-workspace-portal
checkout=$(mktemp -d "${TMPDIR:-/tmp}/scopegate-portal-src.XXXXXXXX")
git worktree add --detach "$checkout" d896e820aa68bf711151f540addac8d7fadc8ca7
cd "$checkout"
```

## Start the isolated rehearsal with A–D

Run these commands in Bash from the root of a clean checkout of the revision
you want to rehearse. Use a fresh shell without the live lab's exported
credentials. The rehearsal has its own Compose project, image tag, volumes, and
environment file. It starts the scripted stand-in, so it does not need a GPU.

```bash
unset COMPOSE_PROFILES
umask 077
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/scopegate-portal.XXXXXXXX")
portal_ca=$(mktemp "$PWD/.portal-build-ca.XXXXXXXX")
demo_project="scopegate-demo-${demo_dir##*.}"
demo_project=${demo_project,,}
demo_port=18088

# Keep the gateway client secret aligned with the checked-in synthetic realm.
prepare_portal_env() {
  local name value
  awk '/^GATEWAY_KC_CLIENT_SECRET=/{print; found=1} END{exit !found}' \
    infra/compose/lab.env.example > "$demo_dir/lab.env" || return 1
  for name in KC_ADMIN_PASSWORD LAB_CONTROL_TOKEN_GATEWAY LAB_CONTROL_TOKEN_TICKETS \
    LAB_CONTROL_TOKEN_DOCUMENTS LAB_CONTROL_TOKEN_OPERATIONS LAB_CONTROL_TOKEN_MAIL \
    LAB_CONTROL_TOKEN_REPORTS POSTGRES_ADMIN_PASSWORD GATEWAY_DB_PASSWORD; do
    value=$(openssl rand -hex 32) || { echo 'Could not generate rehearsal credentials' >&2; return 1; }
    printf '%s=%s\n' "$name" "$value" >> "$demo_dir/lab.env" || return 1
  done
}

# Buildx may reject /dev/null because it is outside the checkout. This empty
# file means no extra CA unless you already have a trusted bundle configured.
portal_dc() {
  BUILD_CA_BUNDLE="${BUILD_CA_BUNDLE:-$portal_ca}" \
  LAB_IMAGE="$demo_project:local" MODEL_KIND=simulated-injectable \
  PORTAL_HOST_BIND=127.0.0.1 PORTAL_HOST_PORT="$demo_port" \
    docker compose -p "$demo_project" --env-file "$demo_dir/lab.env" \
    -f infra/compose/docker-compose.yml --profile demo --profile config-d "$@"
}
prepare_portal_env &&
  portal_dc up -d --build --wait --wait-timeout 300 portal gateway-d &&
  portal_dc port portal 8088 &&
  curl -fsS "http://127.0.0.1:$demo_port/healthz"
```

The port command should print `127.0.0.1:18088`; the health endpoint should
return `{"ok":true}`. On AWS, forward remote port 18088 through your existing
SSH or SSM tunnel and open the local end in your browser. No new public ingress
is needed. In **Assistant**, confirm all four configurations are selectable.
Sign in with a synthetic user from the checked-in lab fixtures, open a helpdesk
ticket you own, and ask the assistant
for its status. Verify that the response, ticket view, and allowed decision agree.
On completion, run `portal_dc down --volumes` in the same shell to remove this
rehearsal's containers and data. After successful cleanup, remove the generated
files with `rm -- "$demo_dir/lab.env" "$portal_ca"` and `rmdir -- "$demo_dir"`.

If the portal is already deployed in a Compose project, use that project's
existing flags and environment file. Explicitly start **both** services with
`--profile demo --profile config-d up -d portal gateway-d` when you need D:
`gateway-d` has the separate `config-d` profile and is not a dependency of
`portal`. Portal health alone does not prove D is available.


A successful rehearsal verifies the browser and the ordinary task in the chosen
configuration. It is separate from the sealed evaluation and real-model testing.
