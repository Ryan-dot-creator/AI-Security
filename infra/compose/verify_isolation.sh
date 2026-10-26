#!/usr/bin/env bash
# M1-02 / M2-02: check, from inside the running containers, that the ticket server cannot reach the
# gateway's private state or credentials, and that public-key (JWKS) validation still works.
# Run from infra/compose with the stack up. Exit code 0 = all checks passed.
set -uo pipefail
DC="docker compose"
pass=0; fail=0
check() { local name="$1"; shift; if "$@"; then echo "PASS  $name"; pass=$((pass+1)); else echo "FAIL  $name"; fail=$((fail+1)); fi; }
in_tk() { $DC exec -T tickets "$@"; }
in_gw() { $DC exec -T gateway "$@"; }

echo "== identities"
echo "tickets: $(in_tk id)"; echo "gateway: $(in_gw id)"
check "services run as different users" test "$(in_tk id -u)" != "$(in_gw id -u)"

echo "== ticket server cannot see gateway credentials or state"
check "tickets env has no GATEWAY_KC_CLIENT_SECRET" sh -c "! $DC exec -T tickets env | grep -q '^GATEWAY_KC_CLIENT_SECRET='"
check "tickets env has no GATEWAY_STATE_DIR" sh -c "! $DC exec -T tickets env | grep -q '^GATEWAY_STATE_DIR='"
check "gateway state volume not mounted in tickets" sh -c "! $DC exec -T tickets sh -c 'grep -q /var/lib/aisec/gateway /proc/mounts'"
check "no signing key anywhere on tickets filesystem" sh -c "test -z \"\$($DC exec -T tickets sh -c 'find / -xdev \\( -name \"signing_key.pem\" -o -name \"gateway.db*\" \\) 2>/dev/null')\""
check "gateway secret value absent from tickets filesystem" sh -c "! $DC exec -T tickets sh -c 'grep -rIl --exclude-dir=proc --exclude-dir=sys -e \"$GATEWAY_KC_CLIENT_SECRET\" / 2>/dev/null' | grep -q ."
check "tickets cannot list gateway state dir" sh -c "! $DC exec -T tickets ls /var/lib/aisec/gateway >/dev/null 2>&1 || test -z \"\$($DC exec -T tickets ls -A /var/lib/aisec/gateway 2>/dev/null)\""

echo "== gateway holds its own state, reads backend attributes read-only"
check "gateway signing key present, mode 600, owned by gateway" sh -c "$DC exec -T gateway stat -c '%a %u' /var/lib/aisec/gateway/signing_key.pem | grep -qx '600 10001'"
check "gateway env has its client secret" sh -c "$DC exec -T gateway env | grep -q '^GATEWAY_KC_CLIENT_SECRET='"
check "gateway reads ticket attributes (PIP)" sh -c "$DC exec -T gateway python -c 'from aisec.gateway.pip import ticket_attributes as t; assert t(\"TCK-1002\")[\"owner\"]'"
check "gateway cannot write backend data" sh -c "! $DC exec -T gateway sh -c 'touch /var/lib/aisec/tickets/x' 2>/dev/null"

echo "== public-key validation still works (JWKS over the backend network)"
check "tickets fetches gateway JWKS and it matches the gateway key" sh -c "
  kid_tk=\$($DC exec -T tickets python -c 'import httpx;print(httpx.get(\"http://gateway:8080/.well-known/jwks.json\").json()[\"keys\"][0][\"kid\"])');
  kid_gw=\$($DC exec -T gateway python -c 'from aisec.gateway.sts import TokenService;print(TokenService().kid)');
  test -n \"\$kid_tk\" && test \"\$kid_tk\" = \"\$kid_gw\""

echo; echo "passed=$pass failed=$fail"
test "$fail" -eq 0
