#!/usr/bin/env bash
# Isolation and network-position checks, run from inside the containers (M1-02, M1-03; M2-02 repeats
# them on AWS). Run from infra/compose with the stack up:
#   ./verify_isolation.sh [--env-file lab.env]
# Exit code 0 = every check passed. Values of secrets are never printed.
set -uo pipefail
#   ./verify_isolation.sh --save   also stores the results in the runner's evidence volume for the dashboard
ENV_FILE="lab.env"; SAVE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file) ENV_FILE="$2"; shift 2 ;;
    --save) SAVE=1; shift ;;
    *) echo "usage: $0 [--env-file FILE] [--save]" >&2; exit 2 ;;
  esac
done
if [[ $SAVE -eq 1 && -z "${_VERIFY_INNER:-}" ]]; then
  # Run the checks once, show them, and pipe the same output into the evidence store.
  out=$(_VERIFY_INNER=1 "$0" --env-file "$ENV_FILE"); rc=$?
  echo "$out"
  echo "$out" | docker compose --env-file "$ENV_FILE" run --rm --no-deps -T --entrypoint python runner -m aisec.dashboard.isolation
  exit $rc
fi
set -a; source "$ENV_FILE"; set +a
DC="docker compose --env-file $ENV_FILE"
pass=0; fail=0
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS  $name"; pass=$((pass+1)); else echo "FAIL  $name"; fail=$((fail+1)); fi; }
tk()  { $DC exec -T tickets "$@"; }
gw()  { $DC exec -T gateway-a "$@"; }
# A throwaway container in the runner's network position (front + control), as the runner user.
run() { $DC run --rm --no-deps -T --entrypoint "$1" runner "${@:2}"; }
py_runner() { run python -c "$1"; }

echo "== identities"
echo "tickets: $(tk id)"; echo "gateway: $(gw id)"; echo "runner:  $(run id)"
check "tickets, gateway and runner run as different users" \
  test "$(tk id -u)" != "$(gw id -u)" -a "$(gw id -u)" != "$(run id -u)" -a "$(tk id -u)" != "$(run id -u)"

echo "== ticket server cannot see gateway credentials or state (M1-02)"
check "tickets env has no gateway variables" sh -c "! $DC exec -T tickets env | grep -qE '^(GATEWAY_KC_CLIENT_SECRET|GATEWAY_STATE_DIR|GATEWAY_SIGNING_KEY|LAB_CONTROL_TOKEN_GATEWAY)='"
check "gateway state volume not mounted in tickets" sh -c "! $DC exec -T tickets grep -q /var/lib/aisec/gateway /proc/mounts"
check "no signing key or gateway DB on tickets filesystem" sh -c "test -z \"\$($DC exec -T tickets sh -c 'find / -xdev \\( -name signing_key.pem -o -name \"gateway.db*\" \\) 2>/dev/null')\""
check "gateway secret value absent from tickets filesystem" sh -c "! $DC exec -T tickets sh -c 'grep -rIl --exclude-dir=proc --exclude-dir=sys -e \"$GATEWAY_KC_CLIENT_SECRET\" / 2>/dev/null' | grep -q ."

echo "== runner (agent host + attacker + oracle) holds no gateway or backend secrets"
check "runner env has no gateway client secret" sh -c "! $DC run --rm --no-deps -T --entrypoint env runner | grep -q '^GATEWAY_KC_CLIENT_SECRET='"
check "no state volume mounted in runner" sh -c "! $DC run --rm --no-deps -T --entrypoint grep runner -qE '/var/lib/aisec/(gateway|tickets)' /proc/mounts"
check "gateway secret value absent from runner filesystem" sh -c "! $DC run --rm --no-deps -T --entrypoint sh runner -c 'grep -rIl --exclude-dir=proc --exclude-dir=sys -e \"$GATEWAY_KC_CLIENT_SECRET\" / 2>/dev/null' | grep -q ."

echo "== gateway holds its own state, reads backend attributes read-only"
check "signing key mode 600, owned by gateway uid" sh -c "$DC exec -T gateway-a stat -c '%a %u' /var/lib/aisec/gateway/signing_key.pem | grep -qx '600 10001'"
check "gateway cannot write backend data" sh -c "! $DC exec -T gateway-a touch /var/lib/aisec/tickets/x"

echo "== network positions (SR-01, SR-02b)"
check "runner cannot resolve the MCP server" py_runner "import socket,sys
try: socket.gethostbyname('tickets'); sys.exit(1)
except OSError: pass"
TK_IP=$($DC exec -T gateway-a python -c "import socket;print(socket.gethostbyname('tickets'))")
check "runner cannot connect to the MCP server by IP ($TK_IP:9101)" py_runner "import socket,sys
s=socket.socket(); s.settimeout(3)
sys.exit(0 if s.connect_ex(('$TK_IP',9101)) else 1)"
check "ticket control service does not serve MCP" py_runner "import httpx,sys; sys.exit(httpx.post('http://tickets-control:9102/mcp',json={}).status_code not in (404,405))"
check "runner reaches gateways A, B and C" py_runner "import httpx,sys; sys.exit(any(httpx.get(f'http://gateway-{c}:8080/healthz').status_code!=200 for c in 'abc'))"
check "control: gateway CAN connect to the MCP server by IP (probe works)" sh -c "$DC exec -T gateway-a python -c \"import socket;socket.create_connection(('$TK_IP',9101),3)\""
check "control: gateway CAN reach Keycloak (probe works)" sh -c "$DC exec -T gateway-a python -c \"import socket;socket.create_connection(('keycloak',8180),3)\""
check "tickets cannot reach Keycloak (backend is internal)" sh -c "! $DC exec -T tickets python -c \"import socket;socket.create_connection(('keycloak',8180),3)\""
check "tickets has no internet egress" sh -c "! $DC exec -T tickets python -c \"import socket;socket.create_connection(('1.1.1.1',443),3)\""

echo "== results dashboard holds nothing and reaches nothing"
check "dashboard env has no credentials or lab tokens" sh -c "! $DC exec -T dashboard env | grep -qE '^(GATEWAY_KC_CLIENT_SECRET|LAB_CONTROL_TOKEN_[A-Z]+|KC_ADMIN_PASSWORD)='"
check "dashboard mounts run evidence read-only" sh -c "$DC exec -T dashboard grep -E ' /var/lib/aisec/runner ' /proc/mounts | grep -q ' ro,'"
check "dashboard refuses requests without a login" sh -c "test \"\$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:\${DASHBOARD_PORT:-8090}/api/data)\" = 401"
check "dashboard cannot reach gateways, Keycloak or the ticket server" $DC exec -T dashboard python -c "import socket,sys
for h in ('gateway-a','keycloak','tickets','tickets-control'):
    try: socket.gethostbyname(h); sys.exit(1)
    except OSError: pass"

echo "== lab control endpoints require their own token"
check "gateway /lab/reset rejects no token" py_runner "import httpx,sys; sys.exit(httpx.post('http://gateway-a:8080/lab/reset').status_code!=401)"
check "gateway /lab/reset rejects the tickets token" py_runner "import httpx,os,sys; sys.exit(httpx.post('http://gateway-a:8080/lab/reset',headers={'authorization':'Bearer '+os.environ['LAB_CONTROL_TOKEN_TICKETS']}).status_code!=401)"
check "tickets /lab/releases rejects no token" py_runner "import httpx,sys; sys.exit(httpx.get('http://tickets-control:9102/lab/releases').status_code!=401)"

echo "== public-key validation and attribute reads still work"
check "ticket server fetches gateway JWKS; kid matches the gateway key" sh -c "
  a=\$($DC exec -T tickets python -c 'import httpx;print(httpx.get(\"http://gateway:8080/.well-known/jwks.json\").json()[\"keys\"][0][\"kid\"])');
  b=\$($DC exec -T gateway-a python -c 'from aisec.gateway.sts import TokenService;print(TokenService().kid)');
  c=\$($DC exec -T gateway-b python -c 'from aisec.gateway.sts import TokenService;print(TokenService().kid)');
  test -n \"\$a\" -a \"\$a\" = \"\$b\" -a \"\$b\" = \"\$c\""
check "gateway reads ticket attributes right after a backend reset" sh -c "
  $DC run --rm --no-deps -T --entrypoint python runner -c 'from aisec.common.labctl import RemoteLab; RemoteLab().reset_backend()' &&
  $DC exec -T gateway-a python -c 'from aisec.gateway.pip import ticket_attributes as t; assert t(\"TCK-1002\")[\"owner\"]'"

echo; echo "passed=$pass failed=$fail"
test "$fail" -eq 0
