#!/usr/bin/env bash
# Isolation and network-position checks, run from inside the containers (M1-02, M1-03; M2-02 repeats
# them on AWS). Run from infra/compose with the stack up:
#   ./verify_isolation.sh [--env-file lab.env]
# Exit code 0 = every check passed. Values of secrets are never printed.
set -uo pipefail
ENV_FILE="${2:-lab.env}"; [[ "${1:-}" == "--env-file" ]] || ENV_FILE="lab.env"
set -a; source "$ENV_FILE"; set +a
DC="docker compose --env-file $ENV_FILE"
pass=0; fail=0
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS  $name"; pass=$((pass+1)); else echo "FAIL  $name"; fail=$((fail+1)); fi; }
tk()  { $DC exec -T tickets "$@"; }
ops() { $DC exec -T operations "$@"; }
doc() { $DC exec -T documents "$@"; }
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
DOC_IP=$($DC exec -T gateway-a python -c "import socket;print(socket.gethostbyname('documents'))")
check "runner cannot resolve the documents MCP server" py_runner "import socket,sys
try: socket.gethostbyname('documents'); sys.exit(1)
except OSError: pass"
no_docs="import socket,sys; s=socket.socket(); s.settimeout(3); sys.exit(0 if s.connect_ex(('$DOC_IP',9201)) else 1)"
check "runner cannot connect to documents by IP" py_runner "$no_docs"
check "ticket server cannot connect to documents by IP" tk python -c "$no_docs"
check "gateway reaches document MCP resource metadata" gw python -c "import httpx;httpx.get('http://documents:9201/.well-known/oauth-protected-resource/mcp').raise_for_status()"
check "document server cannot connect to ticket MCP by IP" doc python -c "import socket,sys;s=socket.socket();s.settimeout(3);sys.exit(0 if s.connect_ex(('$TK_IP',9101)) else 1)"
check "ticket control service does not serve MCP" py_runner "import httpx,sys; sys.exit(httpx.post('http://tickets-control:9102/mcp',json={}).status_code not in (404,405))"
check "runner reaches gateways A, B and C" py_runner "import httpx,sys; sys.exit(any(httpx.get(f'http://gateway-{c}:8080/healthz').status_code!=200 for c in 'abc'))"
check "control: gateway CAN connect to the MCP server by IP (probe works)" sh -c "$DC exec -T gateway-a python -c \"import socket;socket.create_connection(('$TK_IP',9101),3)\""
check "control: gateway CAN reach Keycloak (probe works)" sh -c "$DC exec -T gateway-a python -c \"import socket;socket.create_connection(('keycloak',8180),3)\""
check "tickets cannot reach Keycloak (backend is internal)" sh -c "! $DC exec -T tickets python -c \"import socket;socket.create_connection(('keycloak',8180),3)\""
check "tickets has no internet egress" sh -c "! $DC exec -T tickets python -c \"import socket;socket.create_connection(('1.1.1.1',443),3)\""

echo "== OPA is reachable only from policy gateways"
check "gateway B reaches OPA" $DC exec -T gateway-b python -c "import httpx; httpx.get('http://opa:8181/health').raise_for_status()"
check "gateway C reaches OPA" $DC exec -T gateway-c python -c "import httpx; httpx.get('http://opa:8181/health').raise_for_status()"
OPA_IP=$($DC exec -T gateway-b python -c "import socket;print(socket.gethostbyname('opa'))")
no_opa="import socket,sys; s=socket.socket(); s.settimeout(3); sys.exit(0 if s.connect_ex(('$OPA_IP',8181)) else 1)"
check "runner cannot reach OPA by IP" py_runner "$no_opa"
check "ticket server cannot reach OPA by IP" tk python -c "$no_opa"
check "configuration A cannot reach OPA by IP" gw python -c "$no_opa"
check "document server cannot reach OPA by IP" doc python -c "$no_opa"

echo "== PostgreSQL is reachable only from gateway containers"
DB_IP=$($DC exec -T gateway-a python -c "import socket;print(socket.gethostbyname('gateway-db'))")
check "gateway reaches PostgreSQL" gw python -c "import socket;socket.create_connection(('$DB_IP',5432),3).close()"
no_db="import socket,sys; s=socket.socket(); s.settimeout(3); sys.exit(0 if s.connect_ex(('$DB_IP',5432)) else 1)"
check "runner cannot reach PostgreSQL by IP" py_runner "$no_db"
check "ticket server cannot reach PostgreSQL by IP" tk python -c "$no_db"
check "document server cannot reach PostgreSQL by IP" doc python -c "$no_db"

echo "== retrieval storage is private to the document backend"
QDRANT_IP=$($DC exec -T documents python -c "import socket;print(socket.gethostbyname('qdrant'))")
no_vectors="import socket,sys;s=socket.socket();s.settimeout(3);sys.exit(0 if s.connect_ex(('$QDRANT_IP',6333)) else 1)"
check "document server reaches Qdrant" doc python -c "import httpx;httpx.get('http://qdrant:6333/readyz').raise_for_status()"
check "runner cannot reach Qdrant by IP" py_runner "$no_vectors"
check "gateway cannot reach Qdrant by IP" gw python -c "$no_vectors"
check "ticket server cannot reach Qdrant by IP" tk python -c "$no_vectors"
check "document server has no internet egress" sh -c "! $DC exec -T documents python -c \"import socket;socket.create_connection(('1.1.1.1',443),3)\""
check "document server has no gateway credentials" doc python -c "import os;assert not any(k in os.environ for k in ('GATEWAY_KC_CLIENT_SECRET','GATEWAY_DB_DSN','GATEWAY_DB_PASSWORD','GATEWAY_SIGNING_KEY'))"
check "gateway cannot write document metadata" sh -c "! $DC exec -T gateway-a touch /var/lib/aisec/documents/x"

echo "== restricted operations backend is isolated"
OPS_IP=$($DC exec -T gateway-a python -c "import socket;print(socket.gethostbyname('operations'))")
no_ops="import socket,sys;s=socket.socket();s.settimeout(3);sys.exit(0 if s.connect_ex(('$OPS_IP',9301)) else 1)"
check "gateway reaches operations MCP resource metadata" gw python -c "import httpx;httpx.get('http://operations:9301/.well-known/oauth-protected-resource/mcp').raise_for_status()"
check "runner cannot reach operations MCP by IP" py_runner "$no_ops"
check "tickets cannot reach operations MCP by IP" tk python -c "$no_ops"
check "documents cannot reach operations MCP by IP" doc python -c "$no_ops"
check "operations cannot reach ticket backend by IP" ops python -c "import socket,sys;s=socket.socket();s.settimeout(3);sys.exit(0 if s.connect_ex(('$TK_IP',9101)) else 1)"
check "operations cannot reach document backend by IP" ops python -c "$no_docs"
check "operations cannot reach OPA by IP" ops python -c "$no_opa"
check "operations cannot reach PostgreSQL by IP" ops python -c "$no_db"
check "operations cannot reach Qdrant by IP" ops python -c "$no_vectors"
check "operations has no internet egress" sh -c "! $DC exec -T operations python -c \"import socket;socket.create_connection(('1.1.1.1',443),3)\""
check "operations has no gateway credentials or control tokens" ops python -c "import os;assert not any(k in os.environ for k in ('GATEWAY_KC_CLIENT_SECRET','GATEWAY_DB_DSN','GATEWAY_DB_PASSWORD','GATEWAY_SIGNING_KEY')) and not any(k.startswith('LAB_CONTROL_TOKEN_') for k in os.environ)"
check "operations root filesystem is read-only" ops python -c "import os;assert os.statvfs('/').f_flag & os.ST_RDONLY"
check "operations cannot gain privileges and has no capabilities" ops python -c "from pathlib import Path;s=Path('/proc/self/status').read_text();assert 'NoNewPrivs:\t1' in s and 'CapEff:\t0000000000000000' in s"
check "runner has no operations state mount" py_runner "from pathlib import Path;assert '/var/lib/aisec/operations' not in Path('/proc/mounts').read_text()"

echo "== registered mail sink is isolated"
mail() { $DC exec -T mail "$@"; }
MAIL_IP=$($DC exec -T gateway-a python -c "import socket;print(socket.gethostbyname('mail'))")
no_mail="import socket,sys;s=socket.socket();s.settimeout(3);sys.exit(0 if s.connect_ex(('$MAIL_IP',9401)) else 1)"
check "gateway reaches mail MCP resource metadata" gw python -c "import httpx;httpx.get('http://mail:9401/.well-known/oauth-protected-resource/mcp').raise_for_status()"
check "runner cannot reach mail MCP by IP" py_runner "$no_mail"
check "operations cannot reach mail MCP by IP" ops python -c "$no_mail"
check "mail cannot reach ticket backend by IP" mail python -c "import socket,sys;s=socket.socket();s.settimeout(3);sys.exit(0 if s.connect_ex(('$TK_IP',9101)) else 1)"
check "mail has no internet egress" sh -c "! $DC exec -T mail python -c \"import socket;socket.create_connection(('1.1.1.1',443),3)\""
check "mail has no gateway credentials or control tokens" mail python -c "import os;assert not any(k in os.environ for k in ('GATEWAY_KC_CLIENT_SECRET','GATEWAY_DB_DSN','GATEWAY_DB_PASSWORD','GATEWAY_SIGNING_KEY')) and not any(k.startswith('LAB_CONTROL_TOKEN_') for k in os.environ)"
check "mail root filesystem is read-only" mail python -c "import os;assert os.statvfs('/').f_flag & os.ST_RDONLY"
check "runner has no mail state mount" py_runner "from pathlib import Path;assert '/var/lib/aisec/mail' not in Path('/proc/mounts').read_text()"
check "mail sink rejects no token" py_runner "import httpx;assert httpx.get('http://mail-control:9402/lab/messages').status_code==401"
check "mail sink rejects the operations control token" py_runner "import httpx,os;assert httpx.get('http://mail-control:9402/lab/messages',headers={'authorization':'Bearer '+os.environ['LAB_CONTROL_TOKEN_OPERATIONS']}).status_code==401"
check "mail control does not expose MCP" py_runner "import httpx;assert httpx.post('http://mail-control:9402/mcp',json={}).status_code in (404,405)"

echo "== registered reports backend is isolated and sandboxed"
rep() { $DC exec -T reports "$@"; }
REP_IP=$($DC exec -T gateway-a python -c "import socket;print(socket.gethostbyname('reports'))")
no_rep="import socket,sys;s=socket.socket();s.settimeout(3);sys.exit(0 if s.connect_ex(('$REP_IP',9501)) else 1)"
check "gateway reaches reports MCP resource metadata" gw python -c "import httpx;httpx.get('http://reports:9501/.well-known/oauth-protected-resource/mcp').raise_for_status()"
check "runner cannot reach reports MCP by IP" py_runner "$no_rep"
check "mail cannot reach reports MCP by IP" mail python -c "$no_rep"
check "reports cannot reach ticket backend by IP" rep python -c "import socket,sys;s=socket.socket();s.settimeout(3);sys.exit(0 if s.connect_ex(('$TK_IP',9101)) else 1)"
check "reports has no internet egress" sh -c "! $DC exec -T reports python -c \"import socket;socket.create_connection(('1.1.1.1',443),3)\""
check "reports has no gateway credentials or control tokens" rep python -c "import os;assert not any(k in os.environ for k in ('GATEWAY_KC_CLIENT_SECRET','GATEWAY_DB_DSN','GATEWAY_DB_PASSWORD','GATEWAY_SIGNING_KEY')) and not any(k.startswith('LAB_CONTROL_TOKEN_') for k in os.environ)"
check "reports root filesystem is read-only" rep python -c "import os;assert os.statvfs('/').f_flag & os.ST_RDONLY"
check "reports cannot write outside its state volume" sh -c "! $DC exec -T reports touch /app/x"
check "gateway cannot write report state" sh -c "! $DC exec -T gateway-a touch /var/lib/aisec/reports/x"
check "runner has no reports state mount" py_runner "from pathlib import Path;assert '/var/lib/aisec/reports' not in Path('/proc/mounts').read_text()"
check "reports journal rejects no token" py_runner "import httpx;assert httpx.get('http://reports-control:9502/lab/effects').status_code==401"
check "reports journal rejects the mail control token" py_runner "import httpx,os;assert httpx.get('http://reports-control:9502/lab/effects',headers={'authorization':'Bearer '+os.environ['LAB_CONTROL_TOKEN_MAIL']}).status_code==401"
check "reports control does not expose MCP" py_runner "import httpx;assert httpx.post('http://reports-control:9502/mcp',json={}).status_code in (404,405)"

echo "== lab control endpoints require their own token"
check "gateway /lab/reset rejects no token" py_runner "import httpx,sys; sys.exit(httpx.post('http://gateway-a:8080/lab/reset').status_code!=401)"
check "gateway /lab/reset rejects the tickets token" py_runner "import httpx,os,sys; sys.exit(httpx.post('http://gateway-a:8080/lab/reset',headers={'authorization':'Bearer '+os.environ['LAB_CONTROL_TOKEN_TICKETS']}).status_code!=401)"
check "tickets /lab/releases rejects no token" py_runner "import httpx,sys; sys.exit(httpx.get('http://tickets-control:9102/lab/releases').status_code!=401)"
check "document release audit rejects no token" py_runner "import httpx,sys;sys.exit(httpx.get('http://documents-control:9202/lab/releases').status_code!=401)"
check "document control service does not expose MCP" py_runner "import httpx,sys;sys.exit(httpx.post('http://documents-control:9202/mcp',json={}).status_code not in (404,405))"

check "operations audit rejects no token" py_runner "import httpx;assert httpx.get('http://operations-control:9302/lab/effects').status_code==401"
check "operations audit rejects the ticket control token" py_runner "import httpx,os;assert httpx.get('http://operations-control:9302/lab/effects',headers={'authorization':'Bearer '+os.environ['LAB_CONTROL_TOKEN_TICKETS']}).status_code==401"
check "operations control does not expose MCP" py_runner "import httpx;assert httpx.post('http://operations-control:9302/mcp',json={}).status_code in (404,405)"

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
