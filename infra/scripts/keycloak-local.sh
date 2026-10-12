#!/usr/bin/env bash
# Run the pinned Keycloak (26.8.0, decision D-07) natively on Java 21 with the lab realm.
# Usage: infra/scripts/keycloak-local.sh [--reset]
#   --reset  drop the embedded dev database so the realm is re-imported from infra/keycloak/realm-acme.json
# Deployed environments run Keycloak from infra/compose/docker-compose.yml instead.
set -euo pipefail

KC_VERSION=26.8.0
KC_SHA1=0733c575b7e162a0cf3ff7e658702ac4775b3f6c
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
KC_HOME="${KC_HOME:-$REPO/../opt/keycloak-$KC_VERSION}"
LOG="${KC_LOG:-$REPO/var/keycloak.log}"
mkdir -p "$REPO/var"

if [[ ! -x "$KC_HOME/bin/kc.sh" ]]; then
  mkdir -p "$(dirname "$KC_HOME")"
  cd "$(dirname "$KC_HOME")"
  curl -sSfO "https://repo1.maven.org/maven2/org/keycloak/keycloak-quarkus-dist/$KC_VERSION/keycloak-quarkus-dist-$KC_VERSION.tar.gz"
  echo "$KC_SHA1  keycloak-quarkus-dist-$KC_VERSION.tar.gz" | sha1sum -c -
  tar xzf "keycloak-quarkus-dist-$KC_VERSION.tar.gz"
fi

for pid in $(pgrep -f 'java.*keycloak' || true); do kill "$pid"; done
sleep 3

if [[ "${1:-}" == "--reset" ]]; then rm -rf "$KC_HOME/data/h2"; fi
mkdir -p "$KC_HOME/data/import"
cp "$REPO/infra/keycloak/realm-acme.json" "$KC_HOME/data/import/"

cd "$KC_HOME"
KC_BOOTSTRAP_ADMIN_USERNAME=admin KC_BOOTSTRAP_ADMIN_PASSWORD="${KC_ADMIN_PASSWORD:-lab-admin-pw}" \
  nohup bin/kc.sh start-dev --http-port 8180 --hostname http://127.0.0.1:8180 --import-realm >"$LOG" 2>&1 &

for i in $(seq 1 80); do
  sleep 3
  if curl -sf http://127.0.0.1:8180/realms/acme/.well-known/openid-configuration >/dev/null; then
    echo "Keycloak $KC_VERSION up after $((i*3))s"; exit 0
  fi
done
echo "Keycloak did not start; see $LOG" >&2
exit 1
