#!/usr/bin/env bash
# Starts netbirdio/netbird-server with podman, bootstraps it the way the
# operator expects (POST /api/setup with create_pat, then an admin
# service user `weebo-netbird-operator` and its PAT), runs the ignored
# live tests of adapters-outbound and of the importer against it (or the
# command given as arguments, with NETBIRD_URL/NETBIRD_TOKEN exported),
# and removes the container.
# See docs/spike.md for what each step showed on 0.84.1.
set -euo pipefail

IMAGE="${NETBIRD_IMAGE:-docker.io/netbirdio/netbird-server:0.85.1}"
PORT="${NETBIRD_PORT:-18089}"
NAME="weebo-netbird-live-$$"
URL="http://localhost:${PORT}"
WORK="$(mktemp -d)"

cleanup() {
  podman rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

cat >"$WORK/config.yaml" <<YAML
server:
  listenAddress: ":8080"
  exposedAddress: "${URL}"
  metricsPort: 9090
  healthcheckAddress: ":9000"
  logLevel: "warn"
  logFile: "console"
  authSecret: "$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
  dataDir: "/var/lib/netbird/"
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  auth:
    issuer: "${URL}/oauth2"
    localAuthDisabled: false
    signKeyRefreshEnabled: false
    dashboardRedirectURIs: ["${URL}/nb-auth"]
    cliRedirectURIs: ["http://localhost:53000/"]
  store:
    engine: "sqlite"
    dsn: ""
    encryptionKey: "$(head -c 32 /dev/urandom | base64)"
YAML

podman run -d --name "$NAME" -p "${PORT}:8080" \
  -e NB_SETUP_PAT_ENABLED=true \
  --tmpfs /var/lib/netbird \
  -v "$WORK/config.yaml:/etc/netbird/config.yaml:ro,Z" \
  "$IMAGE" >/dev/null

for _ in $(seq 1 60); do
  curl -sf "${URL}/api/instance" >/dev/null && break
  sleep 1
done

owner=$(curl -sf -X POST "${URL}/api/setup" -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"Live-test-password-1","name":"Admin","create_pat":true,"pat_expire_in":1}' |
  jq -r .personal_access_token)
user=$(curl -sf -X POST "${URL}/api/users" -H "Authorization: Token ${owner}" -H 'Content-Type: application/json' \
  -d '{"name":"weebo-netbird-operator","role":"admin","is_service_user":true,"auto_groups":[]}' | jq -r .id)
token=$(curl -sf -X POST "${URL}/api/users/${user}/tokens" -H "Authorization: Token ${owner}" -H 'Content-Type: application/json' \
  -d '{"name":"weebo-netbird-operator","expires_in":1}' | jq -r .plain_token)

export NETBIRD_URL="$URL" NETBIRD_TOKEN="$token" \
  WEEBO_METRICS_ADDR="127.0.0.1:${METRICS_PORT:-19464}"
# A command given as arguments runs in place of the two live suites
# (`task coverage` runs `rust:coverage` this way).
if [ "$#" -gt 0 ]; then
  "$@"
  exit
fi
cargo test -p adapters-outbound --test live_netbird -- --ignored
# The importer, then the operator's controllers, on envtest (`task doctor`).
cargo test -p importer --test live_netbird -- --ignored --nocapture
