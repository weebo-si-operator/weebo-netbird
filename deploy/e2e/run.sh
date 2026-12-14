#!/usr/bin/env bash
# kind e2e (`task e2e`, .github/workflows/e2e.yml): deploys cert-manager, a
# disposable NetBird 0.85.1 and the operator chart into the current kube
# context, bootstraps NetBird the way scripts/live-netbird.sh does (owner PAT
# from /api/setup, then the operator's service user and its PAT), then walks
# the golden path — instance, namespace policy, groups, then team-a's setup
# key (Kubernetes Secret target), policy, route and nameserver group — checks
# NetBird really holds it, the admission denials, leader failover and the
# deletion policies.
#
# Env: IMAGE (operator image already loaded in the cluster, default
# localhost/weebo-netbird-operator:e2e), CERT_MANAGER_VERSION (default: the
# pinned release below; its manifest is checksum-verified only for the
# pinned one).
# -E: functions (ready, ...) inherit the ERR trap that dumps diagnostics.
set -Eeuo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CHART="$HERE/../charts/weebo-netbird"
IMAGE="${IMAGE:-localhost/weebo-netbird-operator:e2e}"
# Pinned: bump both together (sha256 of the release's cert-manager.yaml).
CERT_MANAGER_PINNED=v1.21.2
CERT_MANAGER_SHA256=e03b668ec8675214af6b0a671699d088f2601fa3878e0dbe1b41d3feafd1879f
CERT_MANAGER_VERSION="${CERT_MANAGER_VERSION:-$CERT_MANAGER_PINNED}"
OPERATOR_NS=weebo-netbird-system
RELEASE=weebo-netbird
# The chart's default Lease name (leaderElection.leaseName).
LEASE=weebo-netbird-operator-leader
# NetBird through a port-forward, for the bootstrap and the checks.
NB_PORT="${NB_PORT:-18089}"
NB="http://127.0.0.1:${NB_PORT}"
WAIT=180s

step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
fail() {
  printf '\033[31mFAIL: %s\033[0m\n' "$*" >&2
  dump
  exit 1
}

# Diagnostics for whatever failed: operator logs, CR conditions, events.
dump() {
  set +e
  step "diagnostics"
  kubectl -n "$OPERATOR_NS" get pods -o wide
  kubectl -n "$OPERATOR_NS" logs -l app.kubernetes.io/name=weebo-netbird --tail=200 --prefix --all-containers
  kubectl -n netbird logs deploy/netbird --tail=50
  kubectl get netbirdinstances,netbirdgroups -o yaml
  kubectl -n team-a get netbirdsetupkeys,netbirdpolicies,netbirdroutes,netbirdnameservergroups -o yaml
  kubectl get events -A --sort-by=.lastTimestamp | tail -n 50
}
# dump turns errexit off: leave right after it.
trap 'dump; exit 1' ERR

ready() { kubectl wait --for=condition=Ready=True --timeout="$WAIT" "$@"; }

# NetBird's API as the operator's service user.
nb_api() { curl -fsS -H "Authorization: Token $TOKEN" "$NB/api$1"; }
# The HTTP status of a GET, for "is it gone".
nb_status() { curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Token $TOKEN" "$NB/api$1"; }
remote_id() { kubectl "$@" -o jsonpath='{.status.remoteId}'; }

# Applies a manifest through the admission webhook: retried while it comes
# up (cert-manager injecting its CA, endpoints getting ready).
apply_admitted() {
  for _ in $(seq 1 30); do
    kubectl apply -f "$1" && return 0
    sleep 2
  done
  fail "$1 was never admitted"
}

ensure_ns() { kubectl create namespace "$1" --dry-run=client -o yaml | kubectl apply -f - >/dev/null; }

step "cert-manager ($CERT_MANAGER_VERSION)"
manifest="$(mktemp)"
curl -fsSLo "$manifest" \
  "https://github.com/cert-manager/cert-manager/releases/download/$CERT_MANAGER_VERSION/cert-manager.yaml"
if [ "$CERT_MANAGER_VERSION" = "$CERT_MANAGER_PINNED" ]; then
  echo "$CERT_MANAGER_SHA256  $manifest" | sha256sum -c - >/dev/null || fail "cert-manager.yaml checksum mismatch"
fi
kubectl apply -f "$manifest"
kubectl -n cert-manager wait --for=condition=Available --timeout="$WAIT" deploy --all

step "NetBird"
url=http://netbird.netbird.svc:8080
config="$(mktemp)"
# scripts/live-netbird.sh's config, served at the in-cluster URL.
cat >"$config" <<YAML
server:
  listenAddress: ":8080"
  exposedAddress: "${url}"
  metricsPort: 9090
  healthcheckAddress: ":9000"
  logLevel: "warn"
  logFile: "console"
  authSecret: "$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
  dataDir: "/var/lib/netbird/"
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  auth:
    issuer: "${url}/oauth2"
    localAuthDisabled: false
    signKeyRefreshEnabled: false
    dashboardRedirectURIs: ["${url}/nb-auth"]
    cliRedirectURIs: ["http://localhost:53000/"]
  store:
    engine: "sqlite"
    dsn: ""
    encryptionKey: "$(head -c 32 /dev/urandom | base64)"
YAML
ensure_ns netbird
kubectl -n netbird create secret generic netbird-config --from-file=config.yaml="$config" \
  --dry-run=client -o yaml | kubectl apply -f -
rm -f "$config"
kubectl apply -f "$HERE/netbird.yaml"
kubectl -n netbird rollout status deploy/netbird --timeout="$WAIT"
kubectl -n netbird port-forward svc/netbird "$NB_PORT:8080" >/dev/null 2>&1 &
PORT_FORWARD=$!
trap 'kill "$PORT_FORWARD" 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do
  curl -sf "$NB/api/instance" >/dev/null && break
  sleep 1
done

step "NetBird bootstrap: owner PAT, the operator's service user and PAT"
owner="$(curl -fsS -X POST "$NB/api/setup" -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"E2e-only-password-1","name":"Admin","create_pat":true,"pat_expire_in":1}' |
  jq -r .personal_access_token)"
[ -n "$owner" ] && [ "$owner" != null ] || fail "/api/setup returned no PAT"
user="$(curl -fsS -X POST "$NB/api/users" -H "Authorization: Token $owner" -H 'Content-Type: application/json' \
  -d '{"name":"weebo-netbird-operator","role":"admin","is_service_user":true,"auto_groups":[]}' | jq -r .id)"
# 365 days: outside tokenRotation.renewBefore, the operator keeps it.
TOKEN="$(curl -fsS -X POST "$NB/api/users/$user/tokens" -H "Authorization: Token $owner" -H 'Content-Type: application/json' \
  -d '{"name":"weebo-netbird-operator","expires_in":365}' | jq -r .plain_token)"
kubectl -n netbird create secret generic netbird-operator --from-literal=token="$TOKEN" \
  --dry-run=client -o yaml | kubectl apply -f -

step "operator chart ($IMAGE)"
# The kit's library chart, as Chart.lock pins it.
helm dependency build --skip-refresh "$CHART"
helm upgrade --install "$RELEASE" "$CHART" \
  --namespace "$OPERATOR_NS" --create-namespace \
  --set image.repository="${IMAGE%:*}" --set image.tag="${IMAGE##*:}" \
  --set image.pullPolicy=Never \
  --set extraEnv[0].name=RUST_LOG --set extraEnv[0].value=info \
  --wait --timeout 5m
kubectl -n "$OPERATOR_NS" rollout status "deploy/$RELEASE" --timeout="$WAIT"

step "golden path: instance, namespace policy, groups"
ensure_ns team-a
ensure_ns other
apply_admitted "$HERE/golden-path.yaml"
ready netbirdinstance/main
ready netbirdgroup/team-a-peers netbirdgroup/team-a-routers netbirdgroup/admins

step "golden path: team-a's objects (through the admission webhook)"
apply_admitted "$HERE/team-a.yaml"
ready -n team-a netbirdsetupkey/edge netbirdpolicy/web netbirdroute/lan netbirdnameservergroup/internal

step "NetBird really holds it"
nb_api /groups | jq -e '[.[].name] | index("team-a-peers") and index("team-a-routers")' >/dev/null ||
  fail "groups missing"
key="$(kubectl -n team-a get secret edge-key -o jsonpath='{.data.NB_SETUP_KEY}' | base64 -d)"
[ -n "$key" ] || fail "setup key Secret edge-key is empty"
nb_api "/setup-keys/$(remote_id -n team-a get netbirdsetupkey edge)" |
  jq -e --arg p "${key:0:5}" '.valid and (.key | startswith($p))' >/dev/null ||
  fail "the setup key in NetBird doesn't match edge-key"
policy="$(remote_id -n team-a get netbirdpolicy web)"
nb_api "/policies/$policy" | jq -e '.rules[0].ports == ["443"]' >/dev/null || fail "policy web"
route="$(remote_id -n team-a get netbirdroute lan)"
nb_api "/routes/$route" | jq -e '.network == "10.20.0.0/16"' >/dev/null || fail "route lan"
ns="$(remote_id -n team-a get netbirdnameservergroup internal)"
nb_api "/dns/nameservers/$ns" | jq -e '.domains == ["team-a.internal"]' >/dev/null || fail "nameserver group"

step "admission denials"
# One document per apply, so each refusal is checked on its own.
doc() { awk -v n="$1" '/^---$/{d++; next} d==n' "$HERE/denied.yaml"; }
expect=(NamespaceNotAllowed GroupNotAllowed)
for n in 0 1; do
  if out="$(doc "$n" | kubectl apply -f - 2>&1)"; then
    fail "admission accepted denied document $n: $out"
  fi
  grep -q "${expect[$n]}" <<<"$out" || fail "document $n: expected ${expect[$n]}, got: $out"
done

step "leader failover"
lease() { kubectl -n "$OPERATOR_NS" get lease "$LEASE" -o jsonpath='{.spec.holderIdentity}'; }
leader="$(lease)"
[ -n "$leader" ] || fail "nobody holds the lease"
acquired="$(kubectl -n "$OPERATOR_NS" logs -l app.kubernetes.io/name=weebo-netbird --prefix --tail=-1 |
  grep -c 'acquired the leader lease' || true)"
[ "$acquired" = 1 ] || fail "expected exactly one leader, $acquired replicas acquired the lease"
kubectl -n "$OPERATOR_NS" delete pod "$leader" --wait=false
# The other replica takes the lease once the deleted leader releases it (or
# it expires).
holder="$leader"
for _ in $(seq 1 60); do
  holder="$(lease)"
  [ -n "$holder" ] && [ "$holder" != "$leader" ] && break
  sleep 2
done
[ "$holder" != "$leader" ] || fail "no replica took the lease from $leader"
echo "lease: $leader -> $holder"
# The new leader reconciles: a change goes through.
kubectl -n team-a patch netbirdpolicy web --type merge -p '{"spec":{"description":"after failover"}}'
for _ in $(seq 1 30); do
  [ "$(nb_api "/policies/$policy" | jq -r .description)" = "after failover" ] && break
  sleep 2
done
[ "$(nb_api "/policies/$policy" | jq -r .description)" = "after failover" ] || fail "no reconcile after failover"

step "deletion policies"
kubectl -n team-a delete netbirdroute lan --wait --timeout="$WAIT"
[ "$(nb_status "/routes/$route")" = 404 ] || fail "Delete policy left the route"
kubectl -n team-a delete netbirdnameservergroup internal --wait --timeout="$WAIT"
[ "$(nb_status "/dns/nameservers/$ns")" = 200 ] || fail "Orphan policy deleted the nameserver group"

step "e2e passed"
