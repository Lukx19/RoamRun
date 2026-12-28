#!/bin/bash
# GitHub runner only, disposable containers, synthetic policy and password.
set -euo pipefail
test "$GITHUB_ACTIONS" = true && test ! -e dashboard.secret && test ! -e policy.json || exit 1
export COMPOSE_PROJECT_NAME="rr-test-${GITHUB_RUN_ID:?}"
export ZEROTIER_IP=127.0.0.1
export RR_IMAGE=roamrun-server:${GITHUB_SHA:?}
trap 'docker compose down --volumes; rm -f dashboard.secret policy.json' EXIT
cp policy.example.json policy.json
openssl rand -hex 32 > dashboard.secret
sudo chown 1000:1000 dashboard.secret
sudo chmod 600 dashboard.secret
docker compose config -q
export VPN_IP=$ZEROTIER_IP
unset ZEROTIER_IP
docker compose config -q
DASHBOARD_SECRET="$(openssl rand -hex 32)" docker compose -f compose.yaml -f compose.env.yaml config -q
docker build -t "$RR_IMAGE" .
docker compose up --wait --wait-timeout 70 --no-build
test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:38444/)" = 401
printf 'user = "admin:%s"\n' "$(sudo cat dashboard.secret)" |
  curl -fsS -K - -H 'Origin: http://127.0.0.1:38444' -H 'Content-Type: application/json' \
    -H 'X-RoamRun: 1' -d '{"action":"status"}' http://127.0.0.1:38444/api |
  jq -e '.computers | length == 2'
docker cp "$(docker compose ps -q dashboard):/roamrun-server" .
sha256sum roamrun-server > SHA256SUMS
docker save "$RR_IMAGE" | gzip > image.tar.gz
