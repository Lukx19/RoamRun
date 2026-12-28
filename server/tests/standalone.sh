#!/bin/bash
# Called only from the isolated network fixture, using synthetic addresses.
set -euo pipefail
test "${OUTER_NETWORK:?}" != "$(readlink /proc/self/ns/net)"
umask 077
dir=$(mktemp -d)
pid=
stop(){ if [[ -n $pid ]]; then kill "$pid" || true; wait "$pid" || true; pid=; fi; }
trap 'stop; rm -rf "$dir"' EXIT
cp policy.example.json "$dir/policy.json"
cd "$dir"
openssl rand -hex 32 >dashboard.secret
unset ORIGIN WORKER_BIND POLICY STATE WEB_BIND CONTROL AUTH_FILE TRUSTED_PROXY AUTH_MODE TLS_CERT TLS_KEY
check(){
  local url=$1
  shift
  local code
  for i in {1..50}; do
    kill -0 "$pid"
    code=$(curl --noproxy '*' -so /dev/null -w '%{http_code}' "$@" "$url/" || true)
    [[ "$code" = 401 ]] && break
    sleep .1
  done
  test "$code" = 401
  printf 'user = "admin:%s"\n' "$(cat dashboard.secret)" |
    curl --noproxy '*' -fsS -K - -H "Origin: $url" -H 'Content-Type: application/json' \
      -H 'X-RoamRun: 1' -d '{"action":"status"}' "$@" "$url/api" |
      node -e 'if(JSON.parse(require("fs").readFileSync(0)).computers.length!==2)process.exit(1)'
  test -s state/registry.json
}
"$RR_SERVER" &
pid=$!
check http://127.0.0.1:38444
! curl --noproxy '*' -s --connect-timeout 2 http://10.77.0.1:38444/
cp state/registry.json original
stop
if ORIGIN=http://10.77.0.1:38444 timeout 3 "$RR_SERVER" 2>/dev/null; then exit 1; else test "$?" = 1; fi
export ORIGIN=https://10.77.0.1:38444
if timeout 3 "$RR_SERVER" 2>/dev/null; then exit 1; else test "$?" = 1; fi
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=fixture' -addext 'subjectAltName=IP:10.77.0.1' -keyout dashboard.key -out dashboard.crt 2>/dev/null
"$RR_SERVER" serve &
pid=$!
check "$ORIGIN" --cacert dashboard.crt
cmp original state/registry.json
echo 'Single server, loopback isolation, authenticated native HTTPS and restart passed'
