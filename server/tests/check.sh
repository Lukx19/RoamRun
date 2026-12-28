#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
test -x "$RR_SERVER" && test -x "$RR_WORKER"
export OUTER_NETWORK=$(readlink /proc/self/ns/net)
exec unshare --user --map-root-user --net -- bash tests/isolate.sh
