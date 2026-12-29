#!/bin/bash
set -euo pipefail
test "$OUTER_NETWORK" != "$(readlink /proc/self/ns/net)"
test "$(ip -o link show | wc -l)" = 1
ip link set lo up
unshare --net -- sleep 180 &
machine=$!
trap 'kill "$machine" 2>/dev/null || true' EXIT
sleep .2
test "$(readlink /proc/$machine/ns/net)" != "$OUTER_NETWORK"
test "$(readlink /proc/$machine/ns/net)" != "$(readlink /proc/self/ns/net)"
ip link add coordinator type veth peer name test-zt
ip link add localnet type veth peer name test-lan
ip addr add 10.77.0.1/24 dev coordinator
ip link set coordinator up
ip link set localnet up
ip link set test-zt netns "$machine"
ip link set test-lan netns "$machine"
inside(){ nsenter -t "$machine" -n -- "$@"; }
inside ip link set lo up
inside ip addr add 10.77.0.2/24 dev test-zt
inside ip addr add 192.168.11.2/24 dev test-lan
inside ip link set test-zt up
inside ip link set test-lan up
export MACHINE="$machine"
ip addr add 100.92.1.1/32 dev coordinator
inside ip addr add 100.114.1.7/32 dev test-zt
ip route add 100.114.1.7/32 dev coordinator src 100.92.1.1
inside ip route add 100.92.1.1/32 dev test-zt src 100.114.1.7
bash tests/standalone.sh
node --test tests/code.mjs
node --test tests/native.mjs
unshare --net -- sleep 180 &
near=$!
trap 'kill "$machine" "$near" 2>/dev/null || true' EXIT
sleep .2
test "$(readlink /proc/$near/ns/net)" != "$OUTER_NETWORK"
test "$(readlink /proc/$near/ns/net)" != "$(readlink /proc/self/ns/net)"
ip link set lo up
ip addr add 10.77.0.4/32 dev lo
ip link add hub2 type veth peer name near-zt
ip link add lan2 type veth peer name near-wifi
ip link set hub2 up
ip link set lan2 up
ip addr add 192.168.22.3/24 dev lan2
ip addr add 192.168.22.9/24 dev lan2
ip addr add 10.77.0.1/32 dev hub2
ip link set near-zt netns "$near"
ip link set near-wifi netns "$near"
ip route add 10.77.0.5/32 dev hub2 src 10.77.0.1
second(){ nsenter -t "$near" -n -- "$@"; }
second ip link set lo up
second ip addr add 10.77.0.5/24 dev near-zt
second ip link set near-zt up
second ip addr add 192.168.22.2/24 dev near-wifi
second ip link set near-wifi up
export NEAR="$near"
node --test tests/discovery.mjs
