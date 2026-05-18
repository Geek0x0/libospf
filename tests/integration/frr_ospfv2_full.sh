#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib/common.sh"

NAME=frr_ospfv2_full
libospf_int_require_enabled "$NAME"
libospf_int_require_root "$NAME"
libospf_int_require_cmd "$NAME" ip
libospf_int_require_cmd "$NAME" ospfd
libospf_int_require_cmd "$NAME" vtysh

TMPDIR_INT=$(libospf_int_tmpdir)
BASE=lf$$
NS=${BASE}-ns
HOST_FRR=${BASE}-frrh
HOST_LIB=${BASE}-libh
trap 'libospf_int_cleanup_host_links "$HOST_FRR" "$HOST_LIB"; libospf_int_cleanup_ns "$NS"; rm -rf "$TMPDIR_INT"' EXIT INT TERM

ip netns add "$NS"
ip link add "$HOST_FRR" type veth peer name "$HOST_LIB"
ip link set "$HOST_FRR" netns "$NS"
ip link set "$HOST_LIB" netns "$NS"
ip -n "$NS" link set "$HOST_FRR" name veth-frr
ip -n "$NS" link set "$HOST_LIB" name veth-lib
ip -n "$NS" addr add 10.0.0.1/30 dev veth-frr
ip -n "$NS" addr add 10.0.0.2/30 dev veth-lib
ip -n "$NS" link set lo up
ip -n "$NS" link set veth-frr up
ip -n "$NS" link set veth-lib up

cat >"$TMPDIR_INT/ospfd.conf" <<'EOF_CONF'
hostname frr
password zebra
log file /tmp/libospf-frr-ospfv2.log
router ospf
 ospf router-id 1.1.1.1
 network 10.0.0.0/30 area 0.0.0.0
!
interface veth-frr
 ip ospf network point-to-point
 ip ospf hello-interval 1
 ip ospf dead-interval 4
 ip ospf retransmit-interval 1
 ip ospf cost 10
!
EOF_CONF

libospf_int_start_ospfd "$NAME" "$NS" "$TMPDIR_INT/ospfd.conf" "$TMPDIR_INT/ospfd.pid" "$TMPDIR_INT/zserv.api" /tmp/libospf-frr-ospfv2.log

THREADSAFE=0 BUILD_ROOT=build make examples >/dev/null
if ! ip netns exec "$NS" build/threadsafe-0/examples/frr_ospfv2_peer veth-lib 2.2.2.2 0.0.0.0 10.0.0.2 255.255.255.252 6 >"$TMPDIR_INT/peer.log" 2>&1; then
    echo "FAIL $NAME: libospf peer failed"
    cat "$TMPDIR_INT/peer.log"
    exit 1
fi

if ip netns exec "$NS" vtysh -c "show ip ospf neighbor" | grep -q "Full"; then
    ip netns exec "$NS" vtysh -c "show ip ospf database router" >"$TMPDIR_INT/frr-db.txt"
    grep -q "Router Link States" "$TMPDIR_INT/frr-db.txt"
    grep -q "1.1.1.1" "$TMPDIR_INT/frr-db.txt"
    grep -q "2.2.2.2" "$TMPDIR_INT/frr-db.txt"
    echo "PASS $NAME"
    exit 0
fi

echo "FAIL $NAME: FRR did not report Full adjacency"
cat "$TMPDIR_INT/peer.log"
ip netns exec "$NS" vtysh -c "show ip ospf neighbor" || true
exit 1
