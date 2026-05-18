#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib/common.sh"

NAME=frr_ospfv3_full
libospf_int_require_enabled "$NAME"
libospf_int_require_root "$NAME"
libospf_int_require_cmd "$NAME" ip
libospf_int_require_cmd "$NAME" ospf6d
libospf_int_require_cmd "$NAME" vtysh
libospf_int_require_cmd "$NAME" grep

TMPDIR_INT=$(libospf_int_tmpdir)
BASE=l6$$
NS=${BASE}-ns
HOST_FRR=${BASE}-frrh
HOST_LIB=${BASE}-libh
trap 'stop_peer "$PEER_PID"; libospf_int_cleanup_host_links "$HOST_FRR" "$HOST_LIB"; libospf_int_cleanup_ns "$NS"; rm -rf "$TMPDIR_INT"' EXIT INT TERM

PEER_PID=

stop_peer() {
    peer_pid="${1:-}"

    [ -n "$peer_pid" ] || return 0
    if libospf_int_pid_alive "$peer_pid"; then
        kill "$peer_pid" 2>/dev/null || true
    fi
    wait "$peer_pid" 2>/dev/null || true
}

ospf6d_ready() {
    ns="$1"
    pidfile="$2"

    [ -s "$pidfile" ] || return 1
    pid=$(cat "$pidfile") || return 1
    libospf_int_pid_alive "$pid" || return 1
    ip netns exec "$ns" vtysh -c "show ipv6 ospf6" >/dev/null 2>&1
}

dump_ospf6d() {
    echo "FAIL $NAME: FRR ospf6d did not become ready"
    if [ -s "$TMPDIR_INT/ospf6d.pid" ]; then
        pid=$(cat "$TMPDIR_INT/ospf6d.pid") || pid=
        echo "ospf6d pid: $pid"
        if [ -n "$pid" ] && command -v ps >/dev/null 2>&1; then
            ps -p "$pid" -o pid,ppid,stat,comm,args 2>/dev/null || true
        fi
    else
        echo "ospf6d pid: missing pidfile $TMPDIR_INT/ospf6d.pid"
    fi
    echo "namespace pids:"
    ip netns pids "$NS" 2>/dev/null || true
    if [ -f /tmp/libospf-frr-ospfv3.log ]; then
        echo "ospf6d log /tmp/libospf-frr-ospfv3.log:"
        cat /tmp/libospf-frr-ospfv3.log
    else
        echo "ospf6d log missing: /tmp/libospf-frr-ospfv3.log"
    fi
}

show_neighbor_has_full_with_peer() {
    libospf_int_pid_alive "$PEER_PID" || return 1
    ip netns exec "$NS" vtysh -c "show ipv6 ospf6 neighbor" |
        grep "2.2.2.2" | grep -q Full
}

show_database_has_with_peer() {
    lsa_type="$1"
    shift

    libospf_int_pid_alive "$PEER_PID" || return 1
    for lsa_cmd in "$@"; do
        if ip netns exec "$NS" vtysh -c "show ipv6 ospf6 database $lsa_cmd" 2>/dev/null |
            grep -q "2[.]2[.]2[.]2"; then
            return 0
        fi
    done

    ip netns exec "$NS" vtysh -c "show ipv6 ospf6 database" |
        grep "$lsa_type" | grep -q "2[.]2[.]2[.]2"
}

ip netns add "$NS"
ip link add "$HOST_FRR" type veth peer name "$HOST_LIB"
ip link set "$HOST_FRR" netns "$NS"
ip link set "$HOST_LIB" netns "$NS"
ip -n "$NS" link set "$HOST_FRR" name veth-frr
ip -n "$NS" link set "$HOST_LIB" name veth-lib
ip -n "$NS" -6 addr add fe80::1/64 dev veth-frr nodad
ip -n "$NS" -6 addr add fe80::2/64 dev veth-lib nodad
ip -n "$NS" link set lo up
ip -n "$NS" link set veth-frr up
ip -n "$NS" link set veth-lib up

cat >"$TMPDIR_INT/ospf6d.conf" <<'EOF_CONF'
hostname frr6
password zebra
log file /tmp/libospf-frr-ospfv3.log
router ospf6
 ospf6 router-id 1.1.1.1
!
interface veth-frr
 ipv6 ospf6 area 0.0.0.0
 ipv6 ospf6 network point-to-point
 ipv6 ospf6 hello-interval 1
 ipv6 ospf6 dead-interval 4
 ipv6 ospf6 retransmit-interval 1
 ipv6 ospf6 cost 10
!
EOF_CONF

ip netns exec "$NS" ospf6d -f "$TMPDIR_INT/ospf6d.conf" \
    -i "$TMPDIR_INT/ospf6d.pid" -z "$TMPDIR_INT/zserv.api" -A ::1 -P 2606 -d
libospf_int_wait_for "$NAME" 8 ospf6d_ready "$NS" "$TMPDIR_INT/ospf6d.pid" || {
    dump_ospf6d
    exit 1
}

THREADSAFE=0 BUILD_ROOT=build make examples >/dev/null
ip netns exec "$NS" build/threadsafe-0/examples/frr_ospfv3_peer \
    veth-lib 2.2.2.2 0.0.0.0 fe80::2 12 0 2 >"$TMPDIR_INT/peer.log" 2>&1 &
PEER_PID=$!

libospf_int_wait_for "$NAME" 12 show_neighbor_has_full_with_peer || {
    stop_peer "$PEER_PID"
    cat "$TMPDIR_INT/peer.log"
    ip netns exec "$NS" vtysh -c "show ipv6 ospf6 neighbor" || true
    ip netns exec "$NS" vtysh -c "show ipv6 ospf6 database" || true
    exit 1
}

libospf_int_wait_for "$NAME" 8 show_database_has_with_peer "Router-LSA" router || {
    stop_peer "$PEER_PID"
    cat "$TMPDIR_INT/peer.log"
    ip netns exec "$NS" vtysh -c "show ipv6 ospf6 database" || true
    exit 1
}
libospf_int_wait_for "$NAME" 8 show_database_has_with_peer "Link-LSA" link || {
    stop_peer "$PEER_PID"
    cat "$TMPDIR_INT/peer.log"
    ip netns exec "$NS" vtysh -c "show ipv6 ospf6 database" || true
    exit 1
}
libospf_int_wait_for "$NAME" 8 show_database_has_with_peer "Intra-Area-Prefix-LSA" intra-prefix intra-area-prefix || {
    stop_peer "$PEER_PID"
    cat "$TMPDIR_INT/peer.log"
    ip netns exec "$NS" vtysh -c "show ipv6 ospf6 database" || true
    exit 1
}

stop_peer "$PEER_PID"
PEER_PID=
echo "PASS $NAME"
exit 0
