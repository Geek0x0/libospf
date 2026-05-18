#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib/common.sh"

NAME=frr_ospfv2_broadcast
libospf_int_require_enabled "$NAME"
libospf_int_require_root "$NAME"
libospf_int_require_cmd "$NAME" ip
libospf_int_require_cmd "$NAME" ospfd
libospf_int_require_cmd "$NAME" vtysh
libospf_int_require_cmd "$NAME" grep

TMPDIR_INT=$(libospf_int_tmpdir)
BASE=lb$$
BR=${BASE}-br
NS_DR=${BASE}-dr
NS_BDR=${BASE}-bdr
NS_LIB=${BASE}-lib
NS_FRR=${BASE}-frr
HOST_LINKS="${BASE}-drh ${BASE}-bdrh ${BASE}-libh ${BASE}-frrh"
trap 'libospf_int_cleanup_host_links $HOST_LINKS; libospf_int_cleanup_host_bridges "$BR"; libospf_int_cleanup_ns "$NS_DR"; libospf_int_cleanup_ns "$NS_BDR"; libospf_int_cleanup_ns "$NS_LIB"; libospf_int_cleanup_ns "$NS_FRR"; rm -rf "$TMPDIR_INT"' EXIT INT TERM

make_peer() {
    ns="$1"
    host_if="$2"
    ns_if="$3"
    ipv4="$4"
    host_peer="${host_if}p"

    ip netns add "$ns"
    ip link add "$host_if" type veth peer name "$host_peer"
    ip link set "$host_if" master "$BR"
    ip link set "$host_if" up
    ip link set "$host_peer" netns "$ns"
    ip -n "$ns" link set "$host_peer" name "$ns_if"
    ip -n "$ns" addr add "$ipv4" dev "$ns_if"
    ip -n "$ns" link set lo up
    ip -n "$ns" link set "$ns_if" up
}

write_frr_conf() {
    conf="$1"
    hostname="$2"
    router_id="$3"
    ifname="$4"
    network="$5"
    priority="$6"

    cat >"$conf" <<EOF_CONF
hostname $hostname
password zebra
log file /tmp/libospf-$hostname-ospfv2.log
router ospf
 ospf router-id $router_id
 network $network area 0.0.0.0
!
interface $ifname
 ip ospf network broadcast
 ip ospf priority $priority
 ip ospf hello-interval 1
 ip ospf dead-interval 4
 ip ospf retransmit-interval 1
 ip ospf cost 10
!
EOF_CONF
}

start_frr() {
    ns="$1"
    conf="$2"
    pid="$3"
    zserv="$4"
    logfile="$5"

    libospf_int_start_ospfd "$NAME" "$ns" "$conf" "$pid" "$zserv" "$logfile"
}

show_neighbor_has_full() {
    ns="$1"
    router_id="$2"

    ip netns exec "$ns" vtysh -c "show ip ospf neighbor" | grep "$router_id" | grep -q Full
}

show_database_has() {
    ns="$1"
    command="$2"
    pattern="$3"

    ip netns exec "$ns" vtysh -c "$command" | grep -q "$pattern"
}

stop_peer() {
    peer_pid="$1"

    if libospf_int_pid_alive "$peer_pid"; then
        kill "$peer_pid" 2>/dev/null || true
    fi
    wait "$peer_pid" 2>/dev/null || true
}

show_neighbor_has_full_with_peer() {
    peer_pid="$1"
    shift

    libospf_int_pid_alive "$peer_pid" || return 1
    show_neighbor_has_full "$@"
}

show_database_has_with_peer() {
    peer_pid="$1"
    shift

    libospf_int_pid_alive "$peer_pid" || return 1
    show_database_has "$@"
}

run_three_node_variant() {
    ip link add "$BR" type bridge
    ip link set "$BR" up
    make_peer "$NS_DR" "${BASE}-drh" veth-dr 10.0.1.1/24
    make_peer "$NS_BDR" "${BASE}-bdrh" veth-bdr 10.0.1.2/24
    make_peer "$NS_LIB" "${BASE}-libh" veth-lib 10.0.1.3/24

    write_frr_conf "$TMPDIR_INT/dr-ospfd.conf" frr-dr 1.1.1.1 veth-dr 10.0.1.0/24 100
    write_frr_conf "$TMPDIR_INT/bdr-ospfd.conf" frr-bdr 2.2.2.2 veth-bdr 10.0.1.0/24 90
    start_frr "$NS_DR" "$TMPDIR_INT/dr-ospfd.conf" "$TMPDIR_INT/dr.pid" "$TMPDIR_INT/dr-zserv.api" /tmp/libospf-frr-dr-ospfv2.log
    start_frr "$NS_BDR" "$TMPDIR_INT/bdr-ospfd.conf" "$TMPDIR_INT/bdr.pid" "$TMPDIR_INT/bdr-zserv.api" /tmp/libospf-frr-bdr-ospfv2.log

    THREADSAFE=0 BUILD_ROOT=build make examples >/dev/null
    ip netns exec "$NS_LIB" build/threadsafe-0/examples/frr_ospfv2_peer veth-lib 3.3.3.3 0.0.0.0 10.0.1.3 255.255.255.0 10 broadcast 1 >"$TMPDIR_INT/peer-three.log" 2>&1 &
    peer_pid=$!

    libospf_int_wait_for "$NAME" 8 show_neighbor_has_full_with_peer "$peer_pid" "$NS_DR" 3.3.3.3 || {
        stop_peer "$peer_pid"
        cat "$TMPDIR_INT/peer-three.log"
        ip netns exec "$NS_DR" vtysh -c "show ip ospf neighbor" || true
        exit 1
    }
    libospf_int_wait_for "$NAME" 8 show_neighbor_has_full_with_peer "$peer_pid" "$NS_BDR" 3.3.3.3 || {
        stop_peer "$peer_pid"
        cat "$TMPDIR_INT/peer-three.log"
        ip netns exec "$NS_BDR" vtysh -c "show ip ospf neighbor" || true
        exit 1
    }
    stop_peer "$peer_pid"
}

run_two_node_variant() {
    libospf_int_cleanup_ns "$NS_DR"
    libospf_int_cleanup_ns "$NS_BDR"
    libospf_int_cleanup_ns "$NS_LIB"
    libospf_int_cleanup_host_links $HOST_LINKS
    libospf_int_cleanup_host_bridges "$BR"

    ip link add "$BR" type bridge
    ip link set "$BR" up
    make_peer "$NS_FRR" "${BASE}-frrh" veth-frr 10.0.2.1/24
    make_peer "$NS_LIB" "${BASE}-libh" veth-lib 10.0.2.2/24

    write_frr_conf "$TMPDIR_INT/frr-ospfd.conf" frr 1.1.1.1 veth-frr 10.0.2.0/24 1
    start_frr "$NS_FRR" "$TMPDIR_INT/frr-ospfd.conf" "$TMPDIR_INT/frr.pid" "$TMPDIR_INT/frr-zserv.api" /tmp/libospf-frr-ospfv2.log

    ip netns exec "$NS_LIB" build/threadsafe-0/examples/frr_ospfv2_peer veth-lib 9.9.9.9 0.0.0.0 10.0.2.2 255.255.255.0 12 broadcast 100 >"$TMPDIR_INT/peer-two.log" 2>&1 &
    peer_pid=$!

    libospf_int_wait_for "$NAME" 8 show_neighbor_has_full_with_peer "$peer_pid" "$NS_FRR" 9.9.9.9 || {
        stop_peer "$peer_pid"
        cat "$TMPDIR_INT/peer-two.log"
        ip netns exec "$NS_FRR" vtysh -c "show ip ospf neighbor" || true
        exit 1
    }
    libospf_int_wait_for "$NAME" 8 show_database_has_with_peer "$peer_pid" "$NS_FRR" "show ip ospf database router" 9.9.9.9 || {
        stop_peer "$peer_pid"
        cat "$TMPDIR_INT/peer-two.log"
        ip netns exec "$NS_FRR" vtysh -c "show ip ospf database router" || true
        exit 1
    }
    libospf_int_wait_for "$NAME" 8 show_database_has_with_peer "$peer_pid" "$NS_FRR" "show ip ospf database network" 9.9.9.9 || {
        stop_peer "$peer_pid"
        cat "$TMPDIR_INT/peer-two.log"
        ip netns exec "$NS_FRR" vtysh -c "show ip ospf database network" || true
        exit 1
    }
    stop_peer "$peer_pid"
}

run_three_node_variant
run_two_node_variant
echo "PASS $NAME"
