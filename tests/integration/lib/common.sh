#!/bin/sh
set -eu

libospf_int_require_enabled() {
    if [ "${LIBOSPF_RUN_INTEGRATION:-0}" != "1" ]; then
        echo "SKIP $1: set LIBOSPF_RUN_INTEGRATION=1 to run"
        exit 0
    fi
}

libospf_int_require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "SKIP $1: root or equivalent raw-socket capability required"
        exit 77
    fi
}

libospf_int_require_cmd() {
    if ! command -v "$2" >/dev/null 2>&1; then
        echo "SKIP $1: $2 not found in PATH"
        exit 77
    fi
}

libospf_int_tmpdir() {
    mktemp -d "${TMPDIR:-/tmp}/libospf-int.XXXXXX"
}

libospf_int_cleanup_host_links() {
    for ifname in "$@"; do
        ip link show dev "$ifname" >/dev/null 2>&1 && ip link del "$ifname" 2>/dev/null || true
    done
}

libospf_int_cleanup_host_bridges() {
    for ifname in "$@"; do
        if ip link show dev "$ifname" >/dev/null 2>&1; then
            ip link set "$ifname" down 2>/dev/null || true
            ip link del "$ifname" type bridge 2>/dev/null || ip link del "$ifname" 2>/dev/null || true
        fi
    done
}

libospf_int_cleanup_ns() {
    ns="$1"
    pids=$(ip netns pids "$ns" 2>/dev/null || true)
    if [ -n "$pids" ]; then
        kill $pids 2>/dev/null || true
    fi

    seconds=5
    while [ "$seconds" -gt 0 ]; do
        pids=$(ip netns pids "$ns" 2>/dev/null || true)
        [ -z "$pids" ] && break
        seconds=$((seconds - 1))
        sleep 1
    done

    pids=$(ip netns pids "$ns" 2>/dev/null || true)
    if [ -n "$pids" ]; then
        kill -KILL $pids 2>/dev/null || true
    fi
    ip netns del "$ns" 2>/dev/null || true
}

libospf_int_pid_alive() {
    pid="$1"

    kill -0 "$pid" 2>/dev/null || return 1
    if command -v ps >/dev/null 2>&1; then
        state=$(ps -p "$pid" -o stat= 2>/dev/null || true)
        [ -n "$state" ] || return 1
        case "$state" in
            Z*) return 1 ;;
        esac
    fi
    return 0
}

libospf_int_ospfd_ready() {
    ns="$1"
    pidfile="$2"

    [ -s "$pidfile" ] || return 1
    pid=$(cat "$pidfile") || return 1
    libospf_int_pid_alive "$pid" || return 1
    ip netns exec "$ns" vtysh -c "show ip ospf" >/dev/null 2>&1
}

libospf_int_dump_ospfd() {
    name="$1"
    ns="$2"
    pidfile="$3"
    logfile="$4"

    echo "FAIL $name: FRR ospfd did not become ready"
    if [ -s "$pidfile" ]; then
        pid=$(cat "$pidfile") || pid=
        echo "ospfd pid: $pid"
        if [ -n "$pid" ] && command -v ps >/dev/null 2>&1; then
            ps -p "$pid" -o pid,ppid,stat,comm,args 2>/dev/null || true
        fi
    else
        echo "ospfd pid: missing pidfile $pidfile"
    fi
    echo "namespace pids:"
    ip netns pids "$ns" 2>/dev/null || true
    if [ -n "$logfile" ] && [ -f "$logfile" ]; then
        echo "ospfd log $logfile:"
        cat "$logfile"
    else
        echo "ospfd log missing: $logfile"
    fi
}

libospf_int_start_ospfd() {
    name="$1"
    ns="$2"
    conf="$3"
    pidfile="$4"
    zserv="$5"
    logfile="$6"

    ip netns exec "$ns" ospfd -f "$conf" -i "$pidfile" -z "$zserv" -A 127.0.0.1 -P 2604 -d
    libospf_int_wait_for "$name" 8 libospf_int_ospfd_ready "$ns" "$pidfile" || {
        libospf_int_dump_ospfd "$name" "$ns" "$pidfile" "$logfile"
        return 1
    }
}

libospf_int_wait_for() {
    name="$1"
    seconds="$2"
    shift 2

    while [ "$seconds" -gt 0 ]; do
        if "$@"; then
            return 0
        fi
        seconds=$((seconds - 1))
        sleep 1
    done

    echo "FAIL $name: timed out waiting for $*"
    return 1
}
