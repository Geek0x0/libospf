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
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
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
