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

libospf_int_cleanup_ns() {
    ns="$1"
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
}
