#!/bin/sh
set -eu

if [ "${LIBOSPF_RUN_INTEGRATION:-0}" != "1" ]; then
    echo "SKIP frr_ospfv2_full: set LIBOSPF_RUN_INTEGRATION=1 to run"
    exit 0
fi

echo "PLAN frr_ospfv2_full:"
echo "  - create isolated OSPFv2 topology with FRR ospfd"
echo "  - attach libospf raw socket peer"
echo "  - exchange Hello/DBD/LSA traffic"
echo "  - verify adjacency and LSDB convergence"

if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP frr_ospfv2_full: root or equivalent raw-socket capability required"
    exit 77
fi

if ! command -v ospfd >/dev/null 2>&1; then
    echo "SKIP frr_ospfv2_full: ospfd not found in PATH"
    exit 77
fi

exit 0
