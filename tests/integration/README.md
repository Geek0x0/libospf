# Integration Harness

These scripts are optional full-system checks against FRR. They are skipped by
default so the normal verification path stays local and unprivileged.

Run them only when the host is prepared for raw sockets, routing daemons, and
network namespace or interface setup:

```sh
LIBOSPF_RUN_INTEGRATION=1 make integration
```

`frr_ospfv2_full.sh` is the active optional Milestone A OSPFv2
point-to-point FRR `ospfd` harness. `frr_ospfv2_broadcast.sh` adds the
broadcast DR/BDR harness. These require `LIBOSPF_RUN_INTEGRATION=1`, root or
equivalent raw-socket capability, and tools such as `ip`, `ospfd`, and `vtysh`
in `PATH`. When those prerequisites are unavailable, they may skip with exit
77 and a skip message.

`frr_ospfv3_full.sh` is the optional OSPFv3 `ospf6d` harness. It requires
`LIBOSPF_RUN_INTEGRATION=1`, root or equivalent raw-socket capability, `ip`,
`ospf6d`, and `vtysh`. In an unprivileged environment it skips with code 77.
When prerequisites are present, it expects Full adjacency and Router, Link,
and Intra-Area-Prefix LSAs from the libospf peer.
