# Integration Harness

These scripts are optional placeholders for future full-system checks against
FRR `ospfd` and `ospf6d`.

Run them only when the host is prepared for raw sockets, routing daemons, and
network namespace or interface setup:

```sh
LIBOSPF_RUN_INTEGRATION=1 make integration
```

The harness requires root or equivalent capabilities for raw sockets and must
find the relevant FRR daemon in `PATH`. Without `LIBOSPF_RUN_INTEGRATION=1`,
each script skips cleanly.
