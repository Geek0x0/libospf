# libospf

libospf is a standalone MIT-licensed C11 library for OSPF packet, LSA, LSDB,
and engine components.

```sh
make
make test
make examples
make verify
make release-check
```

See [docs/verification.md](docs/verification.md) for the verification matrix,
thread-safe checks, sanitizer checks, and optional FRR integration details. See
[docs/api-lifecycle.md](docs/api-lifecycle.md) for API ownership, borrowed
pointer, and thread-safety rules.

Examples build into `build/threadsafe-$(THREADSAFE)/examples/`. Run them
directly after `make examples`, or use `make verify` to build them with the
rest of the checks.

Current examples include packet parsing and round-trip helpers, LSA dumping,
authentication verification, engine datagram replay, callback send capture,
a raw socket adapter probe, and a neighbor FSM trace. The FSM trace compiles in
normal builds and exits cleanly unless `LIBOSPF_ENABLE_TEST_API` is enabled.

The optional FRR integration harness lives under `tests/integration/`. It skips
by default; run it explicitly with:

```sh
LIBOSPF_RUN_INTEGRATION=1 make integration
```

Those scripts currently print the planned FRR/raw-socket checks and exit 0 when
enabled prerequisites are present. They require root or equivalent raw-socket
capability and FRR daemons such as `ospfd` or `ospf6d` in `PATH`.
