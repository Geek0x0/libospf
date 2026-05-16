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

Current protocol support is intentionally staged. Packet and LSA encode/decode
cover OSPFv2 and OSPFv3, including OSPFv3 IPv6 pseudo-header checksums through
the context-aware packet APIs. Engine OSPFv3 transmit paths use pseudo-header
checksums when an interface `tx_src` IPv6 address is configured. The engine
validates core receive constraints,
Hello parameters, basic Neighbor FSM transitions, basic broadcast DR/BDR
selection, LSDB install/compare rules, DD ExStart slave negotiation, empty DD
exchange completion, multi-header LS Request generation, and LS Update
admission from synchronized neighbors. Received self-originated LSAs are
ignored instead of installed into the LSDB. For OSPFv2 point-to-point
adjacencies, the engine self-originates a minimal Router-LSA after Full,
installs it locally, and floods it to synchronized same-area neighbors.
LS Request packets from synchronized
neighbors are answered from the local LSDB with unicast LS Updates,
unacknowledged response LSAs are retransmitted on the interface retransmission
timer, and newly installed LSAs are flooded to other same-area interfaces.
Missing requested LSAs are rejected rather than answered with malformed data.
SPF currently supports OSPFv2 root Router-LSA stub-network routes and
root transit-network routes through attached Network-LSAs. Complete flooding
scope/ack nuance, full multi-hop SPF, and route installation remain
unsupported/stubbed and return explicit errors or no routes rather than
claiming protocol completion. OSPFv2 simple and cryptographic authentication
can be verified by attaching an auth keyring to an interface; OSPFv2
cryptographic authentication packet trailers are parsed and written.

The optional FRR integration harness lives under `tests/integration/`. It skips
by default; run it explicitly with:

```sh
LIBOSPF_RUN_INTEGRATION=1 make integration
```

Those scripts currently print the planned FRR/raw-socket checks and exit 0 when
enabled prerequisites are present. They require root or equivalent raw-socket
capability and FRR daemons such as `ospfd` or `ospf6d` in `PATH`.
