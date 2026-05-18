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
checksums when an interface `tx_src` IPv6 address is configured. OSPFv2 simple
and cryptographic authentication can be verified by attaching an auth keyring
to an interface; OSPFv2 cryptographic authentication packet trailers are parsed
and written.

Milestone A is bounded to the OSPFv2 point-to-point single-area path. In that
path the engine validates core receive constraints, Hello parameters, Neighbor
FSM progression, DD ExStart/exchange behavior, LS Request generation, LS
Update admission/flooding from synchronized neighbors, and LS Acknowledgment
handling. It self-originates a minimal Router-LSA after Full, installs it
locally, floods it to synchronized same-area neighbors, supports LSDB
convergence and snapshot export, and exposes intra-area SPF route extraction
with next-hop output for the supported root Router-LSA stub-network and
attached Network-LSA transit-network cases. Missing requested LSAs are rejected
rather than answered with malformed data, and received self-originated LSAs are
ignored instead of installed into the LSDB.

Outside the Milestone A boundary, behavior is partial or unsupported. Broadcast
DR/BDR election has only basic local support and is not an interoperability
target. ABR/ASBR behavior, NSSA, inter-area/external routing, complete
flooding scope and ack nuance, full multi-hop SPF, kernel route installation,
and OSPFv3 SPF/interoperability remain unsupported or stubbed and return
explicit errors or no routes rather than claiming protocol completion.

The optional FRR integration harness lives under `tests/integration/`. It skips
by default; run it explicitly with:

```sh
LIBOSPF_RUN_INTEGRATION=1 make integration
```

The optional Milestone A interoperability harness targets FRR `ospfd`. It
requires root or equivalent raw-socket capability plus FRR tools in `PATH`, and
may skip with code 77 and skip messages when those prerequisites are
unavailable.
