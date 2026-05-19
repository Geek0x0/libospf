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

The engine supports the staged OSPFv2 point-to-point and broadcast paths:
core receive validation, Hello parameter checks, Neighbor FSM progression, DD
ExStart/exchange behavior, LS Request generation, LS Update admission and
flooding from synchronized neighbors, LS Acknowledgment handling, WaitingTimer
and BackupSeen interface events, DR/BDR election, and Network-LSA origination
and flush while acting as DR. It self-originates Router-LSAs, installs local
LSAs into the LSDB, floods eligible LSAs by scope and area policy, supports LSDB
aging/snapshot export, and rejects missing or forbidden requested LSAs rather
than answering with malformed data.

Route calculation covers the supported OSPFv2 intra-area, inter-area summary,
AS-external, and NSSA Type-7 paths, including deterministic external tie-breaks
and NSSA Type-7 translation boundaries. OSPFv3 support includes Router-LSA,
Network-LSA, Link-LSA, and Intra-Area-Prefix-LSA handling plus SPF route
extraction for the covered graph shapes. Area APIs expose normal, stub,
totally-stub, and NSSA policy, and virtual-link APIs manage OSPFv2 virtual
interface lifecycle from ABR endpoint reachability. Opaque LSA registration APIs
and TE TLV helpers are available for link, area, and AS scope use cases.

libospf remains a library, not a routing daemon. Applications still own sockets,
process management, CLI/configuration integration, and kernel route
installation. The FRR integration scripts are optional harnesses; in
unprivileged environments they skip instead of proving live interoperability.

The optional FRR integration harness lives under `tests/integration/`. It skips
by default; run it explicitly with:

```sh
LIBOSPF_RUN_INTEGRATION=1 make integration
```

The optional interoperability harnesses target FRR `ospfd` and `ospf6d` for the
covered OSPFv2 point-to-point, OSPFv2 broadcast, and OSPFv3 paths. They require
root or equivalent raw-socket capability plus FRR tools in `PATH`, and may skip
with code 77 and skip messages when those prerequisites are unavailable.
