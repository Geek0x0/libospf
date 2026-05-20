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

Use `make THREADSAFE=1 verify` for the thread-safe build. Parser fuzz targets
are opt-in through `make fuzz-build`; replay tests are part of the normal test
suite and consume deterministic corpora under `tests/corpus/`.

See [docs/verification.md](docs/verification.md) for the verification matrix,
thread-safe checks, sanitizer checks, and optional FRR integration details. See
[docs/api-lifecycle.md](docs/api-lifecycle.md) for API ownership, borrowed
pointer, and thread-safety rules.

Examples build into `build/threadsafe-$(THREADSAFE)/examples/`. Run them
directly after `make examples`, or use `make verify` to build them with the
rest of the checks.

Current examples include packet parsing and round-trip helpers, LSA dumping,
authentication verification, engine datagram replay, callback send capture,
a raw socket adapter probe, area policy/default-origination setup, external
route origination and flush, virtual-link plus external liveness handling, and a
neighbor FSM trace. The FSM trace compiles in normal builds and exits cleanly
unless `LIBOSPF_ENABLE_TEST_API` is enabled.

Current protocol support is intentionally staged. Packet and LSA encode/decode
cover OSPFv2 and OSPFv3, including context-aware OSPFv3 IPv6 pseudo-header
checksums. Engine OSPFv3 transmit paths use pseudo-header checksums when an
interface `tx_src` IPv6 address is configured. OSPFv2 simple and cryptographic
authentication can be verified by attaching an auth keyring to an interface;
OSPFv2 cryptographic authentication packet trailers are parsed and written.

The engine supports staged OSPFv2 point-to-point and broadcast paths: receive
validation, Hello parameter checks, Neighbor FSM progression, DD
ExStart/exchange behavior, LS Request generation, LS Update admission and
flooding from synchronized neighbors, retransmission handling,
direct/delayed/implicit LSA acknowledgments, MinLSArrival and MinLSInterval
gates, WaitingTimer and BackupSeen interface events, and DR/BDR election. NBMA
and point-to-multipoint interface modes have staged state-machine coverage, and
virtual-link lifecycle is managed through area APIs. The engine self-originates
Router-LSAs and Network-LSAs, refreshes and flushes self-originated LSAs,
installs local LSAs into scoped LSDBs, floods eligible LSAs by scope and area
policy, supports LSDB aging/snapshot export, and rejects missing or forbidden
requested LSAs rather than answering with malformed data.

Area and origination APIs expose normal, stub, totally-stub, and NSSA policy.
Stub and totally-stub areas reject AS-external LSAs, totally-stub areas suppress
non-default summaries, and NSSA areas support Type-7 handling, translator role
configuration, and default origination. Public APIs can originate and flush
OSPFv2 AS-external routes, refresh ABR summaries from SPF results, originate
stub/NSSA defaults, manage OSPFv2 virtual-link interfaces from endpoint
reachability, and accept external neighbor liveness signals such as BFD DOWN
without embedding a BFD daemon.

Route calculation covers supported OSPFv2 intra-area, inter-area summary,
AS-external, and NSSA Type-7 paths, including deterministic external tie-breaks,
rich route output, ECMP next hops, router destinations, and NSSA Type-7
translation boundaries. OSPFv3 support includes scoped LSDB admission plus
Router-LSA, Network-LSA, Link-LSA, Intra-Area-Prefix-LSA, Inter-Area-Prefix,
Inter-Area-Router, AS-External, and NSSA route extraction for the covered graph
shapes. Opaque LSA registration APIs and TE TLV helpers are available for link,
area, and AS scope use cases.

libospf remains a library, not a routing daemon. Applications still own sockets,
process management, CLI/configuration integration, and kernel route
installation. The FRR integration scripts are optional harnesses; in
unprivileged environments they skip instead of proving live interoperability.

### Receive Path Contract

Applications feed already-demultiplexed OSPF datagrams with
`libospf_engine_feed_datagram()`. The `libospf_rx_meta_t` argument must contain
the packet source, destination, and observed IPv4 TTL or IPv6 Hop Limit.
libospf rejects packets whose TTL/Hop Limit is not 1 and rejects OSPFv3 packets
whose source address is not link-local.

### Non-Goals

libospf does not implement CLI/vtysh, configuration persistence, zebra
integration, kernel route installation, daemon supervision, YANG/northbound
management, or FRR private management frameworks. Applications own those
responsibilities and consume libospf events/routes/outgoing packets.

## Extension Scope

Opaque LSA registration and TE TLV helpers are available as protocol
components. Full TE, Graceful Restart, Segment Routing, Router Information,
and BFD sessions are extension work and are not required for the minimal
OSPFv2 core. Extension modules must keep socket ownership, route installation,
and daemon management outside libospf.

The optional FRR integration harness lives under `tests/integration/`. It skips
by default; run it explicitly with:

```sh
LIBOSPF_RUN_INTEGRATION=1 make integration
```

The optional interoperability harnesses target FRR `ospfd` and `ospf6d` for the
covered OSPFv2 point-to-point, OSPFv2 broadcast, and OSPFv3 paths. They require
root or equivalent raw-socket capability plus FRR tools in `PATH`, and may skip
with code 77 and skip messages when those prerequisites are unavailable.
