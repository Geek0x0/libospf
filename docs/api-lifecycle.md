# API Lifecycle

This document summarizes ownership and lifetime rules for the public API.

## Stateful handles

Stateful handles use init/destroy pairs. Initialize a zeroed handle before use
and destroy it when finished:

- `libospf_auth_keyring_init()` / `libospf_auth_keyring_destroy()`
- `libospf_event_init()` / `libospf_event_destroy()`
- `libospf_lsdb_init()` / `libospf_lsdb_destroy()`
- `libospf_opaque_registry_init()` / `libospf_opaque_registry_destroy()`
- `libospf_engine_init()` / `libospf_engine_destroy()`
- `libospf_out_handler_init()` / `libospf_out_handler_destroy()`
- `libospf_spf_init()` / `libospf_spf_destroy()`

Destroy functions accept null or already-cleared storage where documented by
tests, and clear owned implementation storage.

`libospf_out_handler_destroy()` releases libospf handler state only. If the
handler was configured with `libospf_out_handler_set_fd()`, the caller still
owns the file descriptor and must close it separately.

## Parsed objects

Parsed packet and LSA objects own their dynamic buffers.

Call `libospf_packet_init()` before parsing or filling a packet object, and
`libospf_packet_destroy()` when finished. Packet bodies may own dynamic neighbor
arrays, LS request arrays, parsed LSAs, LSA headers, or raw body storage.

Use `libospf_packet_parse_with_context()` and
`libospf_packet_write_with_context()` for OSPFv3 packets that need RFC 5340
IPv6 pseudo-header checksum validation or generation. The legacy packet parse
and write entry points remain useful for OSPFv2 and for OSPFv3 tests or raw
buffers where no IPv6 source/destination context is available.

Call `libospf_lsa_init()` before parsing or filling an LSA object, and
`libospf_lsa_destroy()` when finished. Parsed LSAs own `body`.

## Outgoing datagrams

`libospf_engine_pop_outgoing()` transfers an outgoing datagram object to the
caller. Destroy each popped datagram with `libospf_outgoing_destroy()` after the
caller has sent or discarded it.

## LSDB borrowed pointers and snapshots

`libospf_lsdb_lookup()` and `libospf_lsdb_lookup_raw_type()` return DB-owned
borrowed pointers. Those pointers are valid until the next mutating LSDB
operation or `libospf_lsdb_destroy()`. Mutating operations include install,
remove, age, and destroy. Use the raw-type lookup when matching protocol wire
keys such as OSPFv3 scoped LS types.

`libospf_lsdb_snapshot()` returns an owned snapshot container that must be
released with `libospf_lsdb_snapshot_destroy()`. The current SPF loader treats
the snapshot as a boundary and computes the supported root OSPFv2 intra-area
route subset from that immutable snapshot.

`libospf_engine_lsdb_snapshot()` returns an owned LSDB snapshot cloned from the
engine's internal database. The caller releases it with
`libospf_lsdb_snapshot_destroy()`.

## Opaque registry registrations and callbacks

`libospf_opaque_register()` stores a registry-owned copy of the supplied
registration. The caller still owns any objects referenced by callback function
pointers and `callbacks.ctx`; libospf does not allocate, retain, or destroy the
callback context.

`libospf_opaque_lookup()` returns a registry-owned borrowed registration
pointer. That pointer is valid until the next mutating registry operation or
`libospf_opaque_registry_destroy()`. Mutating operations include init,
register, unregister, and destroy.

Opaque originate, refresh, and flush helpers invoke registered callbacks with
the stored `callbacks.ctx`. The caller must keep the callback context valid
until the registration is unregistered or the registry is destroyed, and until
any in-flight callback using that context has returned.

## Engine Protocol Boundary

The engine handles core datagram validation, Hello admission, basic Neighbor
FSM transitions, basic broadcast DR/BDR election, and LS Update admission from
neighbors that have reached Exchange or higher. It supports the basic DD
slave-side path for ExStart negotiation with a higher Router ID neighbor,
oversized MTU rejection, duplicate initial DD retransmission, empty DD exchange
completion, and multi-header LS Request generation for missing LSAs. Received
self-originated LSAs are acknowledged but ignored rather than installed into the
LSDB. LS Request packets from synchronized neighbors are answered from the
local LSDB with unicast LS Updates; requests for missing LSAs are treated as
BadLSReq and restart the neighbor's database exchange by transitioning
Exchange-or-higher neighbors back to ExStart before returning
`LIBOSPF_ERR_NOT_FOUND`. LS Acknowledgment packets are accepted for synchronized
neighbors and clear matching retransmission entries. Unacknowledged LS Request
response LSAs are retransmitted on the interface retransmission interval. Newly
installed LSAs are flooded to other same-area interfaces that have synchronized
neighbors.

Complete flooding scope/ack nuance, full multi-hop SPF, inter-area/external
route calculation, and route installation are not implemented yet. SPF
currently covers OSPFv2 root Router-LSA stub-network routes and root
transit-network routes through attached Network-LSAs. OSPFv2 simple and
cryptographic authentication are verified through an optional interface
keyring; OSPFv2 cryptographic authentication trailers are modeled in the packet
API.

Applications own sockets, packet I/O integration, and route installation. The
engine queues outgoing datagrams and exposes route extraction data; callers
decide how to send packets and whether or how to install routes into the
operating system.

## Threading

Default builds require caller-side synchronization for stateful handles.

`THREADSAFE=1` builds protect stateful handles internally where implemented, but
borrowed pointers remain borrowed. A pointer returned by an LSDB lookup is not
safe across concurrent mutation; callers must synchronize the lookup, use, and
any mutating operation that could invalidate it. The same rule applies to
registry-owned pointers returned by `libospf_opaque_lookup()`: synchronize the
lookup, use, and concurrent registry mutations such as register, unregister, or
destroy. Callback contexts passed through opaque registrations are caller-owned;
callers must also synchronize context mutation or destruction against callback
invocation.
