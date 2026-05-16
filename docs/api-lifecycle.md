# API Lifecycle

This document summarizes ownership and lifetime rules for the public API.

## Stateful handles

Stateful handles use init/destroy pairs. Initialize a zeroed handle before use
and destroy it when finished:

- `libospf_auth_keyring_init()` / `libospf_auth_keyring_destroy()`
- `libospf_event_init()` / `libospf_event_destroy()`
- `libospf_lsdb_init()` / `libospf_lsdb_destroy()`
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

Call `libospf_lsa_init()` before parsing or filling an LSA object, and
`libospf_lsa_destroy()` when finished. Parsed LSAs own `body`.

## Outgoing datagrams

`libospf_engine_pop_outgoing()` transfers an outgoing datagram object to the
caller. Destroy each popped datagram with `libospf_outgoing_destroy()` after the
caller has sent or discarded it.

## LSDB borrowed pointers and snapshots

`libospf_lsdb_lookup()` returns a DB-owned borrowed pointer. That pointer is
valid until the next mutating LSDB operation or `libospf_lsdb_destroy()`.
Mutating operations include install, age, and destroy.

`libospf_lsdb_snapshot()` returns an owned snapshot container that must be
released with `libospf_lsdb_snapshot_destroy()`. The current SPF loader treats
the snapshot as a boundary but is still a count-only stub; route computation is
not implemented yet.

## Threading

Default builds require caller-side synchronization for stateful handles.

`THREADSAFE=1` builds protect stateful handles internally where implemented, but
borrowed pointers remain borrowed. A pointer returned by an LSDB lookup is not
safe across concurrent mutation; callers must synchronize the lookup, use, and
any mutating operation that could invalidate it.
