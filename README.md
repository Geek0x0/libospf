# libospf

libospf is a standalone MIT-licensed C11 library for OSPF packet, LSA, LSDB,
and engine components.

```sh
make
make test
make examples
make verify
```

Phase-one examples build into `build/threadsafe-$(THREADSAFE)/examples/`.
Run them directly after `make examples`, or use `make verify` to build them
with the rest of the checks.
