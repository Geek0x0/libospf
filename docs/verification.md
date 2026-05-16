# Verification

This project keeps the default verification path local and unprivileged.

## Common checks

Run the default gate:

```sh
make verify
```

`make verify` runs header syntax checks, the unit test suite, symbol policy
checks, and example builds for the current `THREADSAFE` mode.
Symbol checks require `readelf` by default; set `READELF=/path/to/readelf`
when using a non-default binutils installation.

Run the thread-safe variant:

```sh
make THREADSAFE=1 verify
```

`make THREADSAFE=1 test` is also useful when only unit tests are needed.

Run the release gate:

```sh
make release-check
```

`make release-check` explicitly runs a clean `THREADSAFE=0` verification gate,
a clean `THREADSAFE=1` verification gate, and `THREADSAFE=0`
sanitizer-backed tests/examples when the compiler supports the configured
sanitizer flags.

## Symbol policy

Shared-library exported symbols must start with `libospf_` and must not expose
test-only symbols.

Static archives are checked by public/default-visible ELF symbols. The normal
archive may expose only `libospf_` public names and must not expose test-only
symbols. The test archive is built with `LIBOSPF_ENABLE_TEST_API` and may expose
the documented test-only allowlist:

- `libospf_engine_test_neighbor_advance`
- `libospf_timer_adapter_posix_test_sleep_chunk_ms`
- `ospf_neighbor_test_advance`

## Optional FRR integration

The FRR integration harness is skipped by default. Run it explicitly with:

```sh
LIBOSPF_RUN_INTEGRATION=1 make integration
```

The integration scripts require root privileges or equivalent raw socket
capabilities. They also expect FRR daemons such as `ospfd` or `ospf6d` to be
available in `PATH`. Without `LIBOSPF_RUN_INTEGRATION=1`, the integration target
does not perform privileged network checks.
