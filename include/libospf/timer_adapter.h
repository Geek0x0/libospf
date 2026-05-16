#ifndef LIBOSPF_TIMER_ADAPTER_H
#define LIBOSPF_TIMER_ADAPTER_H

#include <libospf/engine.h>
#include <libospf/types.h>

#include <stdint.h>

#define LIBOSPF_TIMER_ADAPTER_POSIX_MAX_SLEEP_MS                              \
    ((UINT64_C(2147483647) * UINT64_C(1000)) + UINT64_C(999))

struct libospf_timer_adapter {
    void *impl;
};

/*
 * Runs one POSIX timer-adapter iteration.
 *
 * If the engine has no pending deadline, this is a harmless idle no-op except
 * for ticking the engine at now_ms; LIBOSPF_ERR_NOT_FOUND is not propagated.
 */
LIBOSPF_API libospf_err_t
libospf_timer_adapter_posix_run_once(libospf_timer_adapter_t *adapter,
                                     libospf_engine_t *engine,
                                     uint64_t now_ms);

#ifdef LIBOSPF_ENABLE_TEST_API
uint64_t libospf_timer_adapter_posix_test_sleep_chunk_ms(uint64_t ms);
#endif

#endif
