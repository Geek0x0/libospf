#define _POSIX_C_SOURCE 199309L

#include <libospf/timer_adapter.h>

#include <errno.h>
#include <time.h>

static uint64_t sleep_chunk_ms(uint64_t ms)
{
    if (ms > LIBOSPF_TIMER_ADAPTER_POSIX_MAX_SLEEP_MS)
        return LIBOSPF_TIMER_ADAPTER_POSIX_MAX_SLEEP_MS;
    return ms;
}

#ifdef LIBOSPF_ENABLE_TEST_API
uint64_t libospf_timer_adapter_posix_test_sleep_chunk_ms(uint64_t ms)
{
    return sleep_chunk_ms(ms);
}
#endif

static libospf_err_t sleep_ms(uint64_t ms)
{
    struct timespec req;
    uint64_t chunk_ms;

    while (ms > 0) {
        chunk_ms = sleep_chunk_ms(ms);
        req.tv_sec = (time_t)(chunk_ms / 1000u);
        req.tv_nsec = (long)((chunk_ms % 1000u) * 1000000u);

        while (nanosleep(&req, &req) != 0) {
            if (errno != EINTR)
                return LIBOSPF_ERR;
        }

        ms -= chunk_ms;
    }

    return LIBOSPF_OK;
}

libospf_err_t
libospf_timer_adapter_posix_run_once(libospf_timer_adapter_t *adapter,
                                     libospf_engine_t *engine,
                                     uint64_t now_ms)
{
    uint64_t deadline_ms;
    libospf_err_t rc;

    if (adapter == NULL || engine == NULL)
        return LIBOSPF_ERR_INVALID;

    rc = libospf_engine_next_deadline(engine, &deadline_ms);
    if (rc == LIBOSPF_ERR_NOT_FOUND)
        return libospf_engine_tick(engine, now_ms);
    if (rc != LIBOSPF_OK)
        return rc;

    if (deadline_ms > now_ms) {
        rc = sleep_ms(deadline_ms - now_ms);
        if (rc != LIBOSPF_OK)
            return rc;
        now_ms = deadline_ms;
    }

    return libospf_engine_tick(engine, now_ms);
}
