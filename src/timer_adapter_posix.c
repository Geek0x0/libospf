#define _POSIX_C_SOURCE 199309L

#include <libospf/timer_adapter.h>

#include <errno.h>
#include <time.h>

static libospf_err_t sleep_ms(uint64_t ms)
{
    struct timespec req;

    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)((ms % 1000u) * 1000000u);

    while (nanosleep(&req, &req) != 0) {
        if (errno != EINTR)
            return LIBOSPF_ERR;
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
