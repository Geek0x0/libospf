#ifndef LIBOSPF_TIMER_ADAPTER_H
#define LIBOSPF_TIMER_ADAPTER_H

#include <libospf/engine.h>
#include <libospf/types.h>

#include <stdint.h>

struct libospf_timer_adapter {
    void *impl;
};

LIBOSPF_API libospf_err_t
libospf_timer_adapter_posix_run_once(libospf_timer_adapter_t *adapter,
                                     libospf_engine_t *engine,
                                     uint64_t now_ms);

#endif
