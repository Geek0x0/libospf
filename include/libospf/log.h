#ifndef LIBOSPF_LOG_H
#define LIBOSPF_LOG_H

#include <libospf/types.h>

enum libospf_log_level {
    LIBOSPF_LOG_DEBUG = 0,
    LIBOSPF_LOG_INFO,
    LIBOSPF_LOG_WARN,
    LIBOSPF_LOG_ERROR
};

typedef void (*libospf_log_fn)(void *ctx, enum libospf_log_level level,
                              const char *message);

typedef struct libospf_logger {
    libospf_log_fn log_fn;
    void *ctx;
} libospf_logger_t;

LIBOSPF_API libospf_err_t libospf_logger_set(const libospf_logger_t *logger);
LIBOSPF_API void libospf_logger_reset(void);
LIBOSPF_API void libospf_log(enum libospf_log_level level,
                             const char *message);

#endif
