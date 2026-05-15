#include <libospf/log.h>

#include <stddef.h>

static libospf_logger_t current_logger;

libospf_err_t libospf_logger_set(const libospf_logger_t *logger)
{
    if (logger == NULL || logger->log_fn == NULL)
        return LIBOSPF_ERR_INVALID;

    current_logger = *logger;
    return LIBOSPF_OK;
}

void libospf_logger_reset(void)
{
    current_logger.log_fn = NULL;
    current_logger.ctx = NULL;
}

void libospf_log(enum libospf_log_level level, const char *message)
{
    if (current_logger.log_fn != NULL)
        current_logger.log_fn(current_logger.ctx, level, message);
}
