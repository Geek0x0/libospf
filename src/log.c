#include <libospf/log.h>

#ifdef OSPF_THREADSAFE
#include <pthread.h>
#endif

#include <stddef.h>

static libospf_logger_t current_logger;

#ifdef OSPF_THREADSAFE
static pthread_mutex_t logger_lock = PTHREAD_MUTEX_INITIALIZER;

static libospf_logger_t logger_snapshot(void)
{
    libospf_logger_t logger;

    pthread_mutex_lock(&logger_lock);
    logger = current_logger;
    pthread_mutex_unlock(&logger_lock);

    return logger;
}
#else
static libospf_logger_t logger_snapshot(void)
{
    return current_logger;
}
#endif

libospf_err_t libospf_logger_set(const libospf_logger_t *logger)
{
    if (logger == NULL || logger->log_fn == NULL)
        return LIBOSPF_ERR_INVALID;

#ifdef OSPF_THREADSAFE
    pthread_mutex_lock(&logger_lock);
#endif
    current_logger = *logger;
#ifdef OSPF_THREADSAFE
    pthread_mutex_unlock(&logger_lock);
#endif
    return LIBOSPF_OK;
}

void libospf_logger_reset(void)
{
#ifdef OSPF_THREADSAFE
    pthread_mutex_lock(&logger_lock);
#endif
    current_logger.log_fn = NULL;
    current_logger.ctx = NULL;
#ifdef OSPF_THREADSAFE
    pthread_mutex_unlock(&logger_lock);
#endif
}

void libospf_log(enum libospf_log_level level, const char *message)
{
    libospf_logger_t logger = logger_snapshot();

    if (logger.log_fn != NULL)
        logger.log_fn(logger.ctx, level, message);
}
