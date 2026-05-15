#include <libospf/alloc.h>

#ifdef OSPF_THREADSAFE
#include <pthread.h>
#endif

#include <stdlib.h>

static void *default_malloc(void *ctx, size_t size)
{
    (void)ctx;
    return malloc(size);
}

static void *default_calloc(void *ctx, size_t nmemb, size_t size)
{
    (void)ctx;
    return calloc(nmemb, size);
}

static void *default_realloc(void *ctx, void *ptr, size_t size)
{
    (void)ctx;
    return realloc(ptr, size);
}

static void default_free(void *ctx, void *ptr)
{
    (void)ctx;
    free(ptr);
}

static const libospf_allocator_t default_allocator = {
    default_malloc,
    default_calloc,
    default_realloc,
    default_free,
    NULL,
};

static libospf_allocator_t current_allocator = {
    default_malloc,
    default_calloc,
    default_realloc,
    default_free,
    NULL,
};

#ifdef OSPF_THREADSAFE
static pthread_mutex_t allocator_lock = PTHREAD_MUTEX_INITIALIZER;

static libospf_allocator_t allocator_snapshot(void)
{
    libospf_allocator_t allocator;

    pthread_mutex_lock(&allocator_lock);
    allocator = current_allocator;
    pthread_mutex_unlock(&allocator_lock);

    return allocator;
}
#else
static libospf_allocator_t allocator_snapshot(void)
{
    return current_allocator;
}
#endif

libospf_err_t libospf_allocator_set(const libospf_allocator_t *allocator)
{
    if (allocator == NULL || allocator->malloc_fn == NULL ||
        allocator->calloc_fn == NULL || allocator->realloc_fn == NULL ||
        allocator->free_fn == NULL)
        return LIBOSPF_ERR_INVALID;

#ifdef OSPF_THREADSAFE
    pthread_mutex_lock(&allocator_lock);
#endif
    current_allocator = *allocator;
#ifdef OSPF_THREADSAFE
    pthread_mutex_unlock(&allocator_lock);
#endif
    return LIBOSPF_OK;
}

void libospf_allocator_reset(void)
{
#ifdef OSPF_THREADSAFE
    pthread_mutex_lock(&allocator_lock);
#endif
    current_allocator = default_allocator;
#ifdef OSPF_THREADSAFE
    pthread_mutex_unlock(&allocator_lock);
#endif
}

void *libospf_malloc(size_t size)
{
    libospf_allocator_t allocator = allocator_snapshot();

    return allocator.malloc_fn(allocator.ctx, size);
}

void *libospf_calloc(size_t nmemb, size_t size)
{
    libospf_allocator_t allocator = allocator_snapshot();

    return allocator.calloc_fn(allocator.ctx, nmemb, size);
}

void *libospf_realloc(void *ptr, size_t size)
{
    libospf_allocator_t allocator = allocator_snapshot();

    return allocator.realloc_fn(allocator.ctx, ptr, size);
}

void libospf_free(void *ptr)
{
    libospf_allocator_t allocator = allocator_snapshot();

    allocator.free_fn(allocator.ctx, ptr);
}
