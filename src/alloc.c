#include <libospf/alloc.h>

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

libospf_err_t libospf_allocator_set(const libospf_allocator_t *allocator)
{
    if (allocator == NULL || allocator->malloc_fn == NULL ||
        allocator->calloc_fn == NULL || allocator->realloc_fn == NULL ||
        allocator->free_fn == NULL)
        return LIBOSPF_ERR_INVALID;

    current_allocator = *allocator;
    return LIBOSPF_OK;
}

void libospf_allocator_reset(void)
{
    current_allocator = default_allocator;
}

void *libospf_malloc(size_t size)
{
    return current_allocator.malloc_fn(current_allocator.ctx, size);
}

void *libospf_calloc(size_t nmemb, size_t size)
{
    return current_allocator.calloc_fn(current_allocator.ctx, nmemb, size);
}

void *libospf_realloc(void *ptr, size_t size)
{
    return current_allocator.realloc_fn(current_allocator.ctx, ptr, size);
}

void libospf_free(void *ptr)
{
    current_allocator.free_fn(current_allocator.ctx, ptr);
}
