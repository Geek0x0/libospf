#ifndef LIBOSPF_ALLOC_H
#define LIBOSPF_ALLOC_H

#include <libospf/types.h>

#include <stddef.h>

typedef void *(*libospf_malloc_fn)(void *ctx, size_t size);
typedef void *(*libospf_calloc_fn)(void *ctx, size_t nmemb, size_t size);
typedef void *(*libospf_realloc_fn)(void *ctx, void *ptr, size_t size);
typedef void (*libospf_free_fn)(void *ctx, void *ptr);

typedef struct libospf_allocator {
    libospf_malloc_fn malloc_fn;
    libospf_calloc_fn calloc_fn;
    libospf_realloc_fn realloc_fn;
    libospf_free_fn free_fn;
    void *ctx;
} libospf_allocator_t;

LIBOSPF_API libospf_err_t
libospf_allocator_set(const libospf_allocator_t *allocator);
LIBOSPF_API void libospf_allocator_reset(void);
LIBOSPF_API void *libospf_malloc(size_t size);
LIBOSPF_API void *libospf_calloc(size_t nmemb, size_t size);
LIBOSPF_API void *libospf_realloc(void *ptr, size_t size);
LIBOSPF_API void libospf_free(void *ptr);

#endif
