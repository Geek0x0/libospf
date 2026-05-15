#ifndef LIBOSPF_TEST_ALLOC_TRACKER_H
#define LIBOSPF_TEST_ALLOC_TRACKER_H

#include <stddef.h>

typedef struct alloc_tracker {
    unsigned int allocs;
    unsigned int frees;
    unsigned int fail_after;
} alloc_tracker_t;

void alloc_tracker_reset(alloc_tracker_t *tracker);
void *alloc_tracker_malloc(void *ctx, size_t size);
void *alloc_tracker_calloc(void *ctx, size_t nmemb, size_t size);
void *alloc_tracker_realloc(void *ctx, void *ptr, size_t size);
void alloc_tracker_free(void *ctx, void *ptr);

#endif
