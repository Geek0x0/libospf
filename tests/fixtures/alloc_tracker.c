#include "alloc_tracker.h"

#include <stdlib.h>

void alloc_tracker_reset(alloc_tracker_t *tracker)
{
    tracker->allocs = 0;
    tracker->frees = 0;
    tracker->fail_after = 0;
    tracker->max_single_allocation = 0;
}

void *alloc_tracker_malloc(void *ctx, size_t size)
{
    alloc_tracker_t *tracker = ctx;

    if (tracker->fail_after != 0 && tracker->allocs >= tracker->fail_after)
        return NULL;

    tracker->allocs++;
    if (size > tracker->max_single_allocation)
        tracker->max_single_allocation = size;
    return malloc(size);
}

void *alloc_tracker_calloc(void *ctx, size_t nmemb, size_t size)
{
    alloc_tracker_t *tracker = ctx;

    if (tracker->fail_after != 0 && tracker->allocs >= tracker->fail_after)
        return NULL;

    tracker->allocs++;
    if (nmemb != 0 && size > tracker->max_single_allocation / nmemb)
        tracker->max_single_allocation = (size_t)-1;
    else if (nmemb * size > tracker->max_single_allocation)
        tracker->max_single_allocation = nmemb * size;
    return calloc(nmemb, size);
}

void *alloc_tracker_realloc(void *ctx, void *ptr, size_t size)
{
    alloc_tracker_t *tracker = ctx;

    if (tracker->fail_after != 0 && tracker->allocs >= tracker->fail_after)
        return NULL;

    tracker->allocs++;
    if (size > tracker->max_single_allocation)
        tracker->max_single_allocation = size;
    return realloc(ptr, size);
}

void alloc_tracker_free(void *ctx, void *ptr)
{
    alloc_tracker_t *tracker = ctx;

    if (ptr != NULL)
        tracker->frees++;

    free(ptr);
}
