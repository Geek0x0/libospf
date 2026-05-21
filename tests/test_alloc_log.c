#include "test_main.h"

#include "fixtures/alloc_tracker.h"

#include <libospf/alloc.h>
#include <libospf/log.h>

#include <stdio.h>
#include <string.h>

typedef struct captured_log {
    enum libospf_log_level level;
    unsigned int calls;
    char message[32];
} captured_log_t;

static void custom_allocator_is_used(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    void *ptr;

    alloc_tracker_reset(&tracker);
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));

    ptr = libospf_malloc(16);
    TEST_ASSERT(ptr != NULL);
    libospf_free(ptr);

    TEST_ASSERT_EQ_INT(1, tracker.allocs);
    TEST_ASSERT_EQ_INT(1, tracker.frees);

    libospf_allocator_reset();

    ptr = libospf_malloc(8);
    TEST_ASSERT(ptr != NULL);
    libospf_free(ptr);

    TEST_ASSERT_EQ_INT(1, tracker.allocs);
    TEST_ASSERT_EQ_INT(1, tracker.frees);
}

static void allocator_rejects_incomplete_callbacks(void)
{
    libospf_allocator_t allocator;

    memset(&allocator, 0, sizeof(allocator));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_allocator_set(NULL));

    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_allocator_set(&allocator));

    allocator.free_fn = alloc_tracker_free;
    allocator.malloc_fn = NULL;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_allocator_set(&allocator));
}

static void custom_allocator_calloc_realloc_and_null_free_are_used(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    void *ptr;

    alloc_tracker_reset(&tracker);
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));

    ptr = libospf_calloc(2, 8);
    TEST_ASSERT(ptr != NULL);
    TEST_ASSERT_EQ_INT(1, tracker.allocs);

    ptr = libospf_realloc(ptr, 32);
    TEST_ASSERT(ptr != NULL);
    TEST_ASSERT_EQ_INT(2, tracker.allocs);

    libospf_free(NULL);
    TEST_ASSERT_EQ_INT(0, tracker.frees);
    libospf_free(ptr);
    TEST_ASSERT_EQ_INT(1, tracker.frees);

    libospf_allocator_reset();
}

static void capture_log(void *ctx, enum libospf_log_level level,
                        const char *message)
{
    captured_log_t *captured = ctx;

    captured->level = level;
    captured->calls++;
    snprintf(captured->message, sizeof(captured->message), "%s", message);
}

static void logger_callback_is_used(void)
{
    captured_log_t captured;
    libospf_logger_t logger;

    memset(&captured, 0, sizeof(captured));
    logger.log_fn = capture_log;
    logger.ctx = &captured;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_logger_set(&logger));

    libospf_log(LIBOSPF_LOG_WARN, "hello");

    TEST_ASSERT_EQ_INT(LIBOSPF_LOG_WARN, captured.level);
    TEST_ASSERT_EQ_INT(1, captured.calls);
    TEST_ASSERT(strcmp("hello", captured.message) == 0);

    libospf_logger_reset();

    libospf_log(LIBOSPF_LOG_ERROR, "after-reset");

    TEST_ASSERT_EQ_INT(LIBOSPF_LOG_WARN, captured.level);
    TEST_ASSERT_EQ_INT(1, captured.calls);
    TEST_ASSERT(strcmp("hello", captured.message) == 0);
}

static void logger_rejects_null_callback(void)
{
    libospf_logger_t logger;

    memset(&logger, 0, sizeof(logger));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_logger_set(NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_logger_set(&logger));
}

int main(void)
{
    const test_case_t tests[] = {
        {"custom allocator is used", custom_allocator_is_used},
        {"allocator rejects incomplete callbacks",
         allocator_rejects_incomplete_callbacks},
        {"custom allocator calloc realloc and null free are used",
         custom_allocator_calloc_realloc_and_null_free_are_used},
        {"logger callback is used", logger_callback_is_used},
        {"logger rejects null callback", logger_rejects_null_callback},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
