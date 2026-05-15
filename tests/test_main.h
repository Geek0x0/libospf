#ifndef LIBOSPF_TEST_MAIN_H
#define LIBOSPF_TEST_MAIN_H

#include <stdio.h>
#include <string.h>

typedef void (*test_fn)(void);

typedef struct test_case {
    const char *name;
    test_fn fn;
} test_case_t;

extern int test_current_failed;

#define TEST_ASSERT(expr)                                                       \
    do {                                                                        \
        if (!(expr)) {                                                          \
            fprintf(stderr, "%s:%d: assertion failed: %s\n", __FILE__,         \
                    __LINE__, #expr);                                           \
            test_current_failed = 1;                                            \
            return;                                                             \
        }                                                                       \
    } while (0)

#define TEST_ASSERT_EQ_INT(expected, actual)                                    \
    do {                                                                        \
        int expected_value = (expected);                                        \
        int actual_value = (actual);                                            \
        if (expected_value != actual_value) {                                   \
            fprintf(stderr, "%s:%d: expected %d, got %d\n", __FILE__,          \
                    __LINE__, expected_value, actual_value);                    \
            test_current_failed = 1;                                            \
            return;                                                             \
        }                                                                       \
    } while (0)

#define TEST_ASSERT_EQ_SIZE(expected, actual)                                   \
    do {                                                                        \
        size_t expected_value = (expected);                                     \
        size_t actual_value = (actual);                                         \
        if (expected_value != actual_value) {                                   \
            fprintf(stderr, "%s:%d: expected %zu, got %zu\n", __FILE__,        \
                    __LINE__, expected_value, actual_value);                    \
            test_current_failed = 1;                                            \
            return;                                                             \
        }                                                                       \
    } while (0)

#define TEST_ASSERT_MEM_EQ(expected, actual, len)                               \
    do {                                                                        \
        if (memcmp((expected), (actual), (len)) != 0) {                         \
            fprintf(stderr, "%s:%d: memory differs\n", __FILE__, __LINE__);    \
            test_current_failed = 1;                                            \
            return;                                                             \
        }                                                                       \
    } while (0)

int run_tests(const test_case_t *tests, size_t test_count);

#endif
