#include "test_main.h"

int test_current_failed;

int run_tests(const test_case_t *tests, size_t test_count)
{
    size_t passed = 0;

    for (size_t i = 0; i < test_count; i++) {
        test_current_failed = 0;
        tests[i].fn();
        if (test_current_failed) {
            fprintf(stderr, "not ok %zu - %s\n", i + 1, tests[i].name);
        } else {
            fprintf(stderr, "ok %zu - %s\n", i + 1, tests[i].name);
            passed++;
        }
    }

    fprintf(stderr, "%zu/%zu tests passed\n", passed, test_count);
    return passed == test_count ? 0 : 1;
}
