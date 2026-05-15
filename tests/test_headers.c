#include "test_main.h"

#include <libospf/libospf.h>
#include <libospf/types.h>

static void strerror_returns_messages(void)
{
    TEST_ASSERT(libospf_strerror(LIBOSPF_OK) != NULL);
    TEST_ASSERT(libospf_strerror(LIBOSPF_ERR_PARSE) != NULL);
}

int main(void)
{
    const test_case_t tests[] = {
        {"headers expose strerror", strerror_returns_messages},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
