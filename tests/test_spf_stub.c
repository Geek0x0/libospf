#include <libospf/spf.h>

#include "test_main.h"

static void test_spf_lifecycle_empty_routes(void)
{
    libospf_spf_context_t spf;
    const libospf_spf_config_t cfg = {
        .version = LIBOSPF_VERSION_2,
        .router_id = 0x01010101u,
    };

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND, libospf_spf_pop_route(&spf, 0));

    libospf_spf_destroy(&spf);
}

int main(void)
{
    const test_case_t tests[] = {
        {"spf lifecycle empty routes", test_spf_lifecycle_empty_routes},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
