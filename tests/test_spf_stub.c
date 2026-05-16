#include <libospf/alloc.h>
#include <libospf/spf.h>

#include "fixtures/alloc_tracker.h"
#include "test_main.h"

static const libospf_spf_config_t valid_cfg = {
    .version = LIBOSPF_VERSION_2,
    .router_id = 0x01010101u,
};

static void test_spf_lifecycle_empty_routes_not_found(void)
{
    libospf_spf_context_t spf = {0};
    libospf_route_t route;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_spf_destroy(&spf);
}

static void test_spf_pop_route_rejects_null_route(void)
{
    libospf_spf_context_t spf = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_pop_route(&spf, NULL));

    libospf_spf_destroy(&spf);
}

static void test_spf_init_rejects_null_inputs_and_invalid_version(void)
{
    libospf_spf_context_t spf = {0};
    const libospf_spf_config_t invalid_cfg = {
        .version = 0,
        .router_id = 0x01010101u,
    };

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_init(NULL, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_spf_init(&spf, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_init(&spf, &invalid_cfg));
    TEST_ASSERT(spf.impl == NULL);
}

static void test_spf_destroy_allows_null_and_double_destroy(void)
{
    libospf_spf_context_t spf = {0};

    libospf_spf_destroy(NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    libospf_spf_destroy(&spf);
    TEST_ASSERT(spf.impl == NULL);
    libospf_spf_destroy(&spf);
    TEST_ASSERT(spf.impl == NULL);
}

static void test_spf_reinit_rejects_initialized_context(void)
{
    libospf_spf_context_t spf = {0};
    const libospf_spf_config_t other_cfg = {
        .version = LIBOSPF_VERSION_3,
        .router_id = 0x02020202u,
    };

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_spf_init(&spf, &other_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    libospf_spf_destroy(&spf);
}

static void test_spf_reinit_rejects_before_invalid_version_or_allocation(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_spf_context_t spf = {0};
    const libospf_spf_config_t invalid_cfg = {
        .version = 0,
        .router_id = 0x01010101u,
    };

    alloc_tracker_reset(&tracker);
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_spf_init(&spf, &invalid_cfg));
    TEST_ASSERT_EQ_INT(1, tracker.allocs);
    TEST_ASSERT_EQ_INT(0, tracker.frees);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    libospf_spf_destroy(&spf);
    TEST_ASSERT_EQ_INT(1, tracker.frees);
    libospf_allocator_reset();
}

static void test_spf_load_lsdb_snapshot_validates_context_and_snapshot(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsdb_snapshot_t snapshot = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_load_lsdb_snapshot(NULL, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_load_lsdb_snapshot(&spf, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));

    libospf_spf_destroy(&spf);
}

static void test_spf_run_validates_context(void)
{
    libospf_spf_context_t spf = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_spf_run(NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    libospf_spf_destroy(&spf);
}

static void test_spf_pop_route_validates_context(void)
{
    libospf_spf_context_t spf = {0};
    libospf_route_t route;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_pop_route(NULL, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_pop_route(&spf, &route));
}

static void test_spf_init_reports_allocation_failure(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_spf_context_t spf = {0};

    alloc_tracker_reset(&tracker);
    tracker.allocs = 1;
    tracker.fail_after = 1;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT(spf.impl == NULL);
    libospf_allocator_reset();
}

int main(void)
{
    const test_case_t tests[] = {
        {"spf lifecycle empty routes not found",
         test_spf_lifecycle_empty_routes_not_found},
        {"spf pop route rejects null route",
         test_spf_pop_route_rejects_null_route},
        {"spf init rejects null inputs and invalid version",
         test_spf_init_rejects_null_inputs_and_invalid_version},
        {"spf destroy allows null and double destroy",
         test_spf_destroy_allows_null_and_double_destroy},
        {"spf reinit rejects initialized context",
         test_spf_reinit_rejects_initialized_context},
        {"spf load lsdb snapshot validates context and snapshot",
         test_spf_load_lsdb_snapshot_validates_context_and_snapshot},
        {"spf run validates context", test_spf_run_validates_context},
        {"spf pop route validates context",
         test_spf_pop_route_validates_context},
        {"spf init reports allocation failure",
         test_spf_init_reports_allocation_failure},
        {"spf reinit rejects before invalid version or allocation",
         test_spf_reinit_rejects_before_invalid_version_or_allocation},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
