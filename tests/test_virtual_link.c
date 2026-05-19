#include <libospf/libospf.h>

#include "test_main.h"

#include <string.h>

static libospf_engine_config_t valid_engine_config(void)
{
    libospf_engine_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x01010101u;
    return cfg;
}

static libospf_virtual_link_config_t valid_virtual_link_config(void)
{
    libospf_virtual_link_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.transit_area_id = 1u;
    cfg.endpoint_router_id = 0x02020202u;
    cfg.hello_interval_ms = 10000u;
    cfg.dead_interval_ms = 40000u;
    cfg.rxmt_interval_ms = 5000u;
    return cfg;
}

static void add_virtual_link_validates_config(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(NULL, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, NULL));

    vl_cfg.transit_area_id = 0u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    vl_cfg = valid_virtual_link_config();
    vl_cfg.endpoint_router_id = 0u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    vl_cfg = valid_virtual_link_config();
    vl_cfg.endpoint_router_id = engine_cfg.router_id;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    vl_cfg = valid_virtual_link_config();
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    libospf_engine_destroy(&engine);
}

static void endpoint_route_creates_virtual_interface(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_if_id_t if_id = 0;
    libospf_event_t event;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_endpoint(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, 1, &if_id));
    TEST_ASSERT(if_id != 0u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_DOWN,
                       event.data.interface_state.old_state);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_POINT_TO_POINT,
                       event.data.interface_state.new_state);

    libospf_engine_destroy(&engine);
}

static void endpoint_route_removal_deletes_virtual_interface(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_endpoint(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, 1, &if_id));
    TEST_ASSERT(if_id != 0u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_endpoint(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, 0, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, vl_cfg.endpoint_router_id,
                           LIBOSPF_NEIGHBOR_FULL));

    libospf_engine_destroy(&engine);
}

static void repeated_reachable_updates_do_not_duplicate_interface(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_if_id_t first_if_id = 0;
    libospf_if_id_t second_if_id = 0;
    libospf_event_t event;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_endpoint(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, 1, &first_if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_endpoint(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, 1, &second_if_id));
    TEST_ASSERT_EQ_INT(first_if_id, second_if_id);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(first_if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));

    libospf_engine_destroy(&engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"add virtual link validates config", add_virtual_link_validates_config},
        {"endpoint route creates virtual interface",
         endpoint_route_creates_virtual_interface},
        {"endpoint route removal deletes virtual interface",
         endpoint_route_removal_deletes_virtual_interface},
        {"repeated reachable updates do not duplicate interface",
         repeated_reachable_updates_do_not_duplicate_interface},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
