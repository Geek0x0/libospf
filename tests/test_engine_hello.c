#include <libospf/engine.h>
#include <libospf/alloc.h>

#include "test_main.h"

#include <string.h>

static void test_engine_add_interface_and_initial_deadline(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    uint64_t deadline = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    TEST_ASSERT(if_id != 0);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_next_deadline(&engine, &deadline));
    TEST_ASSERT_EQ_SIZE(10000, deadline);

    libospf_engine_destroy(&engine);
}

static void test_empty_pop_returns_not_found(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_event_t event;
    libospf_outgoing_t out;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_add_multiple_interfaces_returns_increasing_ids(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t first = 0;
    libospf_if_id_t second = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.hello_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &second));

    TEST_ASSERT_EQ_INT(1, first);
    TEST_ASSERT_EQ_INT(2, second);

    libospf_engine_destroy(&engine);
}

static void test_next_deadline_chooses_earliest(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    uint64_t deadline = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    if_cfg.hello_interval_ms = 2500;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_next_deadline(&engine, &deadline));
    TEST_ASSERT_EQ_SIZE(2500, deadline);

    libospf_engine_destroy(&engine);
}

static void test_empty_engine_has_no_deadline(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    uint64_t deadline = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_next_deadline(&engine, &deadline));

    libospf_engine_destroy(&engine);
}

static void test_tick_and_feed_datagram_return_sensible_status(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t byte = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&meta, 0, sizeof(meta));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_feed_datagram(&engine, 99, &meta, &byte,
                                                   sizeof(byte)));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 1234));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   &byte, sizeof(byte)));

    libospf_engine_destroy(&engine);
}

static void test_outgoing_destroy_frees_and_resets(void)
{
    libospf_outgoing_t out;

    memset(&out, 0, sizeof(out));
    out.if_id = 7;
    out.ttl = 1;
    out.len = 4;
    out.data = libospf_malloc(out.len);
    TEST_ASSERT(out.data != NULL);

    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(0, out.if_id);
    TEST_ASSERT_EQ_INT(0, out.ttl);
    TEST_ASSERT_EQ_SIZE(0, out.len);
    TEST_ASSERT(out.data == NULL);

    libospf_outgoing_destroy(NULL);
}

static void test_null_input_handling(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    uint64_t deadline = 0;
    uint8_t byte = 0;
    libospf_rx_meta_t meta;
    libospf_event_t event;
    libospf_outgoing_t out;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 1000;
    memset(&meta, 0, sizeof(meta));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_engine_init(NULL, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(NULL, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, NULL, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_next_deadline(NULL, &deadline));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_next_deadline(&engine, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_pop_event(NULL, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_pop_event(&engine, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_pop_outgoing(NULL, &out));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_pop_outgoing(&engine, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_tick(NULL, 0));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(NULL, 1, &meta, &byte,
                                                   sizeof(byte)));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, 1, NULL, &byte,
                                                   sizeof(byte)));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, 1, &meta, NULL,
                                                   sizeof(byte)));

    libospf_engine_destroy(&engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"engine add interface and initial deadline",
         test_engine_add_interface_and_initial_deadline},
        {"empty pop returns not found", test_empty_pop_returns_not_found},
        {"add multiple interfaces returns increasing ids",
         test_add_multiple_interfaces_returns_increasing_ids},
        {"next deadline chooses earliest", test_next_deadline_chooses_earliest},
        {"empty engine has no deadline", test_empty_engine_has_no_deadline},
        {"tick and feed datagram return sensible status",
         test_tick_and_feed_datagram_return_sensible_status},
        {"outgoing destroy frees and resets", test_outgoing_destroy_frees_and_resets},
        {"null input handling", test_null_input_handling},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
