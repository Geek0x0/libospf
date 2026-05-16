#include <libospf/engine.h>

#include "test_main.h"

#include <string.h>

static int add_test_interface(libospf_engine_t *engine,
                              libospf_if_id_t *if_id)
{
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    return libospf_engine_add_interface(engine, &if_cfg, if_id);
}

static void assert_initial_interface_state_event(libospf_engine_t *engine,
                                                 libospf_if_id_t if_id)
{
    libospf_event_t event;

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_DOWN,
                       event.data.interface_state.old_state);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_POINT_TO_POINT,
                       event.data.interface_state.new_state);
    libospf_event_destroy(&event);
}

static void pop_neighbor_transition(libospf_engine_t *engine,
                                    libospf_if_id_t if_id,
                                    uint32_t router_id,
                                    libospf_neighbor_state_t old_state,
                                    libospf_neighbor_state_t new_state)
{
    libospf_event_t event;
    libospf_err_t rc;

    libospf_event_init(&event);
    rc = libospf_engine_pop_event(engine, &event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, rc);
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_NEIGHBOR_STATE, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(router_id, event.data.neighbor_state.router_id);
    TEST_ASSERT_EQ_INT(old_state, event.data.neighbor_state.old_state);
    TEST_ASSERT_EQ_INT(new_state, event.data.neighbor_state.new_state);
    libospf_event_destroy(&event);
}

static void test_manual_advance_reaches_full_through_legal_sequence(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    const uint32_t router_id = 0x01010101u;
    libospf_event_t event;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id));
    assert_initial_interface_state_event(&engine, if_id);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, router_id,
                           LIBOSPF_NEIGHBOR_FULL));

    pop_neighbor_transition(&engine, if_id, router_id, LIBOSPF_NEIGHBOR_DOWN,
                            LIBOSPF_NEIGHBOR_INIT);
    pop_neighbor_transition(&engine, if_id, router_id, LIBOSPF_NEIGHBOR_INIT,
                            LIBOSPF_NEIGHBOR_TWO_WAY);
    pop_neighbor_transition(&engine, if_id, router_id,
                            LIBOSPF_NEIGHBOR_TWO_WAY,
                            LIBOSPF_NEIGHBOR_EXSTART);
    pop_neighbor_transition(&engine, if_id, router_id,
                            LIBOSPF_NEIGHBOR_EXSTART,
                            LIBOSPF_NEIGHBOR_EXCHANGE);
    pop_neighbor_transition(&engine, if_id, router_id,
                            LIBOSPF_NEIGHBOR_EXCHANGE,
                            LIBOSPF_NEIGHBOR_LOADING);
    pop_neighbor_transition(&engine, if_id, router_id,
                            LIBOSPF_NEIGHBOR_LOADING,
                            LIBOSPF_NEIGHBOR_FULL);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    libospf_event_destroy(&event);

    libospf_engine_destroy(&engine);
}

static void test_manual_advance_rejects_missing_interface(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_test_neighbor_advance(
                           &engine, 99, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    libospf_engine_destroy(&engine);
}

static void test_manual_advance_rejects_attempt_target(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id));
    assert_initial_interface_state_event(&engine, if_id);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_ATTEMPT));

    libospf_engine_destroy(&engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"manual advance reaches full through legal sequence",
         test_manual_advance_reaches_full_through_legal_sequence},
        {"manual advance rejects missing interface",
         test_manual_advance_rejects_missing_interface},
        {"manual advance rejects attempt target",
         test_manual_advance_rejects_attempt_target},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
