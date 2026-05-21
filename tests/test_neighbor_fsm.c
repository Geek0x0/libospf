#include <libospf/alloc.h>
#include <libospf/engine.h>

#include "fixtures/alloc_tracker.h"
#include "internal.h"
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

static int add_broadcast_interface(libospf_engine_t *engine,
                                   libospf_if_id_t *if_id)
{
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.priority = 1;
    return libospf_engine_add_interface(engine, &if_cfg, if_id);
}

static int add_nbma_interface(libospf_engine_t *engine, libospf_if_id_t *if_id)
{
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_NBMA;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.priority = 1;
    return libospf_engine_add_interface(engine, &if_cfg, if_id);
}

static ospf_interface_t *find_test_interface(libospf_engine_t *engine,
                                             libospf_if_id_t if_id)
{
    ospf_engine_impl_t *impl = engine->impl;
    size_t i;

    for (i = 0; i < impl->interface_count; i++) {
        if (impl->interfaces[i].id == if_id)
            return &impl->interfaces[i];
    }

    return NULL;
}

static ospf_neighbor_t *find_test_neighbor(libospf_engine_t *engine,
                                           libospf_if_id_t if_id,
                                           uint32_t router_id)
{
    ospf_engine_impl_t *impl = engine->impl;
    size_t i;

    for (i = 0; i < impl->neighbor_count; i++) {
        if (impl->neighbors[i].if_id == if_id &&
            impl->neighbors[i].router_id == router_id)
            return &impl->neighbors[i];
    }

    return NULL;
}

static void init_test_lsa(libospf_lsa_t *lsa, uint32_t id, uint32_t adv_router,
                          uint16_t age, uint32_t sequence, uint16_t checksum)
{
    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->raw_type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->id = id;
    lsa->adv_router = adv_router;
    lsa->age = age;
    lsa->sequence = sequence;
    lsa->checksum = checksum;
}

static libospf_addr_t test_ipv4_addr(uint8_t a, uint8_t b, uint8_t c,
                                     uint8_t d)
{
    libospf_addr_t addr;

    memset(&addr, 0, sizeof(addr));
    addr.family = LIBOSPF_ADDR_FAMILY_IPV4;
    addr.bytes.ipv4[0] = a;
    addr.bytes.ipv4[1] = b;
    addr.bytes.ipv4[2] = c;
    addr.bytes.ipv4[3] = d;
    return addr;
}

static void set_link_local(libospf_addr_t *addr, uint8_t low)
{
    memset(addr, 0, sizeof(*addr));
    addr->family = LIBOSPF_ADDR_FAMILY_IPV6;
    addr->bytes.ipv6[0] = 0xfe;
    addr->bytes.ipv6[1] = 0x80;
    addr->bytes.ipv6[15] = low;
}

static uint32_t get_be32(const uint8_t *buf)
{
    return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8) | buf[3];
}

static libospf_lsdb_t *test_area_lsdb(ospf_engine_impl_t *impl,
                                      uint32_t area_id)
{
    ospf_area_t *area = ospf_area_find(impl, area_id);

    return area != NULL ? &area->lsdb : NULL;
}

static void drain_all_events(libospf_engine_t *engine)
{
    libospf_event_t event;

    libospf_event_init(&event);
    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);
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

static void pop_interface_transition(libospf_engine_t *engine,
                                     libospf_if_id_t if_id,
                                     libospf_interface_state_t old_state,
                                     libospf_interface_state_t new_state)
{
    libospf_event_t event;
    libospf_err_t rc;

    libospf_event_init(&event);
    rc = libospf_engine_pop_event(engine, &event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, rc);
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(old_state, event.data.interface_state.old_state);
    TEST_ASSERT_EQ_INT(new_state, event.data.interface_state.new_state);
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

static void test_manual_advance_rejects_unknown_target(void)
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
                           (libospf_neighbor_state_t)(LIBOSPF_NEIGHBOR_FULL + 1)));

    libospf_engine_destroy(&engine);
}

static void test_manual_advance_rejects_state_regression(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    const uint32_t router_id = 0x01010101u;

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

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, router_id,
                           LIBOSPF_NEIGHBOR_INIT));

    libospf_engine_destroy(&engine);
}

static void test_manual_advance_to_down_creates_neighbor_without_event(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_event_t event;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id));
    assert_initial_interface_state_event(&engine, if_id);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_DOWN));
    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    libospf_event_destroy(&event);

    libospf_engine_destroy(&engine);
}

static void test_neighbor_liveness_down_transitions_full_neighbor_down(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    const uint32_t router_id = 0x01010101u;
    ospf_neighbor_t *neighbor;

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
    drain_all_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_neighbor_liveness(
                           &engine, if_id, router_id,
                           LIBOSPF_NEIGHBOR_LIVENESS_DOWN));
    neighbor = find_test_neighbor(&engine, if_id, router_id);
    TEST_ASSERT(neighbor != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_DOWN, neighbor->state);
    TEST_ASSERT(neighbor->dead_deadline_ms == UINT64_MAX);
    pop_neighbor_transition(&engine, if_id, router_id,
                            LIBOSPF_NEIGHBOR_FULL,
                            LIBOSPF_NEIGHBOR_DOWN);

    libospf_engine_destroy(&engine);
}

static void
test_neighbor_liveness_down_flushes_dr_network_lsa_on_full_drop(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    const uint32_t neighbor_id = 0x01010101u;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    const libospf_lsa_t *installed;
    libospf_event_t event;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, neighbor_id,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_all_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    iface = find_test_interface(&engine, if_id);
    TEST_ASSERT(iface != NULL);
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0),
                                    LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(12u, installed->body_len);
    TEST_ASSERT_EQ_INT(if_cfg.ipv4_mask, get_be32(installed->body));
    TEST_ASSERT_EQ_INT(cfg.router_id, get_be32(installed->body + 4));
    TEST_ASSERT_EQ_INT(neighbor_id, get_be32(installed->body + 8));
    TEST_ASSERT_EQ_INT(0x80000001u, installed->sequence);
    drain_all_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_neighbor_liveness(
                           &engine, if_id, neighbor_id,
                           LIBOSPF_NEIGHBOR_LIVENESS_DOWN));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0),
                                    LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);
    TEST_ASSERT_EQ_INT(0x80000002u, installed->sequence);

    pop_neighbor_transition(&engine, if_id, neighbor_id,
                            LIBOSPF_NEIGHBOR_FULL,
                            LIBOSPF_NEIGHBOR_DOWN);
    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NETWORK, event.data.lsa.lsa_type);
    libospf_event_destroy(&event);

    libospf_engine_destroy(&engine);
}

static void
test_neighbor_liveness_down_refreshes_v3_self_lsas_on_full_drop(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    const uint32_t neighbor_id = 0x01010101u;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *router_lsa;
    libospf_event_t event;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 100u;
    if_cfg.cost = 12u;
    if_cfg.rxmt_interval_ms = 5000u;
    set_link_local(&if_cfg.tx_src, 0x02);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, neighbor_id,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_all_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    router_lsa = libospf_lsdb_lookup_raw_type(
        test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA, 0x2001u, 0u,
        cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT_EQ_INT(0x80000001u, router_lsa->sequence);
    drain_all_events(&engine);

    impl->now_ms = 5000u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_neighbor_liveness(
                           &engine, if_id, neighbor_id,
                           LIBOSPF_NEIGHBOR_LIVENESS_DOWN));

    router_lsa = libospf_lsdb_lookup_raw_type(
        test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA, 0x2001u, 0u,
        cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT_EQ_INT(0x80000002u, router_lsa->sequence);

    pop_neighbor_transition(&engine, if_id, neighbor_id,
                            LIBOSPF_NEIGHBOR_FULL,
                            LIBOSPF_NEIGHBOR_DOWN);
    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(0x2001u, event.data.lsa.lsa_type);
    libospf_event_destroy(&event);

    libospf_engine_destroy(&engine);
}

static void test_neighbor_liveness_up_does_not_create_neighbor(void)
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

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_neighbor_liveness(
                           &engine, if_id, router_id,
                           LIBOSPF_NEIGHBOR_LIVENESS_UP));
    TEST_ASSERT(find_test_neighbor(&engine, if_id, router_id) == NULL);
    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    libospf_event_destroy(&event);

    libospf_engine_destroy(&engine);
}

static void test_manual_advance_rejects_null_engine(void)
{
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_test_neighbor_advance(
                           NULL, 0, 0x01010101u,
                           LIBOSPF_NEIGHBOR_INIT));
}

static void test_neighbor_internal_apis_validate_arguments_and_missing_entries(
    void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    ospf_engine_impl_t *impl;
    libospf_if_id_t if_id = 0;
    libospf_lsa_t lsa;
    libospf_addr_t dst = test_ipv4_addr(224, 0, 0, 5);
    int flag = 1;
    uint32_t sequence = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id));
    impl = engine.impl;
    init_test_lsa(&lsa, 0x01010101u, 0x01010101u, 1u, 0x80000001u,
                  0x1111u);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_dd_master(NULL, if_id, 0x01010101u,
                                               &flag));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_dd_master(impl, if_id, 0x01010101u,
                                               NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       ospf_neighbor_dd_master(impl, if_id, 0x01010101u,
                                               &flag));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_next_master_db_desc(NULL, if_id,
                                                        0x01010101u,
                                                        &sequence));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_next_master_db_desc(impl, if_id,
                                                        0x01010101u, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       ospf_neighbor_next_master_db_desc(impl, if_id,
                                                        0x01010101u,
                                                        &sequence));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_record_request(NULL, if_id, 0x01010101u,
                                                    LIBOSPF_LSA_ROUTER, 1u, 1u,
                                                    &flag));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_record_request(impl, if_id, 0x01010101u,
                                                    LIBOSPF_LSA_ROUTER, 1u, 1u,
                                                    NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       ospf_neighbor_record_request(impl, if_id, 0x01010101u,
                                                    LIBOSPF_LSA_ROUTER, 1u, 1u,
                                                    &flag));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_on_lsa_received(NULL, if_id, 0x01010101u,
                                                     &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_on_lsa_received(impl, if_id, 0x01010101u,
                                                     NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       ospf_neighbor_on_lsa_received(impl, if_id, 0x01010101u,
                                                     &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_record_retransmission(NULL, if_id,
                                                          0x01010101u, &lsa,
                                                          &dst, 1000u));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_record_retransmission(impl, if_id,
                                                          0x01010101u, NULL,
                                                          &dst, 1000u));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_record_retransmission(impl, if_id,
                                                          0x01010101u, &lsa,
                                                          NULL, 1000u));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       ospf_neighbor_record_retransmission(impl, if_id,
                                                          0x01010101u, &lsa,
                                                          &dst, 1000u));
    TEST_ASSERT(!ospf_neighbor_has_retransmission(NULL, if_id, 0x01010101u,
                                                  &lsa));
    TEST_ASSERT(!ospf_neighbor_has_retransmission(impl, if_id, 0x01010101u,
                                                  NULL));
    TEST_ASSERT(!ospf_neighbor_has_retransmission(impl, if_id, 0x01010101u,
                                                  &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_on_lsa_ack(NULL, if_id, 0x01010101u,
                                                &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_on_lsa_ack(impl, if_id, 0x01010101u,
                                                NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       ospf_neighbor_on_lsa_ack(impl, if_id, 0x01010101u,
                                                &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_remove_for_interface(NULL, if_id));

    libospf_engine_destroy(&engine);
}

static void test_neighbor_db_desc_master_and_slave_sequence_rules(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    ospf_engine_impl_t *impl;
    libospf_if_id_t if_id = 0;
    ospf_neighbor_t *neighbor;
    int was_exstart = 0;
    int accepted = 0;
    uint32_t sequence = 0;
    int is_master = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id));
    assert_initial_interface_state_event(&engine, if_id);
    impl = engine.impl;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_EXCHANGE));
    drain_all_events(&engine);
    neighbor = find_test_neighbor(&engine, if_id, 0x01010101u);
    TEST_ASSERT(neighbor != NULL);
    neighbor->dd_master = 1;
    neighbor->dd_sequence = 100u;
    neighbor->dd_flags = 0u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_dd_master(impl, if_id, 0x01010101u,
                                               &is_master));
    TEST_ASSERT(is_master);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_next_master_db_desc(impl, if_id,
                                                        0x01010101u,
                                                        &sequence));
    TEST_ASSERT_EQ_INT(101u, sequence);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_db_desc(impl, if_id, 0x01010101u,
                                                cfg.router_id, 0x02u, 0u,
                                                101u, &was_exstart,
                                                &accepted));
    TEST_ASSERT_EQ_INT(1, accepted);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_db_desc(impl, if_id, 0x01010101u,
                                                cfg.router_id, 0x02u, 0u,
                                                100u, &was_exstart,
                                                &accepted));
    TEST_ASSERT_EQ_INT(0, accepted);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_on_db_desc(impl, if_id, 0x01010101u,
                                                cfg.router_id, 0x02u, 0x05u,
                                                102u, &was_exstart,
                                                &accepted));

    neighbor->state = LIBOSPF_NEIGHBOR_EXCHANGE;
    neighbor->dd_master = 0;
    neighbor->dd_sequence = 7u;
    neighbor->dd_flags = 0u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_db_desc(impl, if_id, 0x01010101u,
                                                cfg.router_id, 0x02u, 0u, 7u,
                                                &was_exstart, &accepted));
    TEST_ASSERT_EQ_INT(0, accepted);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_on_db_desc(impl, if_id, 0x01010101u,
                                                cfg.router_id, 0x02u, 0x01u,
                                                8u, &was_exstart, &accepted));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_db_desc(impl, if_id, 0x01010101u,
                                                cfg.router_id, 0x02u, 0u, 8u,
                                                &was_exstart, &accepted));
    TEST_ASSERT_EQ_INT(1, accepted);

    neighbor->state = LIBOSPF_NEIGHBOR_EXSTART;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       ospf_neighbor_on_db_desc(impl, if_id, 0x03030303u,
                                                cfg.router_id, 0x02u, 0u, 1u,
                                                &was_exstart, &accepted));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_on_db_desc(impl, if_id, 0x01010101u,
                                                cfg.router_id, 0x02u, 0x04u,
                                                9u, &was_exstart, &accepted));

    libospf_engine_destroy(&engine);
}

static void test_neighbor_request_list_tracks_loading_until_all_lsas_arrive(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    ospf_engine_impl_t *impl;
    libospf_if_id_t if_id = 0;
    ospf_neighbor_t *neighbor;
    libospf_lsa_t first;
    libospf_lsa_t second;
    libospf_lsa_t unrelated;
    int added = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id));
    assert_initial_interface_state_event(&engine, if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_LOADING));
    drain_all_events(&engine);
    impl = engine.impl;
    neighbor = find_test_neighbor(&engine, if_id, 0x01010101u);
    TEST_ASSERT(neighbor != NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_record_request(impl, if_id, 0x01010101u,
                                                    LIBOSPF_LSA_ROUTER, 1u, 1u,
                                                    &added));
    TEST_ASSERT(added);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_record_request(impl, if_id, 0x01010101u,
                                                    LIBOSPF_LSA_NETWORK, 2u, 2u,
                                                    &added));
    TEST_ASSERT(added);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_record_request(impl, if_id, 0x01010101u,
                                                    LIBOSPF_LSA_NETWORK, 2u, 2u,
                                                    &added));
    TEST_ASSERT(!added);
    TEST_ASSERT_EQ_SIZE(2u, neighbor->request_count);
    TEST_ASSERT(neighbor->request_pending);

    init_test_lsa(&unrelated, 99u, 99u, 1u, 0x80000001u, 0x1111u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_lsa_received(impl, if_id, 0x01010101u,
                                                     &unrelated));
    TEST_ASSERT_EQ_SIZE(2u, neighbor->request_count);

    init_test_lsa(&first, 1u, 1u, 1u, 0x80000001u, 0x1111u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_lsa_received(impl, if_id, 0x01010101u,
                                                     &first));
    TEST_ASSERT_EQ_SIZE(1u, neighbor->request_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_LOADING, neighbor->state);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NETWORK, neighbor->request_raw_type);

    init_test_lsa(&second, 2u, 2u, 1u, 0x80000001u, 0x1111u);
    second.type = LIBOSPF_LSA_NETWORK;
    second.raw_type = LIBOSPF_LSA_NETWORK;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_lsa_received(impl, if_id, 0x01010101u,
                                                     &second));
    TEST_ASSERT_EQ_SIZE(0u, neighbor->request_count);
    TEST_ASSERT(!neighbor->request_pending);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_FULL, neighbor->state);
    pop_neighbor_transition(&engine, if_id, 0x01010101u,
                            LIBOSPF_NEIGHBOR_LOADING,
                            LIBOSPF_NEIGHBOR_FULL);

    libospf_engine_destroy(&engine);
}

static void test_neighbor_retransmission_list_matches_ack_instances(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    ospf_engine_impl_t *impl;
    libospf_if_id_t if_id = 0;
    ospf_neighbor_t *neighbor;
    libospf_lsa_t lsa;
    libospf_lsa_t stale;
    libospf_lsa_t maxage;
    libospf_addr_t dst = test_ipv4_addr(224, 0, 0, 5);

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id));
    assert_initial_interface_state_event(&engine, if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_all_events(&engine);
    impl = engine.impl;
    neighbor = find_test_neighbor(&engine, if_id, 0x01010101u);
    TEST_ASSERT(neighbor != NULL);

    init_test_lsa(&lsa, 1u, 1u, 100u, 0x80000001u, 0x1111u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_record_retransmission(
                           impl, if_id, 0x01010101u, &lsa, &dst, 1000u));
    TEST_ASSERT_EQ_SIZE(1u, neighbor->retrans_count);
    TEST_ASSERT(ospf_neighbor_has_retransmission(impl, if_id, 0x01010101u,
                                                 &lsa));

    stale = lsa;
    stale.age = 1101u;
    TEST_ASSERT(!ospf_neighbor_has_retransmission(impl, if_id, 0x01010101u,
                                                  &stale));
    maxage = lsa;
    maxage.age = 3600u;
    TEST_ASSERT(!ospf_neighbor_has_retransmission(impl, if_id, 0x01010101u,
                                                  &maxage));
    stale = lsa;
    stale.sequence = 0x80000002u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_lsa_ack(impl, if_id, 0x01010101u,
                                                &stale));
    TEST_ASSERT_EQ_SIZE(1u, neighbor->retrans_count);

    lsa.age = 200u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_record_retransmission(
                           impl, if_id, 0x01010101u, &lsa, &dst, 2000u));
    TEST_ASSERT_EQ_SIZE(1u, neighbor->retrans_count);
    TEST_ASSERT_EQ_INT(200u, neighbor->retransmissions[0].age);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_lsa_ack(impl, if_id, 0x01010101u,
                                                &lsa));
    TEST_ASSERT_EQ_SIZE(0u, neighbor->retrans_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_lsa_ack(impl, if_id, 0x01010101u,
                                                &lsa));

    libospf_engine_destroy(&engine);
}

static void test_neighbor_db_summary_append_covers_raw_type_fallback(void)
{
    ospf_neighbor_t neighbor;
    libospf_lsa_t lsa;

    memset(&neighbor, 0, sizeof(neighbor));
    init_test_lsa(&lsa, 1u, 2u, 1u, 0x80000001u, 0x1111u);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_db_summary_append(NULL, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_neighbor_db_summary_append(&neighbor, NULL));

    lsa.raw_type = 0u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_db_summary_append(&neighbor, &lsa));
    TEST_ASSERT_EQ_SIZE(1u, neighbor.db_summary_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER,
                       neighbor.db_summary[0].raw_type);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_db_summary_append(&neighbor, &lsa));
    TEST_ASSERT_EQ_SIZE(2u, neighbor.db_summary_count);

    libospf_free(neighbor.db_summary);
}

static void test_neighbor_request_and_retransmission_replace_existing_entries(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    ospf_engine_impl_t *impl;
    libospf_if_id_t if_id = 0;
    ospf_neighbor_t *neighbor;
    libospf_lsa_t request_lsa;
    libospf_lsa_t retrans_lsa;
    libospf_addr_t dst = test_ipv4_addr(224, 0, 0, 5);
    int added = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id));
    assert_initial_interface_state_event(&engine, if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_LOADING));
    drain_all_events(&engine);
    impl = engine.impl;
    neighbor = find_test_neighbor(&engine, if_id, 0x01010101u);
    TEST_ASSERT(neighbor != NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_record_request(impl, if_id, 0x01010101u,
                                                    LIBOSPF_LSA_ROUTER,
                                                    1u, 1u, &added));
    TEST_ASSERT(added);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_record_request(impl, if_id, 0x01010101u,
                                                    LIBOSPF_LSA_ROUTER,
                                                    1u, 1u, &added));
    TEST_ASSERT(!added);
    TEST_ASSERT_EQ_SIZE(1u, neighbor->request_count);

    init_test_lsa(&request_lsa, 1u, 1u, 1u, 0x80000001u, 0x1111u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_lsa_received(impl, if_id,
                                                     0x01010101u,
                                                     &request_lsa));
    TEST_ASSERT_EQ_SIZE(0u, neighbor->request_count);
    TEST_ASSERT(!neighbor->request_pending);

    init_test_lsa(&retrans_lsa, 2u, 2u, 1u, 0x80000001u, 0x2222u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_record_retransmission(
                           impl, if_id, 0x01010101u, &retrans_lsa, &dst,
                           1000u));
    TEST_ASSERT_EQ_SIZE(1u, neighbor->retrans_count);
    retrans_lsa.age = 2u;
    retrans_lsa.sequence = 0x80000002u;
    retrans_lsa.checksum = 0x3333u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_record_retransmission(
                           impl, if_id, 0x01010101u, &retrans_lsa, &dst,
                           2000u));
    TEST_ASSERT_EQ_SIZE(1u, neighbor->retrans_count);
    TEST_ASSERT_EQ_INT(2u, neighbor->retransmissions[0].age);
    TEST_ASSERT_EQ_INT(0x80000002u, neighbor->retransmissions[0].sequence);

    libospf_engine_destroy(&engine);
}

static void test_neighbor_deadline_and_restart_exchange_edge_cases(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    ospf_neighbor_t *neighbor;
    ospf_interface_t *iface;
    int started = 1;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id));
    assert_initial_interface_state_event(&engine, if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_all_events(&engine);
    neighbor = find_test_neighbor(&engine, if_id, 0x01010101u);
    iface = find_test_interface(&engine, if_id);
    TEST_ASSERT(neighbor != NULL);
    TEST_ASSERT(iface != NULL);

    neighbor->dead_deadline_ms = UINT64_MAX;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_deadline(engine.impl, neighbor,
                                                 UINT64_MAX - 1u));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_FULL, neighbor->state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_deadline(engine.impl, neighbor,
                                                 UINT64_MAX));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_DOWN, neighbor->state);
    TEST_ASSERT(neighbor->dead_deadline_ms == UINT64_MAX);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_restart_exchange(engine.impl, if_id,
                                                     0x01010101u));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_recalculate_adjacency(
                           engine.impl, iface, neighbor, 77u, &started));
    TEST_ASSERT_EQ_INT(0, started);

    libospf_engine_destroy(&engine);
}

static void test_neighbor_hello_saturates_deadline_and_records_ipv4_source(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    ospf_neighbor_t *neighbor;
    libospf_packet_t pkt;
    libospf_rx_meta_t meta;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id));
    drain_all_events(&engine);

    impl = engine.impl;
    iface = find_test_interface(&engine, if_id);
    TEST_ASSERT(iface != NULL);
    impl->now_ms = UINT64_MAX - 10u;
    iface->config.dead_interval_ms = 20u;

    memset(&pkt, 0, sizeof(pkt));
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = 0x01010101u;
    pkt.body.hello.priority = 1u;
    pkt.body.hello.interface_id = 7u;
    memset(&meta, 0, sizeof(meta));
    meta.src = test_ipv4_addr(192, 0, 2, 9);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_on_hello(impl, iface, &meta, &pkt));
    neighbor = find_test_neighbor(&engine, if_id, 0x01010101u);
    TEST_ASSERT(neighbor != NULL);
    TEST_ASSERT(neighbor->dead_deadline_ms == UINT64_MAX);
    TEST_ASSERT_EQ_INT(0xc0000209u, neighbor->ipv4_addr);
    pop_neighbor_transition(&engine, if_id, 0x01010101u,
                            LIBOSPF_NEIGHBOR_DOWN,
                            LIBOSPF_NEIGHBOR_INIT);

    libospf_engine_destroy(&engine);
}

static void test_neighbor_remove_for_interface_downs_only_matching_neighbors(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id_a = 0;
    libospf_if_id_t if_id_b = 0;
    ospf_engine_impl_t *impl;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id_a));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_test_interface(&engine, &if_id_b));
    drain_all_events(&engine);
    impl = engine.impl;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id_a, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id_a, 0x03030303u,
                           LIBOSPF_NEIGHBOR_DOWN));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id_b, 0x04040404u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_all_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_remove_for_interface(impl, if_id_a));
    TEST_ASSERT(find_test_neighbor(&engine, if_id_a, 0x01010101u) == NULL);
    TEST_ASSERT(find_test_neighbor(&engine, if_id_a, 0x03030303u) == NULL);
    TEST_ASSERT(find_test_neighbor(&engine, if_id_b, 0x04040404u) != NULL);
    pop_neighbor_transition(&engine, if_id_a, 0x01010101u,
                            LIBOSPF_NEIGHBOR_FULL, LIBOSPF_NEIGHBOR_DOWN);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_remove_for_interface(impl, 999u));

    libospf_engine_destroy(&engine);
}

static void test_neighbor_adjacency_nbma_wait_timer_recalculates_dr_adjacencies(
    void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    ospf_interface_t *iface;
    ospf_neighbor_t *neighbor;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_nbma_interface(&engine, &if_id));
    drain_all_events(&engine);
    iface = find_test_interface(&engine, if_id);
    TEST_ASSERT(iface != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_WAITING, iface->state);
    TEST_ASSERT_EQ_INT(40000u, iface->waiting_deadline_ms);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_TWO_WAY));
    drain_all_events(&engine);
    neighbor = find_test_neighbor(&engine, if_id, 0x01010101u);
    TEST_ASSERT(neighbor != NULL);
    neighbor->priority = 1u;
    neighbor->designated_router = 0x01010101u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 39999u));
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_WAITING, iface->state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_TWO_WAY, neighbor->state);
    drain_all_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000u));
    TEST_ASSERT(iface->state != LIBOSPF_INTERFACE_WAITING);
    TEST_ASSERT_EQ_INT(0x01010101u, iface->designated_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, neighbor->state);
    pop_interface_transition(&engine, if_id, LIBOSPF_INTERFACE_WAITING,
                             iface->state);
    pop_neighbor_transition(&engine, if_id, 0x01010101u,
                            LIBOSPF_NEIGHBOR_TWO_WAY,
                            LIBOSPF_NEIGHBOR_EXSTART);

    libospf_engine_destroy(&engine);
}

static void test_backup_seen_noops_after_waiting_state(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_broadcast_interface(&engine, &if_id));
    drain_all_events(&engine);
    impl = engine.impl;
    iface = find_test_interface(&engine, if_id);
    TEST_ASSERT(iface != NULL);
    iface->state = LIBOSPF_INTERFACE_DROTHER;
    iface->designated_router = 0x01010101u;
    iface->backup_designated_router = 0x03030303u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_interface_on_backup_seen(impl, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_interface_on_backup_seen(impl, iface));
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_DROTHER, iface->state);
    TEST_ASSERT_EQ_INT(0x01010101u, iface->designated_router);
    TEST_ASSERT_EQ_INT(0x03030303u, iface->backup_designated_router);

    libospf_engine_destroy(&engine);
}

static void test_neighbor_adjacency_broadcast_dr_bdr_rules(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    ospf_neighbor_t *neighbor;
    int started = 1;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_broadcast_interface(&engine, &if_id));
    drain_all_events(&engine);
    impl = engine.impl;
    iface = find_test_interface(&engine, if_id);
    TEST_ASSERT(iface != NULL);
    iface->state = LIBOSPF_INTERFACE_DROTHER;
    iface->designated_router = 0x01010101u;
    iface->backup_designated_router = 0x03030303u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_TWO_WAY));
    drain_all_events(&engine);
    neighbor = find_test_neighbor(&engine, if_id, 0x01010101u);
    TEST_ASSERT(neighbor != NULL);
    neighbor->priority = 1u;
    neighbor->designated_router = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_maybe_start_adjacency(
                           impl, iface, 0x01010101u, 77u, &started));
    TEST_ASSERT(started);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, neighbor->state);
    drain_all_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_TWO_WAY));
    neighbor = find_test_neighbor(&engine, if_id, 0x03030303u);
    TEST_ASSERT(neighbor != NULL);
    neighbor->priority = 0u;
    neighbor->backup_designated_router = 0x03030303u;
    started = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_maybe_start_adjacency(
                           impl, iface, 0x03030303u, 88u, &started));
    TEST_ASSERT(!started);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_TWO_WAY, neighbor->state);

    libospf_engine_destroy(&engine);
}

static void test_neighbor_adjacency_recalculation_drops_non_dr_adjacency(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    ospf_neighbor_t *neighbor;
    int started = 1;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, add_broadcast_interface(&engine, &if_id));
    drain_all_events(&engine);
    impl = engine.impl;
    iface = find_test_interface(&engine, if_id);
    TEST_ASSERT(iface != NULL);
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_EXSTART));
    drain_all_events(&engine);
    neighbor = find_test_neighbor(&engine, if_id, 0x01010101u);
    TEST_ASSERT(neighbor != NULL);
    neighbor->priority = 1u;
    neighbor->request_pending = 1;
    neighbor->request_count = 1u;
    neighbor->retrans_count = 1u;
    neighbor->dd_master = 1;
    neighbor->dd_options = 0x02u;
    neighbor->dd_flags = 0x07u;
    neighbor->dd_sequence = 44u;

    iface->state = LIBOSPF_INTERFACE_DROTHER;
    iface->designated_router = 0x03030303u;
    iface->backup_designated_router = 0x04040404u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_neighbor_recalculate_adjacency(
                           impl, iface, neighbor, 99u, &started));
    TEST_ASSERT(!started);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_TWO_WAY, neighbor->state);
    TEST_ASSERT(!neighbor->request_pending);
    TEST_ASSERT_EQ_SIZE(0u, neighbor->request_count);
    TEST_ASSERT_EQ_SIZE(0u, neighbor->retrans_count);
    TEST_ASSERT_EQ_INT(0, neighbor->dd_master);
    TEST_ASSERT_EQ_INT(0u, neighbor->dd_options);
    TEST_ASSERT_EQ_INT(0u, neighbor->dd_flags);
    TEST_ASSERT_EQ_INT(0u, neighbor->dd_sequence);
    pop_neighbor_transition(&engine, if_id, 0x01010101u,
                            LIBOSPF_NEIGHBOR_EXSTART,
                            LIBOSPF_NEIGHBOR_TWO_WAY);

    libospf_engine_destroy(&engine);
}

static void test_neighbor_static_branch_helper(void)
{
    TEST_ASSERT(ospf_neighbor_test_static_branch_coverage() > 0u);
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
        {"manual advance rejects unknown target",
         test_manual_advance_rejects_unknown_target},
        {"manual advance rejects state regression",
         test_manual_advance_rejects_state_regression},
        {"manual advance to down creates neighbor without event",
         test_manual_advance_to_down_creates_neighbor_without_event},
        {"neighbor liveness down transitions Full neighbor Down",
         test_neighbor_liveness_down_transitions_full_neighbor_down},
        {"neighbor liveness down flushes DR Network-LSA on Full drop",
         test_neighbor_liveness_down_flushes_dr_network_lsa_on_full_drop},
        {"neighbor liveness down refreshes v3 self LSAs on Full drop",
         test_neighbor_liveness_down_refreshes_v3_self_lsas_on_full_drop},
        {"neighbor liveness up does not create neighbor",
         test_neighbor_liveness_up_does_not_create_neighbor},
        {"manual advance rejects null engine",
         test_manual_advance_rejects_null_engine},
        {"neighbor internal APIs validate arguments and missing entries",
         test_neighbor_internal_apis_validate_arguments_and_missing_entries},
        {"neighbor DBDesc master and slave sequence rules",
         test_neighbor_db_desc_master_and_slave_sequence_rules},
        {"neighbor request list tracks Loading until all LSAs arrive",
         test_neighbor_request_list_tracks_loading_until_all_lsas_arrive},
        {"neighbor retransmission list matches Ack instances",
         test_neighbor_retransmission_list_matches_ack_instances},
        {"neighbor DB summary append covers raw type fallback",
         test_neighbor_db_summary_append_covers_raw_type_fallback},
        {"neighbor request and retransmission replace existing entries",
         test_neighbor_request_and_retransmission_replace_existing_entries},
        {"neighbor deadline and restart exchange edge cases",
         test_neighbor_deadline_and_restart_exchange_edge_cases},
        {"neighbor Hello saturates deadline and records IPv4 source",
         test_neighbor_hello_saturates_deadline_and_records_ipv4_source},
        {"neighbor remove for interface downs only matching neighbors",
         test_neighbor_remove_for_interface_downs_only_matching_neighbors},
        {"NBMA wait timer recalculates DR adjacencies",
         test_neighbor_adjacency_nbma_wait_timer_recalculates_dr_adjacencies},
        {"BackupSeen noops after Waiting state",
         test_backup_seen_noops_after_waiting_state},
        {"neighbor adjacency follows broadcast DR BDR rules",
         test_neighbor_adjacency_broadcast_dr_bdr_rules},
        {"neighbor adjacency recalculation drops non-DR adjacency",
         test_neighbor_adjacency_recalculation_drops_non_dr_adjacency},
        {"neighbor static branch helper", test_neighbor_static_branch_helper},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
