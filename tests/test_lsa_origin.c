#include "test_main.h"
#include "internal.h"
#include "fixtures/alloc_tracker.h"
#include "fixtures/ospf_packets.h"

#include <string.h>

#define OSPF_V2_OPTION_NP 0x08u

static void put_be24(uint8_t *buf, uint32_t value)
{
    buf[0] = (uint8_t)(value >> 16);
    buf[1] = (uint8_t)(value >> 8);
    buf[2] = (uint8_t)value;
}

static void put_be16(uint8_t *buf, uint16_t value)
{
    buf[0] = (uint8_t)(value >> 8);
    buf[1] = (uint8_t)value;
}

static void put_be32(uint8_t *buf, uint32_t value)
{
    buf[0] = (uint8_t)(value >> 24);
    buf[1] = (uint8_t)(value >> 16);
    buf[2] = (uint8_t)(value >> 8);
    buf[3] = (uint8_t)value;
}

static uint32_t get_be32(const uint8_t *buf)
{
    return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8) | buf[3];
}

static uint16_t get_be16(const uint8_t *buf)
{
    return (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
}

static void drain_events(libospf_engine_t *engine)
{
    libospf_event_t event;

    libospf_event_init(&event);
    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);
}

static void drain_outgoing(libospf_engine_t *engine)
{
    libospf_outgoing_t out;

    while (libospf_engine_pop_outgoing(engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
}

static libospf_lsdb_t *test_area_lsdb(ospf_engine_impl_t *impl,
                                      uint32_t area_id)
{
    ospf_area_t *area = ospf_area_find(impl, area_id);

    return area != NULL ? &area->lsdb : NULL;
}

static void init_meta(libospf_rx_meta_t *meta)
{
    memset(meta, 0, sizeof(*meta));
    meta->src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta->src.bytes.ipv4[0] = 192;
    meta->src.bytes.ipv4[1] = 0;
    meta->src.bytes.ipv4[2] = 2;
    meta->src.bytes.ipv4[3] = 1;
    meta->ttl = 1;
}

static void build_nssa_lsa(libospf_lsa_t *lsa, uint32_t prefix,
                           uint32_t adv_router, uint32_t mask,
                           uint32_t metric, int type2, uint8_t *body,
                           size_t body_len)
{
    TEST_ASSERT(body_len >= 16u);

    libospf_lsa_init(lsa);
    memset(body, 0, body_len);
    put_be32(body, mask);
    body[4] = type2 ? 0x80u : 0u;
    put_be24(body + 5, metric);

    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_NSSA;
    lsa->raw_type = LIBOSPF_LSA_NSSA;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->options = OSPF_V2_OPTION_NP;
    lsa->id = prefix;
    lsa->adv_router = adv_router;
    lsa->sequence = 0x80000001u;
    lsa->length = (uint16_t)(20u + body_len);
    lsa->body = body;
    lsa->body_len = body_len;
}

static void build_hello_from_router(uint32_t router_id, uint32_t neighbor_id,
                                    uint8_t *buf, size_t buf_len,
                                    size_t *written)
{
    libospf_packet_t pkt;
    uint32_t *neighbors;
    size_t consumed = 0;

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_packet_parse(&pkt, LIBOSPF_VERSION_2,
                             fixture_ospfv2_hello_noauth,
                             sizeof(fixture_ospfv2_hello_noauth), &consumed));
    neighbors = libospf_malloc(sizeof(*neighbors));
    TEST_ASSERT(neighbors != NULL);
    neighbors[0] = neighbor_id;
    pkt.header.router_id = router_id;
    pkt.body.hello.neighbor_count = 1;
    pkt.body.hello.neighbors = neighbors;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    libospf_packet_destroy(&pkt);
}

static void test_v2_router_lsa_p2p_body_has_peer_and_stub_links(void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_router_lsa(0x02020202u, 0x01010101u,
                                        0x0a000002u, 0x0a000000u,
                                        0xfffffffcu, 10, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_2, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, lsa.type);
    TEST_ASSERT_EQ_INT(0x02020202u, lsa.id);
    TEST_ASSERT_EQ_INT(0x02020202u, lsa.adv_router);
    TEST_ASSERT_EQ_INT(28u, lsa.body_len);
    TEST_ASSERT_EQ_INT(0, lsa.body[0]);
    TEST_ASSERT_EQ_INT(2, lsa.body[3]);
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(lsa.body + 4));
    TEST_ASSERT_EQ_INT(0x0a000002u, get_be32(lsa.body + 8));
    TEST_ASSERT_EQ_INT(1, lsa.body[12]);
    TEST_ASSERT_EQ_INT(10, (int)((lsa.body[14] << 8) | lsa.body[15]));
    TEST_ASSERT_EQ_INT(0x0a000000u, get_be32(lsa.body + 16));
    TEST_ASSERT_EQ_INT(0xfffffffcu, get_be32(lsa.body + 20));
    TEST_ASSERT_EQ_INT(3, lsa.body[24]);
    TEST_ASSERT_EQ_INT(10, (int)((lsa.body[26] << 8) | lsa.body[27]));

    libospf_lsa_destroy(&lsa);
}

static void test_v2_network_lsa_body_has_mask_and_attached_routers(void)
{
    const uint32_t routers[] = {0x02020202u, 0x01010101u, 0x03030303u};
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_network_lsa(0x02020202u, 0x0a000002u,
                                         0xffffff00u, routers, 3, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_2, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NETWORK, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, lsa.scope);
    TEST_ASSERT_EQ_INT(0x0a000002u, lsa.id);
    TEST_ASSERT_EQ_INT(0x02020202u, lsa.adv_router);
    TEST_ASSERT_EQ_INT(16u, lsa.body_len);
    TEST_ASSERT_EQ_INT(36u, lsa.length);
    TEST_ASSERT_EQ_INT(0xffffff00u, get_be32(lsa.body));
    TEST_ASSERT_EQ_INT(0x02020202u, get_be32(lsa.body + 4));
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(lsa.body + 8));
    TEST_ASSERT_EQ_INT(0x03030303u, get_be32(lsa.body + 12));

    libospf_lsa_destroy(&lsa);
}

static void test_v2_network_lsa_rejects_null_attached_router_array_with_count(
    void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v2_network_lsa(0x02020202u, 0x0a000002u,
                                         0xffffff00u, NULL, 1u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_destroy(&lsa);
}

static void test_v2_network_lsa_rejects_oversized_attached_router_list(void)
{
    static uint32_t routers[16380];
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v2_network_lsa(
            0x02020202u, 0x0a000002u, 0xffffff00u, routers,
            sizeof(routers) / sizeof(routers[0]), &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_destroy(&lsa);
}

static void test_v2_summary_lsa_body_has_mask_and_24bit_metric(void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_summary_lsa(0x02020202u, 0xac100000u,
                                         0xffff0000u, 0x00123456u, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_2, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SUMMARY, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, lsa.scope);
    TEST_ASSERT_EQ_INT(0xac100000u, lsa.id);
    TEST_ASSERT_EQ_INT(0x02020202u, lsa.adv_router);
    TEST_ASSERT_EQ_INT(8u, lsa.body_len);
    TEST_ASSERT_EQ_INT(28u, lsa.length);
    TEST_ASSERT_EQ_INT(0xffff0000u, get_be32(lsa.body));
    TEST_ASSERT_EQ_INT(0, lsa.body[4]);
    TEST_ASSERT_EQ_INT(0x12, lsa.body[5]);
    TEST_ASSERT_EQ_INT(0x34, lsa.body[6]);
    TEST_ASSERT_EQ_INT(0x56, lsa.body[7]);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SUMMARY, lsa.raw_type);
    TEST_ASSERT(lsa.checksum != 0);

    libospf_lsa_destroy(&lsa);
}

static void test_v2_summary_lsa_rejects_metric_above_24_bits(void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v2_summary_lsa(0x02020202u, 0xac100000u,
                                         0xffff0000u, 0x01000000u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_destroy(&lsa);
}

static void test_lsa_origin_static_branch_coverage_helper(void)
{
    TEST_ASSERT(ospf_origin_test_static_branch_coverage() > 0u);
}

static void test_v2_origin_builders_reject_invalid_arguments(void)
{
    libospf_lsa_t lsa;
    const uint32_t routers[] = {0x02020202u};

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v2_router_lsa(0x02020202u, 0x01010101u,
                                        0x0a000002u, 0x0a000000u,
                                        0xfffffffcu, 10u, NULL));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v2_network_lsa(0x02020202u, 0x0a000002u,
                                         0xffffff00u, routers, 1u, NULL));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v2_summary_lsa(0x02020202u, 0xac100000u,
                                         0xffff0000u, 1u, NULL));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_destroy(&lsa);
}

static void test_v2_network_lsa_allows_empty_attached_router_list(void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_network_lsa(0x02020202u, 0x0a000002u,
                                         0xffffff00u, NULL, 0u, &lsa));
    TEST_ASSERT_EQ_INT(4u, lsa.body_len);
    TEST_ASSERT_EQ_INT(24u, lsa.length);
    TEST_ASSERT_EQ_INT(0xffffff00u, get_be32(lsa.body));

    libospf_lsa_destroy(&lsa);
}

static void test_v2_summary_lsa_accepts_max_24bit_metric(void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_summary_lsa(0x02020202u, 0xac100000u,
                                         0xffff0000u, 0x00ffffffu, &lsa));
    TEST_ASSERT_EQ_INT(0xff, lsa.body[5]);
    TEST_ASSERT_EQ_INT(0xff, lsa.body[6]);
    TEST_ASSERT_EQ_INT(0xff, lsa.body[7]);

    libospf_lsa_destroy(&lsa);
}

static void test_self_lsa_tracking_boundaries(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    libospf_lsa_t router_lsa;
    libospf_lsa_t network_lsa;
    libospf_lsa_t summary_lsa;
    libospf_lsa_t v3_link_lsa;
    uint8_t link_body[24];
    const uint32_t attached[] = {0x02020202u};

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 1u;
    if_cfg.hello_interval_ms = 10000u;
    if_cfg.dead_interval_ms = 40000u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_track_self_lsa(NULL, iface, &router_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_track_self_lsa(impl, NULL, &router_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_track_self_lsa(impl, iface, NULL));
    TEST_ASSERT(ospf_origin_find_self_lsa(NULL, LIBOSPF_LSA_SCOPE_AREA, 0u,
                                          0u, LIBOSPF_LSA_ROUTER,
                                          cfg.router_id,
                                          cfg.router_id) == NULL);

    libospf_lsa_init(&router_lsa);
    libospf_lsa_init(&network_lsa);
    libospf_lsa_init(&summary_lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_router_lsa(cfg.router_id, 0x01010101u,
                                        0x0a000002u, 0x0a000000u,
                                        0xfffffffcu, 10u, &router_lsa));

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_network_lsa(cfg.router_id, 0x0a000002u,
                                         0xffffff00u, attached, 1u,
                                         &network_lsa));

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_summary_lsa(cfg.router_id, 0xac100000u,
                                         0xffff0000u, 1u, &summary_lsa));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_track_self_lsa(impl, iface,
                                                  &summary_lsa));
    TEST_ASSERT_EQ_SIZE(0u, impl->self_lsa_count);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_track_self_lsa(impl, iface,
                                                  &router_lsa));
    TEST_ASSERT_EQ_SIZE(1u, impl->self_lsa_count);
    TEST_ASSERT(ospf_origin_find_self_lsa(impl, LIBOSPF_LSA_SCOPE_AREA,
                                          iface->config.area_id, 0u,
                                          LIBOSPF_LSA_ROUTER, cfg.router_id,
                                          cfg.router_id) != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_track_self_lsa(impl, iface,
                                                  &router_lsa));
    TEST_ASSERT_EQ_SIZE(1u, impl->self_lsa_count);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_track_self_lsa(impl, iface,
                                                  &network_lsa));
    TEST_ASSERT_EQ_SIZE(2u, impl->self_lsa_count);
    ospf_origin_remove_self_lsa(impl, LIBOSPF_LSA_SCOPE_AREA,
                                iface->config.area_id, iface->id,
                                LIBOSPF_LSA_NETWORK, network_lsa.id,
                                cfg.router_id);
    TEST_ASSERT_EQ_SIZE(1u, impl->self_lsa_count);

    network_lsa.age = 3600u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_track_self_lsa(impl, iface,
                                                  &network_lsa));
    TEST_ASSERT_EQ_SIZE(1u, impl->self_lsa_count);

    libospf_lsa_init(&v3_link_lsa);
    memset(link_body, 0, sizeof(link_body));
    v3_link_lsa.version = LIBOSPF_VERSION_3;
    v3_link_lsa.type = LIBOSPF_LSA_V3_LINK;
    v3_link_lsa.raw_type = 0x0008u;
    v3_link_lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    v3_link_lsa.id = iface->id;
    v3_link_lsa.adv_router = cfg.router_id;
    v3_link_lsa.length = 20u + sizeof(link_body);
    v3_link_lsa.body = link_body;
    v3_link_lsa.body_len = sizeof(link_body);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_track_self_lsa(impl, iface,
                                                  &v3_link_lsa));
    TEST_ASSERT_EQ_SIZE(2u, impl->self_lsa_count);
    ospf_origin_remove_self_lsa(impl, LIBOSPF_LSA_SCOPE_AREA, 999u, 0u,
                                LIBOSPF_LSA_ROUTER, cfg.router_id,
                                cfg.router_id);
    TEST_ASSERT_EQ_SIZE(2u, impl->self_lsa_count);
    ospf_origin_remove_self_lsa(NULL, LIBOSPF_LSA_SCOPE_AREA, 0u, 0u,
                                LIBOSPF_LSA_ROUTER, cfg.router_id,
                                cfg.router_id);

    libospf_lsa_destroy(&summary_lsa);
    libospf_lsa_destroy(&network_lsa);
    libospf_lsa_destroy(&router_lsa);
    libospf_engine_destroy(&engine);
}

static void test_v2_origin_builders_report_allocation_failure(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_lsa_t lsa;
    const uint32_t routers[] = {0x02020202u};

    alloc_tracker_reset(&tracker);
    tracker.fail_after = 1;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_NOMEM,
        ospf_origin_build_v2_router_lsa(0x02020202u, 0x01010101u,
                                        0x0a000002u, 0x0a000000u,
                                        0xfffffffcu, 10, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_NOMEM,
        ospf_origin_build_v2_network_lsa(0x02020202u, 0x0a000002u,
                                         0xffffff00u, routers, 1u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_NOMEM,
        ospf_origin_build_v2_summary_lsa(0x02020202u, 0xac100000u,
                                         0xffff0000u, 1u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_allocator_reset();
}

static void test_refresh_installs_and_floods_v2_summary_lsa_to_target_area(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t area0_if_id = 0;
    libospf_if_id_t area1_if_id = 0;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_add_interface(
                                         &engine, &if_cfg, &area0_if_id));

    if_cfg.area_id = 1;
    if_cfg.ipv4_addr = 0x0a000006u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_add_interface(
                                         &engine, &if_cfg, &area1_if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, area1_if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_v2_summary_lsa(
                           impl, &impl->interfaces[1], 0xac100000u,
                           0xffff0000u, 20u));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 1), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_SUMMARY, 0xac100000u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(8u, installed->body_len);
    TEST_ASSERT_EQ_INT(0xffff0000u, get_be32(installed->body));
    TEST_ASSERT_EQ_INT(20, installed->body[7]);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_INSTALLED, event.type);
    TEST_ASSERT_EQ_INT(area1_if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SUMMARY, event.data.lsa.lsa_type);
    TEST_ASSERT_EQ_INT(0xac100000u, event.data.lsa.lsa_id);
    libospf_event_destroy(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(area1_if_id, out.if_id);
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(1u, packet.header.area_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SUMMARY,
                       packet.body.ls_update.lsas[0].type);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_originate_area_default_installs_and_floods_summary(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_STUB));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 1u;
    if_cfg.ipv4_addr = 0x0a000006u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_area_default(&engine, 1u, 20u));

    impl = (ospf_engine_impl_t *)engine.impl;
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 1u),
                                    LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_SUMMARY, 0u, 0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(8u, installed->body_len);
    TEST_ASSERT_EQ_INT(0u, get_be32(installed->body));
    TEST_ASSERT_EQ_INT(20, installed->body[7]);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_INSTALLED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SUMMARY, event.data.lsa.lsa_type);
    TEST_ASSERT_EQ_INT(0u, event.data.lsa.lsa_id);
    libospf_event_destroy(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(1u, packet.header.area_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SUMMARY,
                       packet.body.ls_update.lsas[0].type);
    TEST_ASSERT_EQ_INT(0u, packet.body.ls_update.lsas[0].id);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_originate_area_default_installs_type7_for_nssa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;
    const libospf_lsa_t *summary;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NSSA));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 1u;
    if_cfg.ipv4_addr = 0x0a000006u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_area_default(&engine, 1u, 20u));

    impl = (ospf_engine_impl_t *)engine.impl;
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 1u),
                                    LIBOSPF_LSA_SCOPE_AREA, LIBOSPF_LSA_NSSA,
                                    0u, 0x02020202u);
    summary = libospf_lsdb_lookup(test_area_lsdb(impl, 1u),
                                  LIBOSPF_LSA_SCOPE_AREA, LIBOSPF_LSA_SUMMARY,
                                  0u, 0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT(summary == NULL);
    TEST_ASSERT_EQ_INT(16u, installed->body_len);
    TEST_ASSERT_EQ_INT(OSPF_V2_OPTION_NP, installed->options);
    TEST_ASSERT_EQ_INT(0u, get_be32(installed->body));
    TEST_ASSERT_EQ_INT(0u, installed->body[4]);
    TEST_ASSERT_EQ_INT(20u, ((uint32_t)installed->body[5] << 16) |
                            ((uint32_t)installed->body[6] << 8) |
                            installed->body[7]);
    TEST_ASSERT_EQ_INT(0u, get_be32(installed->body + 8));
    TEST_ASSERT_EQ_INT(0u, get_be32(installed->body + 12));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(1u, packet.header.area_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NSSA,
                       packet.body.ls_update.lsas[0].type);
    TEST_ASSERT_EQ_INT(0u, packet.body.ls_update.lsas[0].id);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void build_test_router_lsa(libospf_lsa_t *lsa, uint32_t router_id,
                                  uint8_t *body, size_t body_len)
{
    libospf_lsa_init(lsa);
    memset(body, 0, body_len);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->raw_type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->id = router_id;
    lsa->adv_router = router_id;
    lsa->sequence = 0x80000001u;
    lsa->length = (uint16_t)(20u + body_len);
    lsa->body = body;
    lsa->body_len = body_len;
}

static void setup_two_area_abr_with_area1_stub_route(libospf_engine_t *engine)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    libospf_lsa_t local_lsa;
    libospf_lsa_t remote_lsa;
    uint8_t local_body[40];
    uint8_t remote_body[28];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(engine, 1u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(engine, 2u,
                                               LIBOSPF_AREA_NORMAL));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0u;
    if_cfg.ipv4_addr = 0x0a000001u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(engine, &if_cfg, &if_id));
    if_cfg.area_id = 1u;
    if_cfg.ipv4_addr = 0x0a000101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(engine, &if_cfg, &if_id));
    if_cfg.area_id = 2u;
    if_cfg.ipv4_addr = 0x0a000201u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(engine, &if_cfg, &if_id));

    build_test_router_lsa(&local_lsa, 0x01010101u, local_body,
                          sizeof(local_body));
    put_be16(local_body + 2, 3u);
    put_be32(local_body + 4, 0x02020202u);
    put_be32(local_body + 8, 0x0a000102u);
    local_body[12] = 1u;
    put_be16(local_body + 14, 10u);
    put_be32(local_body + 16, 0x0a000100u);
    put_be32(local_body + 20, 0xffffff00u);
    local_body[24] = 3u;
    put_be32(local_body + 28, 0x0a010000u);
    put_be32(local_body + 32, 0xffffff00u);
    local_body[36] = 3u;
    put_be16(local_body + 38, 10u);

    build_test_router_lsa(&remote_lsa, 0x02020202u, remote_body,
                          sizeof(remote_body));
    put_be16(remote_body + 2, 2u);
    put_be32(remote_body + 4, 0x01010101u);
    put_be32(remote_body + 8, 0x0a000101u);
    remote_body[12] = 1u;
    put_be16(remote_body + 14, 10u);
    put_be32(remote_body + 16, 0x0a010000u);
    put_be32(remote_body + 20, 0xffffff00u);
    remote_body[24] = 3u;
    put_be16(remote_body + 26, 10u);

    impl = (ospf_engine_impl_t *)engine->impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(test_area_lsdb(impl, 1u),
                                            &local_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(test_area_lsdb(impl, 1u),
                                            &remote_lsa));
}

static void test_abr_originates_summary_lsa_to_other_area(void)
{
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *found;

    setup_two_area_abr_with_area1_stub_route(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_refresh_abr_summaries(&engine));

    impl = (ospf_engine_impl_t *)engine.impl;
    found = libospf_lsdb_lookup(test_area_lsdb(impl, 0u),
                                LIBOSPF_LSA_SCOPE_AREA, LIBOSPF_LSA_SUMMARY,
                                0x0a010000u, 0x01010101u);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(0xffffff00u, get_be32(found->body));
    TEST_ASSERT_EQ_INT(10, ((int)found->body[5] << 16) |
                           ((int)found->body[6] << 8) | found->body[7]);
    TEST_ASSERT(libospf_lsdb_lookup(test_area_lsdb(impl, 1u),
                                    LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_SUMMARY, 0x0a010000u,
                                    0x01010101u) == NULL);
    TEST_ASSERT(libospf_lsdb_lookup(test_area_lsdb(impl, 2u),
                                    LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_SUMMARY, 0x0a010000u,
                                    0x01010101u) == NULL);

    libospf_engine_destroy(&engine);
}

static void test_abr_flushes_withdrawn_summary_lsa(void)
{
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *found;
    uint32_t flush_sequence;

    setup_two_area_abr_with_area1_stub_route(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_refresh_abr_summaries(&engine));

    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_remove(test_area_lsdb(impl, 1u),
                                           LIBOSPF_LSA_SCOPE_AREA,
                                           LIBOSPF_LSA_ROUTER, 0x01010101u,
                                           0x01010101u));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_remove(test_area_lsdb(impl, 1u),
                                           LIBOSPF_LSA_SCOPE_AREA,
                                           LIBOSPF_LSA_ROUTER, 0x02020202u,
                                           0x02020202u));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_refresh_abr_summaries(&engine));

    found = libospf_lsdb_lookup(test_area_lsdb(impl, 0u),
                                LIBOSPF_LSA_SCOPE_AREA, LIBOSPF_LSA_SUMMARY,
                                0x0a010000u, 0x01010101u);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(3600u, found->age);
    flush_sequence = found->sequence;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_refresh_abr_summaries(&engine));
    found = libospf_lsdb_lookup(test_area_lsdb(impl, 0u),
                                LIBOSPF_LSA_SCOPE_AREA, LIBOSPF_LSA_SUMMARY,
                                0x0a010000u, 0x01010101u);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(3600u, found->age);
    TEST_ASSERT_EQ_INT(flush_sequence, found->sequence);

    libospf_engine_destroy(&engine);
}

static libospf_external_route_t make_test_external_route(void)
{
    libospf_external_route_t route;

    memset(&route, 0, sizeof(route));
    route.prefix.family = LIBOSPF_ADDR_FAMILY_IPV4;
    route.prefix.bytes.ipv4[0] = 192;
    route.prefix.bytes.ipv4[1] = 0;
    route.prefix.bytes.ipv4[2] = 2;
    route.prefix_len = 24u;
    route.metric = 20u;
    route.type2_metric = 20u;
    route.tag = 0x12345678u;
    route.type2 = 1;
    return route;
}

static void add_test_v2_p2p_interface(libospf_engine_t *engine,
                                      uint32_t area_id, uint32_t ipv4_addr,
                                      libospf_if_id_t *if_id)
{
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = area_id;
    if_cfg.ipv4_addr = ipv4_addr;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(engine, &if_cfg, if_id));
}

static void test_originate_external_installs_type5_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_external_route_t route;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0u;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    route = make_test_external_route();
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_external(&engine, &route));

    impl = (ospf_engine_impl_t *)engine.impl;
    installed = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                    LIBOSPF_LSA_AS_EXTERNAL, 0xc0000200u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(16u, installed->body_len);
    TEST_ASSERT_EQ_INT(0xffffff00u, get_be32(installed->body));
    TEST_ASSERT_EQ_INT(0x80u, installed->body[4]);
    TEST_ASSERT_EQ_INT(20u, ((uint32_t)installed->body[5] << 16) |
                            ((uint32_t)installed->body[6] << 8) |
                            installed->body[7]);
    TEST_ASSERT_EQ_INT(0u, get_be32(installed->body + 8));
    TEST_ASSERT_EQ_INT(0x12345678u, get_be32(installed->body + 12));

    libospf_engine_destroy(&engine);
}

static void test_originate_external_requires_normal_area_origin(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t stub_if_id = 0;
    libospf_external_route_t route;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_STUB));
    add_test_v2_p2p_interface(&engine, 1u, 0x0a000006u, &stub_if_id);

    route = make_test_external_route();
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_originate_external(&engine, &route));

    libospf_engine_destroy(&engine);
}

static void test_originate_external_type1_uses_internal_metric(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_external_route_t route;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    add_test_v2_p2p_interface(&engine, 0u, 0x0a000002u, &if_id);

    route = make_test_external_route();
    route.type2 = 0;
    route.metric = 7u;
    route.type2_metric = 99u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_external(&engine, &route));

    impl = (ospf_engine_impl_t *)engine.impl;
    installed = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                    LIBOSPF_LSA_AS_EXTERNAL, 0xc0000200u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0u, installed->body[4] & 0x80u);
    TEST_ASSERT_EQ_INT(7u, ((uint32_t)installed->body[5] << 16) |
                            ((uint32_t)installed->body[6] << 8) |
                            installed->body[7]);

    libospf_engine_destroy(&engine);
}

static void test_originate_external_type2_zero_metric_uses_internal_metric(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_external_route_t route;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    add_test_v2_p2p_interface(&engine, 0u, 0x0a000002u, &if_id);

    route = make_test_external_route();
    route.metric = 8u;
    route.type2_metric = 0u;
    route.type2 = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_external(&engine, &route));

    impl = (ospf_engine_impl_t *)engine.impl;
    installed = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                    LIBOSPF_LSA_AS_EXTERNAL, 0xc0000200u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0x80u, installed->body[4] & 0x80u);
    TEST_ASSERT_EQ_INT(8u, ((uint32_t)installed->body[5] << 16) |
                            ((uint32_t)installed->body[6] << 8) |
                            installed->body[7]);

    libospf_engine_destroy(&engine);
}

static void test_originate_external_default_route_uses_zero_mask_and_id(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_external_route_t route;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    add_test_v2_p2p_interface(&engine, 0u, 0x0a000002u, &if_id);

    route = make_test_external_route();
    route.prefix.bytes.ipv4[0] = 203;
    route.prefix.bytes.ipv4[1] = 0;
    route.prefix.bytes.ipv4[2] = 113;
    route.prefix.bytes.ipv4[3] = 1;
    route.prefix_len = 0u;
    route.metric = 42u;
    route.type2_metric = 0u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_external(&engine, &route));

    impl = (ospf_engine_impl_t *)engine.impl;
    installed = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                    LIBOSPF_LSA_AS_EXTERNAL, 0u, 0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0u, get_be32(installed->body));
    TEST_ASSERT_EQ_INT(42u, ((uint32_t)installed->body[5] << 16) |
                             ((uint32_t)installed->body[6] << 8) |
                             installed->body[7]);

    libospf_engine_destroy(&engine);
}

static void test_originate_external_rejects_invalid_route_fields(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_external_route_t route;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    add_test_v2_p2p_interface(&engine, 0u, 0x0a000002u, &if_id);

    route = make_test_external_route();
    route.prefix.family = LIBOSPF_ADDR_FAMILY_IPV6;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_originate_external(&engine, &route));

    route = make_test_external_route();
    route.prefix_len = 33u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_originate_external(&engine, &route));

    route = make_test_external_route();
    route.type2 = 0;
    route.metric = 0x01000000u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_originate_external(&engine, &route));

    route = make_test_external_route();
    route.type2 = 1;
    route.type2_metric = 0x01000000u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_originate_external(&engine, &route));

    libospf_engine_destroy(&engine);
}

static void test_originate_external_floods_all_normal_areas_only(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t area0_if_id = 0;
    libospf_if_id_t area1_if_id = 0;
    libospf_if_id_t stub_if_id = 0;
    libospf_external_route_t route;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    int saw_area0 = 0;
    int saw_area1 = 0;
    int saw_stub = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 2u,
                                               LIBOSPF_AREA_STUB));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NORMAL));

    add_test_v2_p2p_interface(&engine, 0u, 0x0a000002u, &area0_if_id);
    add_test_v2_p2p_interface(&engine, 1u, 0x0a000006u, &area1_if_id);
    add_test_v2_p2p_interface(&engine, 2u, 0x0a00000au, &stub_if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, area0_if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, area1_if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, stub_if_id, 0x04040404u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_events(&engine);
    drain_outgoing(&engine);

    route = make_test_external_route();
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_external(&engine, &route));

    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK) {
        consumed = 0;
        libospf_packet_init(&packet);
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                                out.data, out.len, &consumed));
        if (packet.body.ls_update.lsa_count == 1u &&
            packet.body.ls_update.lsas[0].type == LIBOSPF_LSA_AS_EXTERNAL) {
            if (out.if_id == area0_if_id)
                saw_area0 = 1;
            if (out.if_id == area1_if_id)
                saw_area1 = 1;
            if (out.if_id == stub_if_id)
                saw_stub = 1;
        }
        libospf_packet_destroy(&packet);
        libospf_outgoing_destroy(&out);
    }

    TEST_ASSERT(saw_area0);
    TEST_ASSERT(saw_area1);
    TEST_ASSERT(!saw_stub);

    libospf_engine_destroy(&engine);
}

static void test_originate_external_sets_router_lsa_asbr_bit(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_external_route_t route;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *router_lsa;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0u;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    route = make_test_external_route();
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_external(&engine, &route));
    impl = (ospf_engine_impl_t *)engine.impl;

    router_lsa = libospf_lsdb_lookup(test_area_lsdb(impl, 0u),
                                     LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, 0x02020202u,
                                     0x02020202u);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT((router_lsa->body[0] & 0x02u) != 0u);

    libospf_engine_destroy(&engine);
}

static void test_flush_one_of_multiple_external_routes_keeps_asbr_bit(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_external_route_t first;
    libospf_external_route_t second;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *flushed;
    const libospf_lsa_t *remaining;
    const libospf_lsa_t *router_lsa;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    add_test_v2_p2p_interface(&engine, 0u, 0x0a000002u, &if_id);

    first = make_test_external_route();
    second = make_test_external_route();
    second.prefix.bytes.ipv4[2] = 3;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_external(&engine, &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_external(&engine, &second));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_flush_external(&engine, &first));

    impl = (ospf_engine_impl_t *)engine.impl;
    flushed = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                  LIBOSPF_LSA_AS_EXTERNAL, 0xc0000200u,
                                  0x02020202u);
    remaining = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                    LIBOSPF_LSA_AS_EXTERNAL, 0xc0000300u,
                                    0x02020202u);
    TEST_ASSERT(flushed != NULL);
    TEST_ASSERT_EQ_INT(3600u, flushed->age);
    TEST_ASSERT(remaining != NULL);
    TEST_ASSERT_EQ_INT(0u, remaining->age);

    router_lsa = libospf_lsdb_lookup(test_area_lsdb(impl, 0u),
                                     LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, 0x02020202u,
                                     0x02020202u);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT((router_lsa->body[0] & 0x02u) != 0u);

    libospf_engine_destroy(&engine);
}

static void test_flush_external_writes_maxage_and_clears_asbr_bit(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_external_route_t route;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;
    const libospf_lsa_t *router_lsa;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0u;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    route = make_test_external_route();
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_originate_external(&engine, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_flush_external(&engine, &route));

    impl = (ospf_engine_impl_t *)engine.impl;
    installed = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                    LIBOSPF_LSA_AS_EXTERNAL, 0xc0000200u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);

    router_lsa = libospf_lsdb_lookup(test_area_lsdb(impl, 0u),
                                     LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, 0x02020202u,
                                     0x02020202u);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT((router_lsa->body[0] & 0x02u) == 0u);

    libospf_engine_destroy(&engine);
}

static void test_refresh_installs_and_floods_v2_p2p_self_router_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;
    libospf_outgoing_t out;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);

    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(28u, installed->body_len);
    TEST_ASSERT_EQ_INT(0x0a000002u, get_be32(installed->body + 8));
    TEST_ASSERT_EQ_INT(1, installed->body[12]);
    TEST_ASSERT_EQ_INT(10, ((int)installed->body[14] << 8) |
                           installed->body[15]);
    TEST_ASSERT_EQ_INT(0xfffffffcu, get_be32(installed->body + 20));
    TEST_ASSERT_EQ_INT(3, installed->body[24]);
    TEST_ASSERT_EQ_INT(10, ((int)installed->body[26] << 8) |
                           installed->body[27]);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, out.dst.family);
    TEST_ASSERT_EQ_INT(224, out.dst.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(5, out.dst.bytes.ipv4[3]);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_refresh_v2_router_lsa_uses_interface_cost(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t if_cfg = {0};
    libospf_if_id_t if_id;
    ospf_engine_impl_t *impl;
    libospf_lsdb_snapshot_t snapshot;
    const libospf_lsa_t *router_lsa = NULL;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.cost = 25;
    if_cfg.hello_interval_ms = 1000;
    if_cfg.dead_interval_ms = 4000;
    if_cfg.rxmt_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x02020202u,
                           LIBOSPF_NEIGHBOR_FULL));
    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_lsdb_snapshot(&engine, &snapshot));

    for (size_t i = 0; i < snapshot.count; i++) {
        if (snapshot.items[i]->type == LIBOSPF_LSA_ROUTER &&
            snapshot.items[i]->adv_router == 0x01010101u)
            router_lsa = snapshot.items[i];
    }
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT(router_lsa->body_len >= 28);
    TEST_ASSERT_EQ_INT(25, ((int)router_lsa->body[14] << 8) |
                           router_lsa->body[15]);
    TEST_ASSERT_EQ_INT(25, ((int)router_lsa->body[26] << 8) |
                           router_lsa->body[27]);

    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_engine_destroy(&engine);
}

static void test_refresh_v2_router_lsa_obeys_min_ls_interval(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t if_cfg = {0};
    libospf_if_id_t if_id;
    ospf_engine_impl_t *impl;
    libospf_lsdb_t *lsdb;
    const libospf_lsa_t *router_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.cost = 10;
    if_cfg.hello_interval_ms = 1000;
    if_cfg.dead_interval_ms = 4000;
    if_cfg.rxmt_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x02020202u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    lsdb = test_area_lsdb(impl, 0);

    impl->now_ms = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    router_lsa = libospf_lsdb_lookup(lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, cfg.router_id,
                                     cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT(router_lsa->sequence == 0x80000001u);
    drain_events(&engine);

    impl->now_ms = 4999;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    router_lsa = libospf_lsdb_lookup(lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, cfg.router_id,
                                     cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT(router_lsa->sequence == 0x80000001u);

    impl->now_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    router_lsa = libospf_lsdb_lookup(lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, cfg.router_id,
                                     cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT(router_lsa->sequence == 0x80000002u);

    libospf_engine_destroy(&engine);
}

static void test_refresh_v2_router_lsa_includes_all_p2p_interfaces(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t if_cfg = {0};
    libospf_if_id_t first_if_id;
    libospf_if_id_t second_if_id;
    libospf_if_id_t third_if_id;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *router_lsa;
    const uint8_t *link;
    int saw_first_p2p = 0;
    int saw_first_stub = 0;
    int saw_second_p2p = 0;
    int saw_second_stub = 0;
    int saw_third_stub = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.hello_interval_ms = 1000;
    if_cfg.dead_interval_ms = 4000;
    if_cfg.rxmt_interval_ms = 1000;

    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.cost = 11;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &first_if_id));

    if_cfg.ipv4_addr = 0x0a000006u;
    if_cfg.ipv4_mask = 0xfffffff8u;
    if_cfg.cost = 23;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &second_if_id));

    if_cfg.ipv4_addr = 0x0a000105u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.cost = 31;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &third_if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, first_if_id, 0x02020202u,
                           LIBOSPF_NEIGHBOR_FULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, second_if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    router_lsa = libospf_lsdb_lookup(test_area_lsdb(impl, 0),
                                     LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, 0x01010101u,
                                     0x01010101u);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT_EQ_SIZE(64u, router_lsa->body_len);
    TEST_ASSERT_EQ_INT(5, get_be16(router_lsa->body + 2));

    for (size_t i = 0; i < 5; i++) {
        link = router_lsa->body + 4 + i * 12u;
        if (get_be32(link) == 0x02020202u &&
            get_be32(link + 4) == 0x0a000002u && link[8] == 1 &&
            get_be16(link + 10) == 11)
            saw_first_p2p = 1;
        if (get_be32(link) == 0x0a000000u &&
            get_be32(link + 4) == 0xfffffffcu && link[8] == 3 &&
            get_be16(link + 10) == 11)
            saw_first_stub = 1;
        if (get_be32(link) == 0x03030303u &&
            get_be32(link + 4) == 0x0a000006u && link[8] == 1 &&
            get_be16(link + 10) == 23)
            saw_second_p2p = 1;
        if (get_be32(link) == 0x0a000000u &&
            get_be32(link + 4) == 0xfffffff8u && link[8] == 3 &&
            get_be16(link + 10) == 23)
            saw_second_stub = 1;
        if (get_be32(link) == 0x0a000100u &&
            get_be32(link + 4) == 0xffffff00u && link[8] == 3 &&
            get_be16(link + 10) == 31)
            saw_third_stub = 1;
    }

    TEST_ASSERT(saw_first_p2p);
    TEST_ASSERT(saw_first_stub);
    TEST_ASSERT(saw_second_p2p);
    TEST_ASSERT(saw_second_stub);
    TEST_ASSERT(saw_third_stub);

    libospf_engine_destroy(&engine);
}

static void test_refresh_v2_router_lsa_sets_b_bit_only_for_backbone_abr(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t if_cfg = {0};
    libospf_if_id_t if_id;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *router_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 1;
    if_cfg.ipv4_addr = 0x0a010001u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.hello_interval_ms = 1000;
    if_cfg.dead_interval_ms = 4000;
    if_cfg.rxmt_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &if_id));
    if_cfg.area_id = 2;
    if_cfg.ipv4_addr = 0x0a020001u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &if_id));

    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    router_lsa = libospf_lsdb_lookup(test_area_lsdb(impl, 1),
                                     LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, cfg.router_id,
                                     cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT_EQ_INT(0, router_lsa->body[0] & 0x01u);
    TEST_ASSERT_EQ_INT(0, router_lsa->body[0] & 0x02u);
    libospf_engine_destroy(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000001u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &if_id));
    if_cfg.area_id = 1;
    if_cfg.ipv4_addr = 0x0a010001u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &if_id));

    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    router_lsa = libospf_lsdb_lookup(test_area_lsdb(impl, 0),
                                     LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, cfg.router_id,
                                     cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT(router_lsa->body[0] & 0x01u);
    TEST_ASSERT_EQ_INT(0, router_lsa->body[0] & 0x02u);

    libospf_engine_destroy(&engine);
}

static void test_refresh_v2_router_lsa_sets_v_bit_for_active_virtual_link(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_virtual_link_config_t vl_cfg = {0};
    libospf_virtual_link_route_t route = {0};
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *router_lsa;
    const uint8_t *link;
    int saw_zero_stub = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1,
                                               LIBOSPF_AREA_NORMAL));

    vl_cfg.transit_area_id = 1;
    vl_cfg.endpoint_router_id = 0x02020202u;
    vl_cfg.hello_interval_ms = 1000;
    vl_cfg.dead_interval_ms = 4000;
    vl_cfg.rxmt_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    route.transit_area_id = vl_cfg.transit_area_id;
    route.endpoint_router_id = vl_cfg.endpoint_router_id;
    route.next_hop_router_id = 0x03030303u;
    route.cost = 10;
    route.path_present = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                &if_id));
    TEST_ASSERT(if_id != 0u);

    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    router_lsa = libospf_lsdb_lookup(test_area_lsdb(impl, 0),
                                     LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, cfg.router_id,
                                     cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT(router_lsa->body[0] & 0x04u);
    TEST_ASSERT_EQ_INT(0, router_lsa->body[0] & 0x02u);
    TEST_ASSERT_EQ_INT(0, get_be16(router_lsa->body + 2));

    for (size_t i = 0; i < get_be16(router_lsa->body + 2); i++) {
        link = router_lsa->body + 4 + i * 12u;
        if (get_be32(link) == 0 && get_be32(link + 4) == 0 &&
            link[8] == 3)
            saw_zero_stub = 1;
    }
    TEST_ASSERT(!saw_zero_stub);

    libospf_engine_destroy(&engine);
}

static void test_refresh_installs_and_floods_v2_broadcast_dr_network_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    const libospf_lsa_t *installed;
    libospf_event_t event;
    int saw_network_lsa_event = 0;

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
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, 0x0a000002u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(12u, installed->body_len);
    TEST_ASSERT_EQ_INT(0xffffff00u, get_be32(installed->body));
    TEST_ASSERT_EQ_INT(0x02020202u, get_be32(installed->body + 4));
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(installed->body + 8));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_LSA_INSTALLED &&
            event.if_id == if_id &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_NETWORK &&
            event.data.lsa.lsa_id == 0x0a000002u &&
            event.data.lsa.advertising_router == 0x02020202u)
            saw_network_lsa_event = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_network_lsa_event);

    libospf_engine_destroy(&engine);
}

static void test_refresh_installs_and_floods_v2_nbma_dr_network_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    const libospf_lsa_t *installed;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_NBMA;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, 0x0a000002u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(12u, installed->body_len);
    TEST_ASSERT_EQ_INT(0xffffff00u, get_be32(installed->body));
    TEST_ASSERT_EQ_INT(0x02020202u, get_be32(installed->body + 4));
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(installed->body + 8));

    libospf_engine_destroy(&engine);
}

static void test_refresh_v2_router_lsa_includes_broadcast_transit_link(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    const libospf_lsa_t *installed;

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
    if_cfg.cost = 17;
    if_cfg.priority = 1;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_v2_network_lsa(impl, iface));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_v2_router_lsa(impl));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0),
                                    LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_SIZE(16u, installed->body_len);
    TEST_ASSERT_EQ_INT(1, get_be16(installed->body + 2));
    TEST_ASSERT_EQ_INT(0x0a000002u, get_be32(installed->body + 4));
    TEST_ASSERT_EQ_INT(0x0a000002u, get_be32(installed->body + 8));
    TEST_ASSERT_EQ_INT(2, installed->body[12]);
    TEST_ASSERT_EQ_INT(17, get_be16(installed->body + 14));

    libospf_engine_destroy(&engine);
}

static void test_refresh_v2_router_lsa_uses_neighbor_dr_address(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    uint32_t attached_routers[] = {0x01010101u, 0x02020202u};
    libospf_lsa_t network_lsa;
    const libospf_lsa_t *router_lsa;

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
    if_cfg.cost = 17;
    if_cfg.priority = 1;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DROTHER;
    iface->designated_router = 0x01010101u;
    impl->neighbors[0].ipv4_addr = 0x0a000001u;

    libospf_lsa_init(&network_lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_build_v2_network_lsa(
                           0x01010101u, 0x0a000001u, 0xffffff00u,
                           attached_routers,
                           sizeof(attached_routers) / sizeof(attached_routers[0]),
                           &network_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(test_area_lsdb(impl, 0),
                                            &network_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_v2_router_lsa(impl));

    router_lsa = libospf_lsdb_lookup(test_area_lsdb(impl, 0),
                                     LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, 0x02020202u,
                                     0x02020202u);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT_EQ_SIZE(16u, router_lsa->body_len);
    TEST_ASSERT_EQ_INT(1, get_be16(router_lsa->body + 2));
    TEST_ASSERT_EQ_INT(0x0a000001u, get_be32(router_lsa->body + 4));
    TEST_ASSERT_EQ_INT(0x0a000002u, get_be32(router_lsa->body + 8));
    TEST_ASSERT_EQ_INT(2, router_lsa->body[12]);
    TEST_ASSERT_EQ_INT(17, get_be16(router_lsa->body + 14));

    libospf_lsa_destroy(&network_lsa);
    libospf_engine_destroy(&engine);
}

static void test_refresh_v2_router_lsa_includes_nbma_transit_link(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    const libospf_lsa_t *installed;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_NBMA;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.cost = 17;
    if_cfg.priority = 1;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_v2_network_lsa(impl, iface));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_v2_router_lsa(impl));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0),
                                    LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_SIZE(16u, installed->body_len);
    TEST_ASSERT_EQ_INT(1, get_be16(installed->body + 2));
    TEST_ASSERT_EQ_INT(0x0a000002u, get_be32(installed->body + 4));
    TEST_ASSERT_EQ_INT(0x0a000002u, get_be32(installed->body + 8));
    TEST_ASSERT_EQ_INT(2, installed->body[12]);
    TEST_ASSERT_EQ_INT(17, get_be16(installed->body + 14));

    libospf_engine_destroy(&engine);
}

static void test_refresh_v2_router_lsa_includes_broadcast_stub_link(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x02020202u,
    };
    libospf_interface_config_t if_cfg = {0};
    libospf_if_id_t p2p_if_id;
    libospf_if_id_t broadcast_if_id;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *router_lsa;
    const uint8_t *link;
    int saw_broadcast_stub = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000001u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.hello_interval_ms = 1000;
    if_cfg.dead_interval_ms = 4000;
    if_cfg.rxmt_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &p2p_if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, p2p_if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.ipv4_addr = 0x0a010002u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.cost = 19;
    if_cfg.priority = 1;
    if_cfg.mtu = 1500;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &broadcast_if_id));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    impl->interfaces[1].state = LIBOSPF_INTERFACE_DROTHER;
    impl->interfaces[1].designated_router = 0x03030303u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    router_lsa = libospf_lsdb_lookup(test_area_lsdb(impl, 0),
                                     LIBOSPF_LSA_SCOPE_AREA,
                                     LIBOSPF_LSA_ROUTER, cfg.router_id,
                                     cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT_EQ_INT(3, get_be16(router_lsa->body + 2));

    for (size_t i = 0; i < 3; i++) {
        link = router_lsa->body + 4 + i * 12u;
        if (get_be32(link) == 0x0a010000u &&
            get_be32(link + 4) == 0xffffff00u && link[8] == 3 &&
            get_be16(link + 10) == 19)
            saw_broadcast_stub = 1;
    }
    TEST_ASSERT(saw_broadcast_stub);

    libospf_engine_destroy(&engine);
}

static void test_refresh_v2_network_lsa_lists_only_full_neighbors(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    const libospf_lsa_t *installed;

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
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_TWO_WAY));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, 0x0a000002u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(12u, installed->body_len);
    TEST_ASSERT_EQ_INT(0xffffff00u, get_be32(installed->body));
    TEST_ASSERT_EQ_INT(0x02020202u, get_be32(installed->body + 4));
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(installed->body + 8));

    libospf_engine_destroy(&engine);
}

static void test_refresh_event_allocation_failure_leaves_lsdb_unchanged(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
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
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    alloc_tracker_reset(&tracker);
    tracker.fail_after = 5;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, ospf_origin_refresh_self_lsas(impl));
    libospf_allocator_reset();

    TEST_ASSERT(libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, 0x0a000002u,
                                    0x02020202u) == NULL);
    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    libospf_event_destroy(&event);

    libospf_engine_destroy(&engine);
}

static void test_refresh_skips_network_lsa_when_broadcast_not_dr(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;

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
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    impl->interfaces[0].state = LIBOSPF_INTERFACE_DROTHER;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    TEST_ASSERT(libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, 0x0a000002u,
                                    0x02020202u) == NULL);

    libospf_engine_destroy(&engine);
}

static void test_refresh_skips_network_lsa_without_full_neighbor(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;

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
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    impl->interfaces[0].state = LIBOSPF_INTERFACE_DR;
    impl->interfaces[0].designated_router = cfg.router_id;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    TEST_ASSERT(libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, 0x0a000002u,
                                    0x02020202u) == NULL);

    libospf_engine_destroy(&engine);
}

static void test_refresh_flushes_network_lsa_when_last_full_neighbor_drops(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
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
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    drain_events(&engine);
    drain_outgoing(&engine);

    impl->neighbors[0].state = LIBOSPF_NEIGHBOR_TWO_WAY;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_v2_network_lsa(impl, iface));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);
    TEST_ASSERT_EQ_INT(0x80000002u, installed->sequence);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NETWORK, event.data.lsa.lsa_type);
    libospf_event_destroy(&event);

    libospf_engine_destroy(&engine);
}

static void
test_tick_deadline_flushes_network_lsa_when_last_full_neighbor_drops(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;
    libospf_rx_meta_t meta;
    libospf_event_t event;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth) + sizeof(uint32_t)];
    size_t hello_len = 0;
    int saw_dead = 0;
    int saw_flush = 0;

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
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    drain_events(&engine);
    drain_outgoing(&engine);

    init_meta(&meta);
    build_hello_from_router(0x01010101u, cfg.router_id, hello, sizeof(hello),
                            &hello_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_events(&engine);
    drain_outgoing(&engine);

    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0x80000001u, installed->sequence);
    drain_events(&engine);
    drain_outgoing(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 80000));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);
    TEST_ASSERT_EQ_INT(0x80000002u, installed->sequence);

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x01010101u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_FULL &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_DOWN)
            saw_dead = 1;
        if (event.type == LIBOSPF_EVENT_LSA_REPLACED &&
            event.if_id == if_id &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_NETWORK &&
            event.data.lsa.lsa_id == if_cfg.ipv4_addr &&
            event.data.lsa.advertising_router == cfg.router_id)
            saw_flush = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_dead);
    TEST_ASSERT(saw_flush);

    libospf_engine_destroy(&engine);
}

static void
test_tick_deadline_failed_network_lsa_flush_is_retried(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;
    libospf_rx_meta_t meta;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth) + sizeof(uint32_t)];
    size_t hello_len = 0;
    libospf_err_t rc;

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
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    drain_events(&engine);
    drain_outgoing(&engine);

    init_meta(&meta);
    build_hello_from_router(0x01010101u, cfg.router_id, hello, sizeof(hello),
                            &hello_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_events(&engine);
    drain_outgoing(&engine);

    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    drain_events(&engine);
    drain_outgoing(&engine);
    impl->interfaces[0].hello_deadline_ms = 90000;

    alloc_tracker_reset(&tracker);
    tracker.fail_after = 2;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    rc = libospf_engine_tick(&engine, 80000);
    libospf_allocator_reset();
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, rc);

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0u, installed->age);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 80001));
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);

    libospf_engine_destroy(&engine);
}

static void
test_one_way_hello_flushes_network_lsa_when_last_full_neighbor_drops(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;
    libospf_rx_meta_t meta;
    libospf_event_t event;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth) + sizeof(uint32_t)];
    size_t hello_len = 0;
    int saw_init = 0;
    int saw_flush = 0;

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
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    drain_events(&engine);
    drain_outgoing(&engine);

    init_meta(&meta);
    build_hello_from_router(0x01010101u, cfg.router_id, hello, sizeof(hello),
                            &hello_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_events(&engine);
    drain_outgoing(&engine);

    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0x80000001u, installed->sequence);
    drain_events(&engine);
    drain_outgoing(&engine);

    build_hello_from_router(0x01010101u, 0x04040404u, hello, sizeof(hello),
                            &hello_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));

    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_INIT, impl->neighbors[0].state);
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);
    TEST_ASSERT_EQ_INT(0x80000002u, installed->sequence);

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x01010101u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_FULL &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_INIT)
            saw_init = 1;
        if (event.type == LIBOSPF_EVENT_LSA_REPLACED &&
            event.if_id == if_id &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_NETWORK &&
            event.data.lsa.lsa_id == if_cfg.ipv4_addr &&
            event.data.lsa.advertising_router == cfg.router_id)
            saw_flush = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_init);
    TEST_ASSERT(saw_flush);

    libospf_engine_destroy(&engine);
}

static void test_one_way_hello_failed_network_lsa_flush_is_retried(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;
    libospf_rx_meta_t meta;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth) + sizeof(uint32_t)];
    size_t hello_len = 0;
    libospf_err_t rc;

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
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    drain_events(&engine);
    drain_outgoing(&engine);

    init_meta(&meta);
    build_hello_from_router(0x01010101u, cfg.router_id, hello, sizeof(hello),
                            &hello_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_events(&engine);
    drain_outgoing(&engine);

    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    drain_events(&engine);
    drain_outgoing(&engine);

    build_hello_from_router(0x01010101u, 0x04040404u, hello, sizeof(hello),
                            &hello_len);
    alloc_tracker_reset(&tracker);
    tracker.fail_after = 3;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    rc = libospf_engine_feed_datagram(&engine, if_id, &meta, hello, hello_len);
    libospf_allocator_reset();
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, rc);

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0u, installed->age);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40001));
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_leaving_dr_flushes_self_network_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    const libospf_lsa_t *installed;
    libospf_event_t event;
    libospf_outgoing_t out;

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
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    drain_events(&engine);
    drain_outgoing(&engine);

    impl->neighbors[0].priority = 2;
    impl->neighbors[0].designated_router = impl->neighbors[0].router_id;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_interface_recalculate_dr(impl, iface));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, 0x0a000002u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);
    TEST_ASSERT_EQ_INT(0x80000002u, installed->sequence);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_DR,
                       event.data.interface_state.old_state);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_DROTHER,
                       event.data.interface_state.new_state);
    libospf_event_destroy(&event);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NETWORK, event.data.lsa.lsa_type);
    TEST_ASSERT_EQ_INT(0x0a000002u, event.data.lsa.lsa_id);
    TEST_ASSERT_EQ_INT(0x02020202u, event.data.lsa.advertising_router);
    libospf_event_destroy(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_pending_flush_does_not_flush_after_dr_refresh(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    const libospf_lsa_t *installed;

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
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));

    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_v2_network_lsa(impl, iface));
    drain_events(&engine);
    drain_outgoing(&engine);

    iface->pending_v2_network_lsa_flush = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_v2_network_lsa(impl, iface));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_retry_pending_v2_network_lsas(impl));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0u, installed->age);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_leaving_dr_flushes_max_sequence_network_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    libospf_lsa_t max_sequence_lsa;
    const uint32_t routers[] = {0x02020202u, 0x03030303u};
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
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    drain_outgoing(&engine);

    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    libospf_lsa_init(&max_sequence_lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_network_lsa(
            cfg.router_id, if_cfg.ipv4_addr, if_cfg.ipv4_mask, routers, 2,
            &max_sequence_lsa));
    max_sequence_lsa.sequence = 0x7fffffffu;
    max_sequence_lsa.checksum = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_checksum(&max_sequence_lsa,
                                            &max_sequence_lsa.checksum));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(test_area_lsdb(impl, 0), &max_sequence_lsa));
    libospf_lsa_destroy(&max_sequence_lsa);

    impl->neighbors[0].priority = 2;
    impl->neighbors[0].designated_router = impl->neighbors[0].router_id;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_interface_recalculate_dr(impl, iface));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);
    TEST_ASSERT_EQ_INT(0x7fffffffu, installed->sequence);

    drain_events(&engine);
    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    libospf_event_destroy(&event);

    libospf_engine_destroy(&engine);
}

static void test_refresh_flushes_max_sequence_network_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    libospf_lsa_t max_sequence_lsa;
    const uint32_t routers[] = {0x02020202u, 0x03030303u};
    const libospf_lsa_t *installed;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;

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
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    drain_outgoing(&engine);

    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    libospf_lsa_init(&max_sequence_lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_network_lsa(
            cfg.router_id, if_cfg.ipv4_addr, if_cfg.ipv4_mask, routers, 2,
            &max_sequence_lsa));
    max_sequence_lsa.sequence = 0x7fffffffu;
    max_sequence_lsa.checksum = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_checksum(&max_sequence_lsa,
                                            &max_sequence_lsa.checksum));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(test_area_lsdb(impl, 0), &max_sequence_lsa));
    libospf_lsa_destroy(&max_sequence_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_v2_network_lsa(impl, iface));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);
    TEST_ASSERT_EQ_INT(0x7fffffffu, installed->sequence);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NETWORK, event.data.lsa.lsa_type);
    TEST_ASSERT_EQ_INT(if_cfg.ipv4_addr, event.data.lsa.lsa_id);
    TEST_ASSERT_EQ_INT(cfg.router_id, event.data.lsa.advertising_router);
    libospf_event_destroy(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, packet.type);
    TEST_ASSERT_EQ_INT(1u, packet.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(3600u, packet.body.ls_update.lsas[0].age);
    TEST_ASSERT_EQ_INT(0x7fffffffu,
                       packet.body.ls_update.lsas[0].sequence);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_refresh_flushes_max_sequence_network_lsa_with_existing_body(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    libospf_lsa_t max_sequence_lsa;
    const uint32_t seeded_routers[] = {0x02020202u, 0xffffffffu};
    const libospf_lsa_t *installed;
    uint16_t seeded_checksum;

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
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    drain_outgoing(&engine);

    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_DR;
    iface->designated_router = cfg.router_id;

    libospf_lsa_init(&max_sequence_lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_network_lsa(
            cfg.router_id, if_cfg.ipv4_addr, if_cfg.ipv4_mask,
            seeded_routers, 2, &max_sequence_lsa));
    max_sequence_lsa.sequence = 0x7fffffffu;
    max_sequence_lsa.checksum = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_checksum(&max_sequence_lsa,
                                            &max_sequence_lsa.checksum));
    seeded_checksum = max_sequence_lsa.checksum;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(test_area_lsdb(impl, 0), &max_sequence_lsa));
    libospf_lsa_destroy(&max_sequence_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_v2_network_lsa(impl, iface));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);
    TEST_ASSERT_EQ_INT(0x7fffffffu, installed->sequence);
    TEST_ASSERT_EQ_INT(seeded_checksum, installed->checksum);
    TEST_ASSERT_EQ_INT(12u, installed->body_len);
    TEST_ASSERT_EQ_INT(0xffffffffu, get_be32(installed->body + 8));

    libospf_engine_destroy(&engine);
}

static void test_refresh_twice_replaces_with_next_sequence(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *installed;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    impl = (ospf_engine_impl_t *)engine.impl;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    drain_events(&engine);
    drain_outgoing(&engine);

    impl->now_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0x80000002u, installed->sequence);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, event.data.lsa.lsa_type);
    TEST_ASSERT_EQ_INT(0x02020202u, event.data.lsa.lsa_id);
    TEST_ASSERT_EQ_INT(0x02020202u, event.data.lsa.advertising_router);
    libospf_event_destroy(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, packet.type);
    TEST_ASSERT_EQ_INT(1u, packet.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(0x80000002u,
                       packet.body.ls_update.lsas[0].sequence);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_refresh_at_max_sequence_defers_wrap(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    libospf_lsa_t max_sequence_lsa;
    const libospf_lsa_t *installed;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    drain_outgoing(&engine);

    impl = (ospf_engine_impl_t *)engine.impl;
    libospf_lsa_init(&max_sequence_lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_router_lsa(0x02020202u, 0x01010101u,
                                        0x0a000002u, 0x0a000000u,
                                        0xfffffffcu, 10, &max_sequence_lsa));
    max_sequence_lsa.sequence = 0x7fffffffu;
    max_sequence_lsa.checksum = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_checksum(&max_sequence_lsa,
                                            &max_sequence_lsa.checksum));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(test_area_lsdb(impl, 0), &max_sequence_lsa));
    libospf_lsa_destroy(&max_sequence_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);
    TEST_ASSERT_EQ_INT(0x7fffffffu, installed->sequence);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, event.data.lsa.lsa_type);
    TEST_ASSERT_EQ_INT(0x02020202u, event.data.lsa.lsa_id);
    TEST_ASSERT_EQ_INT(0x02020202u, event.data.lsa.advertising_router);
    libospf_event_destroy(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, packet.type);
    TEST_ASSERT_EQ_INT(1u, packet.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(3600u, packet.body.ls_update.lsas[0].age);
    TEST_ASSERT_EQ_INT(0x7fffffffu,
                       packet.body.ls_update.lsas[0].sequence);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_remove(test_area_lsdb(impl, 0),
                                           LIBOSPF_LSA_SCOPE_AREA,
                                           LIBOSPF_LSA_ROUTER, 0x02020202u,
                                           0x02020202u));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0x80000001u, installed->sequence);
    TEST_ASSERT_EQ_INT(0u, installed->age);

    libospf_engine_destroy(&engine);
}

static void test_refresh_advances_sequence_before_max(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    libospf_lsa_t seeded_lsa;
    const libospf_lsa_t *installed;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_events(&engine);
    drain_outgoing(&engine);

    impl = (ospf_engine_impl_t *)engine.impl;
    libospf_lsa_init(&seeded_lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_router_lsa(0x02020202u, 0x01010101u,
                                        0x0a000002u, 0x0a000000u,
                                        0xfffffffcu, 10, &seeded_lsa));
    seeded_lsa.sequence = 0x7ffffffeu;
    seeded_lsa.checksum = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_checksum(&seeded_lsa,
                                            &seeded_lsa.checksum));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(test_area_lsdb(impl, 0), &seeded_lsa));
    libospf_lsa_destroy(&seeded_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0), LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0x7fffffffu, installed->sequence);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, event.type);
    libospf_event_destroy(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(0x7fffffffu,
                       packet.body.ls_update.lsas[0].sequence);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_nssa_translation_rejects_invalid_inputs(void)
{
    const uint32_t candidates[] = {0x04040404u};
    libospf_lsa_t nssa_lsa;
    libospf_lsa_t translated;
    uint8_t nssa_body[16];
    int did_translate = 1;

    build_nssa_lsa(&nssa_lsa, 0xcb007400u, 0x02020202u, 0xffffff00u,
                   30u, 1, nssa_body, sizeof(nssa_body));
    libospf_lsa_init(&translated);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x04040404u, NULL, 1u, &nssa_lsa, &translated,
                           &did_translate));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x04040404u, candidates, 0u, &nssa_lsa,
                           &translated, &did_translate));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x04040404u, candidates, 1u, NULL, &translated,
                           &did_translate));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x04040404u, candidates, 1u, &nssa_lsa, NULL,
                           &did_translate));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x04040404u, candidates, 1u, &nssa_lsa,
                           &translated, NULL));

    nssa_lsa.type = LIBOSPF_LSA_AS_EXTERNAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x04040404u, candidates, 1u, &nssa_lsa,
                           &translated, &did_translate));

    libospf_lsa_destroy(&translated);
}

static void test_nssa_translation_requires_np_bit(void)
{
    const uint32_t candidates[] = {0x04040404u};
    libospf_lsa_t nssa_lsa;
    libospf_lsa_t translated;
    uint8_t nssa_body[16];
    int did_translate = 1;

    build_nssa_lsa(&nssa_lsa, 0xcb007400u, 0x02020202u, 0xffffff00u,
                   30u, 1, nssa_body, sizeof(nssa_body));
    nssa_lsa.options = 0;
    libospf_lsa_init(&translated);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x04040404u, candidates, 1u, &nssa_lsa,
                           &translated, &did_translate));
    TEST_ASSERT_EQ_INT(0, did_translate);
    TEST_ASSERT(translated.body == NULL);

    libospf_lsa_destroy(&translated);
}

static void test_nssa_translation_elects_highest_router_id(void)
{
    const uint32_t candidates[] = {0x01010101u, 0x04040404u, 0x03030303u};
    libospf_lsa_t nssa_lsa;
    libospf_lsa_t translated;
    uint8_t nssa_body[16];
    int did_translate = 1;

    build_nssa_lsa(&nssa_lsa, 0xcb007400u, 0x02020202u, 0xffffff00u,
                   30u, 1, nssa_body, sizeof(nssa_body));
    libospf_lsa_init(&translated);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x01010101u, candidates,
                           sizeof(candidates) / sizeof(candidates[0]),
                           &nssa_lsa, &translated, &did_translate));
    TEST_ASSERT_EQ_INT(0, did_translate);
    TEST_ASSERT(translated.body == NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x04040404u, candidates,
                           sizeof(candidates) / sizeof(candidates[0]),
                           &nssa_lsa, &translated, &did_translate));
    TEST_ASSERT_EQ_INT(1, did_translate);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL, translated.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL, translated.raw_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, translated.scope);
    TEST_ASSERT_EQ_INT(0xcb007400u, translated.id);
    TEST_ASSERT_EQ_INT(0x04040404u, translated.adv_router);
    TEST_ASSERT_EQ_SIZE(sizeof(nssa_body), translated.body_len);
    TEST_ASSERT_MEM_EQ(nssa_body, translated.body, sizeof(nssa_body));
    TEST_ASSERT_EQ_INT(36u, translated.length);
    TEST_ASSERT(translated.checksum != 0);

    libospf_lsa_destroy(&translated);
}

static void test_nssa_translation_rejects_malformed_type7_body(void)
{
    const uint32_t candidates[] = {0x04040404u};
    libospf_lsa_t nssa_lsa;
    libospf_lsa_t translated;
    uint8_t nssa_body[20];
    int did_translate = 1;

    build_nssa_lsa(&nssa_lsa, 0xcb007800u, 0x02020202u, 0xffffff00u,
                   30u, 1, nssa_body, sizeof(nssa_body));
    libospf_lsa_init(&translated);

    nssa_lsa.body_len = 12u;
    nssa_lsa.length = 32u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x04040404u, candidates, 1u, &nssa_lsa,
                           &translated, &did_translate));
    TEST_ASSERT_EQ_INT(0, did_translate);

    nssa_lsa.body_len = sizeof(nssa_body);
    nssa_lsa.length = (uint16_t)(20u + sizeof(nssa_body));
    did_translate = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x04040404u, candidates, 1u, &nssa_lsa,
                           &translated, &did_translate));
    TEST_ASSERT_EQ_INT(0, did_translate);

    libospf_lsa_destroy(&translated);
}

static void test_nssa_translation_allocation_failure_clears_output(void)
{
    const uint32_t candidates[] = {0x04040404u};
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_lsa_t nssa_lsa;
    libospf_lsa_t translated;
    uint8_t nssa_body[16];
    int did_translate = 1;

    build_nssa_lsa(&nssa_lsa, 0xcb007400u, 0x02020202u, 0xffffff00u,
                   30u, 1, nssa_body, sizeof(nssa_body));
    libospf_lsa_init(&translated);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_build_v2_summary_lsa(0x04040404u,
                                                        0xac100000u,
                                                        0xffff0000u, 20u,
                                                        &translated));

    alloc_tracker_reset(&tracker);
    tracker.fail_after = 1;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM,
                       ospf_origin_translate_v2_nssa_lsa(
                           0x04040404u, candidates, 1u, &nssa_lsa,
                           &translated, &did_translate));
    libospf_allocator_reset();

    TEST_ASSERT_EQ_INT(0, did_translate);
    TEST_ASSERT(translated.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, translated.body_len);

    libospf_lsa_destroy(&translated);
}

static void test_refresh_v2_summary_and_external_wrappers_reject_invalid_inputs(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t ifcfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    libospf_lsa_t summary;
    libospf_lsa_t external;
    static uint8_t external_body[16u];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&ifcfg, 0, sizeof(ifcfg));
    ifcfg.version = LIBOSPF_VERSION_2;
    ifcfg.type = LIBOSPF_IF_POINT_TO_POINT;
    ifcfg.area_id = 1u;
    ifcfg.hello_interval_ms = 10000u;
    ifcfg.dead_interval_ms = 40000u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg,
                                                    &if_id));
    impl = engine.impl;

    libospf_lsa_init(&summary);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_build_v2_summary_lsa(
                           cfg.router_id, 0u, 0u, 1u, &summary));
    libospf_lsa_init(&external);
    memset(external_body, 0, sizeof(external_body));
    external.version = LIBOSPF_VERSION_2;
    external.type = LIBOSPF_LSA_AS_EXTERNAL;
    external.raw_type = LIBOSPF_LSA_AS_EXTERNAL;
    external.scope = LIBOSPF_LSA_SCOPE_AS;
    external.id = 0xcb007100u;
    external.adv_router = cfg.router_id;
    external.sequence = 0x80000001u;
    external.length = 36u;
    external.body = external_body;
    external.body_len = sizeof(external_body);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_refresh_v2_summary_lsa(
                           NULL, &impl->interfaces[0], 1u, 0xffffff00u, 1u));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_refresh_v2_summary_lsa(
                           impl, NULL, 1u, 0xffffff00u, 1u));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_refresh_v2_nssa_default_lsa(
                           NULL, &impl->interfaces[0], 1u));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_flush_v2_summary_lsa(NULL,
                                                        &impl->interfaces[0],
                                                        &summary));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_install_translated_v2_nssa_lsa(
                           NULL, &impl->interfaces[0], &external));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_flush_v2_external_lsa(NULL,
                                                         &impl->interfaces[0],
                                                         &external));

    summary.body = NULL;
    summary.body_len = 0;
    external.body = NULL;
    external.body_len = 0;
    libospf_lsa_destroy(&summary);
    libospf_lsa_destroy(&external);
    libospf_engine_destroy(&engine);
}

static void test_flush_received_v2_self_lsa_rejects_invalid_inputs(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    libospf_lsa_t received;
    uint8_t body[4];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    add_test_v2_p2p_interface(&engine, 0u, 0x0a000002u, &if_id);

    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    build_test_router_lsa(&received, cfg.router_id, body, sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_flush_received_v2_self_lsa(NULL, iface,
                                                              &received));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_flush_received_v2_self_lsa(impl, NULL,
                                                              &received));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_flush_received_v2_self_lsa(impl, iface,
                                                              NULL));

    libospf_engine_destroy(&engine);
}

static void test_flush_received_v2_self_lsa_skips_non_self_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    libospf_lsa_t received;
    uint8_t body[4];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    add_test_v2_p2p_interface(&engine, 0u, 0x0a000002u, &if_id);

    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    build_test_router_lsa(&received, 0x01010101u, body, sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_flush_received_v2_self_lsa(impl, iface,
                                                              &received));
    TEST_ASSERT(libospf_lsdb_lookup(test_area_lsdb(impl, 0u),
                                    LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x01010101u,
                                    0x01010101u) == NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine,
                                                   &(libospf_outgoing_t){0}));

    libospf_engine_destroy(&engine);
}

static void test_flush_received_v2_self_lsa_installs_maxage_copy(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    libospf_lsa_t received;
    const libospf_lsa_t *installed;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    uint8_t body[4];
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    add_test_v2_p2p_interface(&engine, 0u, 0x0a000002u, &if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    drain_events(&engine);
    build_test_router_lsa(&received, cfg.router_id, body, sizeof(body));
    received.sequence = 0x80000005u;
    received.age = 17u;
    received.checksum = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_checksum(&received, &received.checksum));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_flush_received_v2_self_lsa(impl, iface,
                                                              &received));

    installed = libospf_lsdb_lookup(test_area_lsdb(impl, 0u),
                                    LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, cfg.router_id,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(3600u, installed->age);
    TEST_ASSERT_EQ_INT(0x80000005u, installed->sequence);
    TEST_ASSERT_EQ_SIZE(sizeof(body), installed->body_len);
    TEST_ASSERT_MEM_EQ(body, installed->body, sizeof(body));

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_INSTALLED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, event.data.lsa.lsa_type);
    TEST_ASSERT_EQ_INT(cfg.router_id, event.data.lsa.lsa_id);
    TEST_ASSERT_EQ_INT(cfg.router_id, event.data.lsa.advertising_router);
    libospf_event_destroy(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, packet.type);
    TEST_ASSERT_EQ_INT(1u, packet.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(3600u, packet.body.ls_update.lsas[0].age);
    TEST_ASSERT_EQ_INT(0x80000005u, packet.body.ls_update.lsas[0].sequence);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}


int main(void)
{
    const struct test_case tests[] = {
        {"v2 router lsa p2p body has peer and stub links",
         test_v2_router_lsa_p2p_body_has_peer_and_stub_links},
        {"v2 network lsa body has mask and attached routers",
         test_v2_network_lsa_body_has_mask_and_attached_routers},
        {"v2 network lsa rejects null attached router array with count",
         test_v2_network_lsa_rejects_null_attached_router_array_with_count},
        {"v2 network lsa rejects oversized attached router list",
         test_v2_network_lsa_rejects_oversized_attached_router_list},
        {"v2 summary lsa body has mask and 24bit metric",
         test_v2_summary_lsa_body_has_mask_and_24bit_metric},
        {"v2 summary lsa rejects metric above 24 bits",
         test_v2_summary_lsa_rejects_metric_above_24_bits},
        {"lsa origin static branch coverage helper",
         test_lsa_origin_static_branch_coverage_helper},
        {"v2 origin builders reject invalid arguments",
         test_v2_origin_builders_reject_invalid_arguments},
        {"v2 network lsa allows empty attached router list",
         test_v2_network_lsa_allows_empty_attached_router_list},
        {"v2 summary lsa accepts max 24bit metric",
         test_v2_summary_lsa_accepts_max_24bit_metric},
        {"self lsa tracking boundaries", test_self_lsa_tracking_boundaries},
        {"v2 origin builders report allocation failure",
         test_v2_origin_builders_report_allocation_failure},
        {"refresh installs and floods v2 summary lsa to target area",
         test_refresh_installs_and_floods_v2_summary_lsa_to_target_area},
        {"originate area default installs and floods summary",
         test_originate_area_default_installs_and_floods_summary},
        {"originate area default installs Type-7 for NSSA",
         test_originate_area_default_installs_type7_for_nssa},
        {"ABR originates summary LSA to other area",
         test_abr_originates_summary_lsa_to_other_area},
        {"ABR flushes withdrawn summary LSA",
         test_abr_flushes_withdrawn_summary_lsa},
        {"originate external installs Type-5 LSA",
         test_originate_external_installs_type5_lsa},
        {"originate external requires normal area origin",
         test_originate_external_requires_normal_area_origin},
        {"originate external Type-1 uses internal metric",
         test_originate_external_type1_uses_internal_metric},
        {"originate external Type-2 zero metric uses internal metric",
         test_originate_external_type2_zero_metric_uses_internal_metric},
        {"originate external default route uses zero mask and id",
         test_originate_external_default_route_uses_zero_mask_and_id},
        {"originate external rejects invalid route fields",
         test_originate_external_rejects_invalid_route_fields},
        {"originate external floods all normal areas only",
         test_originate_external_floods_all_normal_areas_only},
        {"originate external sets Router-LSA ASBR bit",
         test_originate_external_sets_router_lsa_asbr_bit},
        {"flush one of multiple external routes keeps ASBR bit",
         test_flush_one_of_multiple_external_routes_keeps_asbr_bit},
        {"flush external writes MaxAge and clears ASBR bit",
         test_flush_external_writes_maxage_and_clears_asbr_bit},
        {"refresh installs and floods v2 p2p self router lsa",
         test_refresh_installs_and_floods_v2_p2p_self_router_lsa},
        {"refresh v2 router lsa uses interface cost",
         test_refresh_v2_router_lsa_uses_interface_cost},
        {"refresh v2 router lsa obeys MinLSInterval",
         test_refresh_v2_router_lsa_obeys_min_ls_interval},
        {"refresh v2 router lsa includes all p2p interfaces",
         test_refresh_v2_router_lsa_includes_all_p2p_interfaces},
        {"refresh v2 router lsa sets b bit only for backbone abr",
         test_refresh_v2_router_lsa_sets_b_bit_only_for_backbone_abr},
        {"refresh v2 router lsa sets v bit for active virtual link",
         test_refresh_v2_router_lsa_sets_v_bit_for_active_virtual_link},
        {"refresh installs and floods v2 broadcast dr network lsa",
         test_refresh_installs_and_floods_v2_broadcast_dr_network_lsa},
        {"refresh installs and floods v2 NBMA DR network lsa",
         test_refresh_installs_and_floods_v2_nbma_dr_network_lsa},
        {"refresh v2 router lsa includes broadcast transit link",
         test_refresh_v2_router_lsa_includes_broadcast_transit_link},
        {"refresh v2 router lsa uses neighbor DR address",
         test_refresh_v2_router_lsa_uses_neighbor_dr_address},
        {"refresh v2 router lsa includes NBMA transit link",
         test_refresh_v2_router_lsa_includes_nbma_transit_link},
        {"refresh v2 router lsa includes broadcast stub link",
         test_refresh_v2_router_lsa_includes_broadcast_stub_link},
        {"refresh v2 network lsa lists only full neighbors",
         test_refresh_v2_network_lsa_lists_only_full_neighbors},
        {"refresh event allocation failure leaves lsdb unchanged",
         test_refresh_event_allocation_failure_leaves_lsdb_unchanged},
        {"refresh skips network lsa when broadcast not dr",
         test_refresh_skips_network_lsa_when_broadcast_not_dr},
        {"refresh skips network lsa without full neighbor",
         test_refresh_skips_network_lsa_without_full_neighbor},
        {"refresh flushes network lsa when last full neighbor drops",
         test_refresh_flushes_network_lsa_when_last_full_neighbor_drops},
        {"tick deadline flushes network lsa when last full neighbor drops",
         test_tick_deadline_flushes_network_lsa_when_last_full_neighbor_drops},
        {"tick deadline failed network lsa flush is retried",
         test_tick_deadline_failed_network_lsa_flush_is_retried},
        {"one-way hello flushes network lsa when last full neighbor drops",
         test_one_way_hello_flushes_network_lsa_when_last_full_neighbor_drops},
        {"one-way hello failed network lsa flush is retried",
         test_one_way_hello_failed_network_lsa_flush_is_retried},
        {"broadcast leaving dr flushes self network lsa",
         test_broadcast_leaving_dr_flushes_self_network_lsa},
        {"pending flush does not flush after DR refresh",
         test_pending_flush_does_not_flush_after_dr_refresh},
        {"broadcast leaving dr flushes max sequence network lsa",
         test_broadcast_leaving_dr_flushes_max_sequence_network_lsa},
        {"refresh flushes max sequence network lsa",
         test_refresh_flushes_max_sequence_network_lsa},
        {"refresh flushes max sequence network lsa with existing body",
         test_refresh_flushes_max_sequence_network_lsa_with_existing_body},
        {"refresh twice replaces with next sequence",
         test_refresh_twice_replaces_with_next_sequence},
        {"refresh at max sequence defers wrap",
         test_refresh_at_max_sequence_defers_wrap},
        {"refresh advances sequence before max",
         test_refresh_advances_sequence_before_max},
        {"nssa translation rejects invalid inputs",
         test_nssa_translation_rejects_invalid_inputs},
        {"nssa translation requires NP bit",
         test_nssa_translation_requires_np_bit},
        {"nssa translation elects highest router id",
         test_nssa_translation_elects_highest_router_id},
        {"nssa translation rejects malformed type7 body",
         test_nssa_translation_rejects_malformed_type7_body},
        {"nssa translation allocation failure clears output",
         test_nssa_translation_allocation_failure_clears_output},
        {"refresh v2 summary and external wrappers reject invalid inputs",
         test_refresh_v2_summary_and_external_wrappers_reject_invalid_inputs},
        {"flush received v2 self lsa rejects invalid inputs",
         test_flush_received_v2_self_lsa_rejects_invalid_inputs},
        {"flush received v2 self lsa skips non-self lsa",
         test_flush_received_v2_self_lsa_skips_non_self_lsa},
        {"flush received v2 self lsa installs MaxAge copy",
         test_flush_received_v2_self_lsa_installs_maxage_copy},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
