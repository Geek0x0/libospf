#include "test_main.h"
#include "internal.h"
#include "fixtures/alloc_tracker.h"
#include "fixtures/ospf_packets.h"

#include <string.h>

static uint32_t get_be32(const uint8_t *buf)
{
    return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8) | buf[3];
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

static void init_meta(libospf_rx_meta_t *meta)
{
    memset(meta, 0, sizeof(*meta));
    meta->src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta->src.bytes.ipv4[0] = 192;
    meta->src.bytes.ipv4[1] = 0;
    meta->src.bytes.ipv4[2] = 2;
    meta->src.bytes.ipv4[3] = 1;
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

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(28u, installed->body_len);
    TEST_ASSERT_EQ_INT(0x0a000002u, get_be32(installed->body + 8));
    TEST_ASSERT_EQ_INT(1, installed->body[12]);
    TEST_ASSERT_EQ_INT(0xfffffffcu, get_be32(installed->body + 20));
    TEST_ASSERT_EQ_INT(3, installed->body[24]);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, out.dst.family);
    TEST_ASSERT_EQ_INT(224, out.dst.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(5, out.dst.bytes.ipv4[3]);
    libospf_outgoing_destroy(&out);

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

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, 0x0a000002u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(12u, installed->body_len);
    TEST_ASSERT_EQ_INT(0xffffff00u, get_be32(installed->body));
    TEST_ASSERT_EQ_INT(0x02020202u, get_be32(installed->body + 4));
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(installed->body + 8));

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_INSTALLED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NETWORK, event.data.lsa.lsa_type);
    TEST_ASSERT_EQ_INT(0x0a000002u, event.data.lsa.lsa_id);
    TEST_ASSERT_EQ_INT(0x02020202u, event.data.lsa.advertising_router);
    libospf_event_destroy(&event);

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

    TEST_ASSERT(libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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
    TEST_ASSERT(libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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
    TEST_ASSERT(libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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
    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0x80000001u, installed->sequence);
    drain_events(&engine);
    drain_outgoing(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 80000));

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0u, installed->age);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 80001));
    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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
    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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
    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0u, installed->age);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40001));
    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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
                       libospf_lsdb_install(&impl->lsdb, &max_sequence_lsa));
    libospf_lsa_destroy(&max_sequence_lsa);

    impl->neighbors[0].priority = 2;
    impl->neighbors[0].designated_router = impl->neighbors[0].router_id;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_interface_recalculate_dr(impl, iface));

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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
                       libospf_lsdb_install(&impl->lsdb, &max_sequence_lsa));
    libospf_lsa_destroy(&max_sequence_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_v2_network_lsa(impl, iface));

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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
                       libospf_lsdb_install(&impl->lsdb, &max_sequence_lsa));
    libospf_lsa_destroy(&max_sequence_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_v2_network_lsa(impl, iface));

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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
                       libospf_lsdb_install(&impl->lsdb, &max_sequence_lsa));
    libospf_lsa_destroy(&max_sequence_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0x7fffffffu, installed->sequence);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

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
                       libospf_lsdb_install(&impl->lsdb, &seeded_lsa));
    libospf_lsa_destroy(&seeded_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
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

static void test_refresh_advances_negative_sequence_to_zero(void)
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
    seeded_lsa.sequence = 0xffffffffu;
    seeded_lsa.checksum = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_checksum(&seeded_lsa,
                                            &seeded_lsa.checksum));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(&impl->lsdb, &seeded_lsa));
    libospf_lsa_destroy(&seeded_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(0u, installed->sequence);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_REPLACED, event.type);
    libospf_event_destroy(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(0u, packet.body.ls_update.lsas[0].sequence);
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
        {"v2 summary lsa body has mask and 24bit metric",
         test_v2_summary_lsa_body_has_mask_and_24bit_metric},
        {"refresh installs and floods v2 summary lsa to target area",
         test_refresh_installs_and_floods_v2_summary_lsa_to_target_area},
        {"refresh installs and floods v2 p2p self router lsa",
         test_refresh_installs_and_floods_v2_p2p_self_router_lsa},
        {"refresh installs and floods v2 broadcast dr network lsa",
         test_refresh_installs_and_floods_v2_broadcast_dr_network_lsa},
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
        {"refresh advances negative sequence to zero",
         test_refresh_advances_negative_sequence_to_zero},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
