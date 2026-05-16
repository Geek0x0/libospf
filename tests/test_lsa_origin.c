#include "test_main.h"
#include "internal.h"

#include <string.h>

static uint32_t get_be32(const uint8_t *buf)
{
    return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8) | buf[3];
}

static void test_v2_router_lsa_p2p_body_has_peer_and_stub_links(void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v2_router_lsa(0x02020202u, 0x01010101u,
                                        0x0a000000u, 0xfffffffcu, 10, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_2, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, lsa.type);
    TEST_ASSERT_EQ_INT(0x02020202u, lsa.id);
    TEST_ASSERT_EQ_INT(0x02020202u, lsa.adv_router);
    TEST_ASSERT_EQ_INT(28u, lsa.body_len);
    TEST_ASSERT_EQ_INT(0, lsa.body[0]);
    TEST_ASSERT_EQ_INT(2, lsa.body[3]);
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(lsa.body + 4));
    TEST_ASSERT_EQ_INT(0u, get_be32(lsa.body + 8));
    TEST_ASSERT_EQ_INT(1, lsa.body[12]);
    TEST_ASSERT_EQ_INT(10, (int)((lsa.body[14] << 8) | lsa.body[15]));
    TEST_ASSERT_EQ_INT(0x0a000000u, get_be32(lsa.body + 16));
    TEST_ASSERT_EQ_INT(0xfffffffcu, get_be32(lsa.body + 20));
    TEST_ASSERT_EQ_INT(3, lsa.body[24]);
    TEST_ASSERT_EQ_INT(10, (int)((lsa.body[26] << 8) | lsa.body[27]));

    libospf_lsa_destroy(&lsa);
}

static void test_refresh_installs_and_floods_v2_p2p_self_router_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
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

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);

    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    installed = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(28u, installed->body_len);
    TEST_ASSERT_EQ_INT(0u, get_be32(installed->body + 8));
    TEST_ASSERT_EQ_INT(1, installed->body[12]);
    TEST_ASSERT_EQ_INT(0xfffffffcu, get_be32(installed->body + 20));
    TEST_ASSERT_EQ_INT(3, installed->body[24]);

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_LSA_INSTALLED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, event.data.lsa.lsa_type);
    TEST_ASSERT_EQ_INT(0x02020202u, event.data.lsa.lsa_id);
    TEST_ASSERT_EQ_INT(0x02020202u, event.data.lsa.advertising_router);
    libospf_event_destroy(&event);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, out.dst.family);
    TEST_ASSERT_EQ_INT(224, out.dst.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(5, out.dst.bytes.ipv4[3]);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

int main(void)
{
    const struct test_case tests[] = {
        {"v2 router lsa p2p body has peer and stub links",
         test_v2_router_lsa_p2p_body_has_peer_and_stub_links},
        {"refresh installs and floods v2 p2p self router lsa",
         test_refresh_installs_and_floods_v2_p2p_self_router_lsa},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
