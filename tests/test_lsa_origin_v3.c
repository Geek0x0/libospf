#include "test_main.h"
#include "internal.h"

#include <stdint.h>
#include <string.h>

typedef struct test_v3_prefix {
    uint8_t length;
    uint8_t options;
    uint16_t metric;
    uint8_t bytes[16];
} test_v3_prefix_t;

libospf_err_t
ospf_origin_build_v3_link_lsa(uint32_t router_id, uint32_t interface_id,
                              uint8_t priority, uint32_t options,
                              const uint8_t link_local[16],
                              const test_v3_prefix_t *prefixes,
                              size_t prefix_count, libospf_lsa_t *lsa);
libospf_err_t ospf_origin_build_v3_intra_area_prefix_lsa(
    uint32_t router_id, uint32_t lsa_id, uint16_t ref_raw_type,
    uint32_t ref_lsa_id, uint32_t ref_adv_router,
    const test_v3_prefix_t *prefixes, size_t prefix_count,
    libospf_lsa_t *lsa);

static uint16_t get_be16(const uint8_t *buf)
{
    return (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
}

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

static void set_link_local(libospf_addr_t *addr, uint8_t low)
{
    memset(addr, 0, sizeof(*addr));
    addr->family = LIBOSPF_ADDR_FAMILY_IPV6;
    addr->bytes.ipv6[0] = 0xfe;
    addr->bytes.ipv6[1] = 0x80;
    addr->bytes.ipv6[15] = low;
}

static void set_prefix(test_v3_prefix_t *prefix, uint8_t length,
                       uint8_t options, uint16_t metric, uint8_t first_byte)
{
    memset(prefix, 0, sizeof(*prefix));
    prefix->length = length;
    prefix->options = options;
    prefix->metric = metric;
    prefix->bytes[0] = first_byte;
    prefix->bytes[1] = 0x01;
    prefix->bytes[2] = 0x0d;
    prefix->bytes[3] = 0xb8;
    prefix->bytes[15] = 0x42;
}

static libospf_err_t parse_v3_outgoing(const libospf_outgoing_t *out,
                                       const libospf_addr_t *src,
                                       libospf_packet_t *packet)
{
    libospf_packet_io_context_t ctx;
    size_t consumed = 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.src = *src;
    ctx.dst = out->dst;
    return libospf_packet_parse_with_context(packet, LIBOSPF_VERSION_3, &ctx,
                                             out->data, out->len, &consumed);
}

static void test_v3_link_lsa_body_encodes_link_local_and_prefix_options(void)
{
    static const uint8_t link_local[16] = {
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x53, 0x01,
    };
    test_v3_prefix_t prefixes[2];
    libospf_lsa_t lsa;

    set_prefix(&prefixes[0], 64, 0xa0, 10, 0x20);
    set_prefix(&prefixes[1], 128, 0x40, 25, 0x30);
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v3_link_lsa(0x02020202u, 77u, 9u, 0x000013u,
                                      link_local, prefixes, 2u, &lsa));

    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_3, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_V3_LINK, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_LINK, lsa.scope);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_V3_LINK, lsa.raw_type);
    TEST_ASSERT_EQ_INT(77u, lsa.id);
    TEST_ASSERT_EQ_INT(0x02020202u, lsa.adv_router);
    TEST_ASSERT_EQ_SIZE(56u, lsa.body_len);
    TEST_ASSERT_EQ_INT(9u, lsa.body[0]);
    TEST_ASSERT_EQ_INT(0x13u, get_be32(lsa.body) & 0x00ffffffu);
    TEST_ASSERT_MEM_EQ(link_local, lsa.body + 4, 16u);
    TEST_ASSERT_EQ_INT(2u, get_be32(lsa.body + 20));
    TEST_ASSERT_EQ_INT(64u, lsa.body[24]);
    TEST_ASSERT_EQ_INT(0xa0u, lsa.body[25]);
    TEST_ASSERT_EQ_INT(10u, get_be16(lsa.body + 26));
    TEST_ASSERT_MEM_EQ(prefixes[0].bytes, lsa.body + 28, 8u);
    TEST_ASSERT_EQ_INT(128u, lsa.body[36]);
    TEST_ASSERT_EQ_INT(0x40u, lsa.body[37]);
    TEST_ASSERT_EQ_INT(25u, get_be16(lsa.body + 38));
    TEST_ASSERT_MEM_EQ(prefixes[1].bytes, lsa.body + 40, 16u);

    libospf_lsa_destroy(&lsa);
}

static void test_v3_link_lsa_masks_partial_prefix_and_zeroes_padding(void)
{
    static const uint8_t link_local[16] = {
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x53, 0x01,
    };
    test_v3_prefix_t prefix;
    libospf_lsa_t lsa;

    set_prefix(&prefix, 65u, 0xa0, 10, 0x20);
    prefix.bytes[8] = 0xff;
    prefix.bytes[9] = 0xaa;
    prefix.bytes[10] = 0xbb;
    prefix.bytes[11] = 0xcc;
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v3_link_lsa(0x02020202u, 77u, 9u, 0x000013u,
                                      link_local, &prefix, 1u, &lsa));

    TEST_ASSERT_EQ_SIZE(40u, lsa.body_len);
    TEST_ASSERT_EQ_INT(65u, lsa.body[24]);
    TEST_ASSERT_EQ_INT(0x80u, lsa.body[36]);
    TEST_ASSERT_EQ_INT(0x00u, lsa.body[37]);
    TEST_ASSERT_EQ_INT(0x00u, lsa.body[38]);
    TEST_ASSERT_EQ_INT(0x00u, lsa.body[39]);

    libospf_lsa_destroy(&lsa);
}

static void test_v3_link_lsa_rejects_null_prefix_array_with_count(void)
{
    static const uint8_t link_local[16] = {
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x53, 0x01,
    };
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_link_lsa(0x02020202u, 77u, 9u, 0x000013u,
                                      link_local, NULL, 1u, &lsa));

    libospf_lsa_destroy(&lsa);
}

static void test_v3_link_lsa_rejects_invalid_prefix_length(void)
{
    static const uint8_t link_local[16] = {
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x53, 0x01,
    };
    test_v3_prefix_t prefix;
    libospf_lsa_t lsa;

    set_prefix(&prefix, 129u, 0xa0, 10, 0x20);
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_link_lsa(0x02020202u, 77u, 9u, 0x000013u,
                                      link_local, &prefix, 1u, &lsa));

    libospf_lsa_destroy(&lsa);
}

static void test_v3_link_lsa_rejects_oversized_encoded_body(void)
{
    static const uint8_t link_local[16] = {
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x53, 0x01,
    };
    static test_v3_prefix_t prefixes[3275];
    libospf_lsa_t lsa;

    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++)
        set_prefix(&prefixes[i], 128u, 0xa0, 10, 0x20);
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_link_lsa(0x02020202u, 77u, 9u, 0x000013u,
                                      link_local, prefixes,
                                      sizeof(prefixes) / sizeof(prefixes[0]),
                                      &lsa));

    libospf_lsa_destroy(&lsa);
}

static void test_v3_intra_area_prefix_lsa_references_router_lsa(void)
{
    test_v3_prefix_t prefix;
    libospf_lsa_t lsa;

    set_prefix(&prefix, 64, 0x20, 7, 0x20);
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v3_intra_area_prefix_lsa(
            0x02020202u, 0u, 0x2001u, 0u, 0x02020202u, &prefix, 1u, &lsa));

    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_3, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_V3_INTRA_AREA_PREFIX, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, lsa.scope);
    TEST_ASSERT_EQ_INT(0x2009u, lsa.raw_type);
    TEST_ASSERT_EQ_SIZE(24u, lsa.body_len);
    TEST_ASSERT_EQ_INT(1u, get_be16(lsa.body));
    TEST_ASSERT_EQ_INT(0x2001u, get_be16(lsa.body + 2));
    TEST_ASSERT_EQ_INT(0u, get_be32(lsa.body + 4));
    TEST_ASSERT_EQ_INT(0x02020202u, get_be32(lsa.body + 8));
    TEST_ASSERT_EQ_INT(64u, lsa.body[12]);
    TEST_ASSERT_EQ_INT(0x20u, lsa.body[13]);
    TEST_ASSERT_EQ_INT(7u, get_be16(lsa.body + 14));
    TEST_ASSERT_MEM_EQ(prefix.bytes, lsa.body + 16, 8u);

    libospf_lsa_destroy(&lsa);
}

static void test_v3_intra_area_prefix_lsa_references_network_lsa(void)
{
    test_v3_prefix_t prefix;
    libospf_lsa_t lsa;

    set_prefix(&prefix, 128, 0x80, 33, 0x30);
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v3_intra_area_prefix_lsa(
            0x02020202u, 9u, 0x2002u, 0x00000009u, 0x02020202u, &prefix,
            1u, &lsa));

    TEST_ASSERT_EQ_INT(9u, lsa.id);
    TEST_ASSERT_EQ_SIZE(32u, lsa.body_len);
    TEST_ASSERT_EQ_INT(1u, get_be16(lsa.body));
    TEST_ASSERT_EQ_INT(0x2002u, get_be16(lsa.body + 2));
    TEST_ASSERT_EQ_INT(0x00000009u, get_be32(lsa.body + 4));
    TEST_ASSERT_EQ_INT(0x02020202u, get_be32(lsa.body + 8));
    TEST_ASSERT_EQ_INT(128u, lsa.body[12]);
    TEST_ASSERT_EQ_INT(0x80u, lsa.body[13]);
    TEST_ASSERT_EQ_INT(33u, get_be16(lsa.body + 14));
    TEST_ASSERT_MEM_EQ(prefix.bytes, lsa.body + 16, 16u);

    libospf_lsa_destroy(&lsa);
}

static void test_v3_intra_area_prefix_lsa_requires_area_scoped_reference_type(
    void)
{
    static const uint16_t accepted_refs[] = {0x2001u, 0x2002u};
    static const uint16_t rejected_refs[] = {0x0001u, 0x4001u, 0x6001u};
    test_v3_prefix_t prefix;
    libospf_lsa_t lsa;

    set_prefix(&prefix, 64, 0x20, 7, 0x20);
    for (size_t i = 0; i < sizeof(accepted_refs) / sizeof(accepted_refs[0]);
         i++) {
        libospf_lsa_init(&lsa);
        TEST_ASSERT_EQ_INT(
            LIBOSPF_OK,
            ospf_origin_build_v3_intra_area_prefix_lsa(
                0x02020202u, 0u, accepted_refs[i], 0u, 0x02020202u, &prefix,
                1u, &lsa));
        TEST_ASSERT_EQ_INT(accepted_refs[i], get_be16(lsa.body + 2));
        libospf_lsa_destroy(&lsa);
    }

    for (size_t i = 0; i < sizeof(rejected_refs) / sizeof(rejected_refs[0]);
         i++) {
        libospf_lsa_init(&lsa);
        TEST_ASSERT_EQ_INT(
            LIBOSPF_ERR_INVALID,
            ospf_origin_build_v3_intra_area_prefix_lsa(
                0x02020202u, 0u, rejected_refs[i], 0u, 0x02020202u, &prefix,
                1u, &lsa));
        libospf_lsa_destroy(&lsa);
    }
}

static void test_v3_link_lsas_flood_only_on_matching_interface(void)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    libospf_if_id_t if1 = 0;
    libospf_if_id_t if2 = 0;
    const libospf_lsa_t *installed1;
    const libospf_lsa_t *installed2;
    libospf_outgoing_t out;
    int seen_if1 = 0;
    int seen_if2 = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 101u;
    if_cfg.priority = 3u;
    if_cfg.rxmt_interval_ms = 5000u;
    set_link_local(&if_cfg.tx_src, 0x01);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if1));

    if_cfg.interface_id = 202u;
    set_link_local(&if_cfg.tx_src, 0x02);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if2));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if1, 0x01010101u,
                           LIBOSPF_NEIGHBOR_EXCHANGE));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if2, 0x03030303u,
                           LIBOSPF_NEIGHBOR_EXCHANGE));
    drain_events(&engine);
    drain_outgoing(&engine);

    impl = engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    installed1 = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_LINK,
                                     LIBOSPF_LSA_V3_LINK, 101u,
                                     0x02020202u);
    installed2 = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_LINK,
                                     LIBOSPF_LSA_V3_LINK, 202u,
                                     0x02020202u);
    TEST_ASSERT(installed1 != NULL);
    TEST_ASSERT(installed2 != NULL);
    TEST_ASSERT_MEM_EQ(impl->interfaces[0].config.tx_src.bytes.ipv6,
                       installed1->body + 4, 16u);
    TEST_ASSERT_MEM_EQ(impl->interfaces[1].config.tx_src.bytes.ipv6,
                       installed2->body + 4, 16u);

    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK) {
        libospf_packet_t packet;
        const libospf_addr_t *src;

        libospf_packet_init(&packet);
        if (out.if_id == if1) {
            src = &impl->interfaces[0].config.tx_src;
            seen_if1++;
        } else if (out.if_id == if2) {
            src = &impl->interfaces[1].config.tx_src;
            seen_if2++;
        } else {
            TEST_ASSERT(0);
        }

        TEST_ASSERT_EQ_INT(LIBOSPF_OK, parse_v3_outgoing(&out, src, &packet));
        TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, packet.type);
        TEST_ASSERT_EQ_SIZE(1u, packet.body.ls_update.lsa_count);
        TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_LINK,
                           packet.body.ls_update.lsas[0].scope);
        if (out.if_id == if1)
            TEST_ASSERT_EQ_INT(101u, packet.body.ls_update.lsas[0].id);
        else
            TEST_ASSERT_EQ_INT(202u, packet.body.ls_update.lsas[0].id);

        libospf_packet_destroy(&packet);
        libospf_outgoing_destroy(&out);
    }

    TEST_ASSERT_EQ_INT(1, seen_if1);
    TEST_ASSERT_EQ_INT(1, seen_if2);

    libospf_engine_destroy(&engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"v3 link lsa body encodes link-local and prefix options",
         test_v3_link_lsa_body_encodes_link_local_and_prefix_options},
        {"v3 link lsa masks partial prefix and zeroes padding",
         test_v3_link_lsa_masks_partial_prefix_and_zeroes_padding},
        {"v3 link lsa rejects null prefix array with count",
         test_v3_link_lsa_rejects_null_prefix_array_with_count},
        {"v3 link lsa rejects invalid prefix length",
         test_v3_link_lsa_rejects_invalid_prefix_length},
        {"v3 link lsa rejects oversized encoded body",
         test_v3_link_lsa_rejects_oversized_encoded_body},
        {"v3 intra-area-prefix lsa references router lsa",
         test_v3_intra_area_prefix_lsa_references_router_lsa},
        {"v3 intra-area-prefix lsa references network lsa",
         test_v3_intra_area_prefix_lsa_references_network_lsa},
        {"v3 intra-area-prefix lsa requires area-scoped reference type",
         test_v3_intra_area_prefix_lsa_requires_area_scoped_reference_type},
        {"v3 link lsas flood only on matching interface",
         test_v3_link_lsas_flood_only_on_matching_interface},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
