#include "test_main.h"
#include "internal.h"
#include "fixtures/alloc_tracker.h"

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

static void test_v3_link_lsa_encodes_default_prefix_without_prefix_bytes(void)
{
    static const uint8_t link_local[16] = {
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x53, 0x01,
    };
    test_v3_prefix_t prefix;
    libospf_lsa_t lsa;

    set_prefix(&prefix, 0u, 0x20, 1u, 0x20);
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v3_link_lsa(0x02020202u, 77u, 9u, 0x000013u,
                                      link_local, &prefix, 1u, &lsa));

    TEST_ASSERT_EQ_SIZE(28u, lsa.body_len);
    TEST_ASSERT_EQ_INT(1u, get_be32(lsa.body + 20));
    TEST_ASSERT_EQ_INT(0u, lsa.body[24]);
    TEST_ASSERT_EQ_INT(0x20u, lsa.body[25]);
    TEST_ASSERT_EQ_INT(1u, get_be16(lsa.body + 26));

    libospf_lsa_destroy(&lsa);
}

static void test_v3_network_lsa_attached_router_boundaries(void)
{
    ospf_interface_t iface;
    libospf_lsa_t lsa;
    static uint32_t too_many_routers[16379];
    const uint32_t routers[] = {0x02020202u, 0x03030303u};

    memset(&iface, 0, sizeof(iface));
    iface.config.interface_id = 77u;
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v3_network_lsa(0x01010101u, &iface, NULL, 0u,
                                         &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_3, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NETWORK, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, lsa.scope);
    TEST_ASSERT_EQ_INT(77u, lsa.id);
    TEST_ASSERT_EQ_INT(0x01010101u, lsa.adv_router);
    TEST_ASSERT_EQ_SIZE(4u, lsa.body_len);
    TEST_ASSERT_EQ_INT(0u, get_be32(lsa.body));
    libospf_lsa_destroy(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_build_v3_network_lsa(0x01010101u, &iface, routers, 2u,
                                         &lsa));
    TEST_ASSERT_EQ_SIZE(12u, lsa.body_len);
    TEST_ASSERT_EQ_INT(0u, get_be32(lsa.body));
    TEST_ASSERT_EQ_INT(0x02020202u, get_be32(lsa.body + 4));
    TEST_ASSERT_EQ_INT(0x03030303u, get_be32(lsa.body + 8));
    libospf_lsa_destroy(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_network_lsa(0x01010101u, &iface, NULL, 1u,
                                         &lsa));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_network_lsa(0x01010101u, NULL, routers, 2u,
                                         &lsa));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_network_lsa(
            0x01010101u, &iface, too_many_routers,
            sizeof(too_many_routers) / sizeof(too_many_routers[0]), &lsa));

    libospf_lsa_destroy(&lsa);
}

static void test_v3_link_lsa_rejects_null_output_lsa(void)
{
    static const uint8_t link_local[16] = {
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x53, 0x01,
    };

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_link_lsa(0x02020202u, 77u, 9u, 0x000013u,
                                      link_local, NULL, 0u, NULL));
}

static void test_v3_link_lsa_rejects_null_link_local_address(void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_link_lsa(0x02020202u, 77u, 9u, 0x000013u,
                                      NULL, NULL, 0u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_destroy(&lsa);
}

static void test_v3_link_lsa_rejects_options_above_24_bits(void)
{
    static const uint8_t link_local[16] = {
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x53, 0x01,
    };
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_link_lsa(0x02020202u, 77u, 9u, 0x01000000u,
                                      link_local, NULL, 0u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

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

static void test_v3_intra_area_prefix_lsa_rejects_null_output_lsa(void)
{
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_intra_area_prefix_lsa(
            0x02020202u, 0u, 0x2001u, 0u, 0x02020202u, NULL, 0u, NULL));
}

static void test_v3_intra_area_prefix_lsa_rejects_prefix_count_above_uint16(
    void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_intra_area_prefix_lsa(
            0x02020202u, 0u, 0x2001u, 0u, 0x02020202u, NULL, 65536u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_destroy(&lsa);
}

static void test_v3_intra_area_prefix_lsa_rejects_null_prefix_array_with_count(
    void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_intra_area_prefix_lsa(
            0x02020202u, 0u, 0x2001u, 0u, 0x02020202u, NULL, 1u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_destroy(&lsa);
}

static void test_v3_intra_area_prefix_lsa_rejects_invalid_prefix_length(void)
{
    test_v3_prefix_t prefix;
    libospf_lsa_t lsa;

    set_prefix(&prefix, 129u, 0x20, 7, 0x20);
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_intra_area_prefix_lsa(
            0x02020202u, 0u, 0x2001u, 0u, 0x02020202u, &prefix, 1u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_destroy(&lsa);
}

static void test_v3_intra_area_prefix_lsa_rejects_oversized_encoded_body(void)
{
    static test_v3_prefix_t prefixes[3277];
    libospf_lsa_t lsa;

    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++)
        set_prefix(&prefixes[i], 128u, 0x20, 7, 0x20);
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        ospf_origin_build_v3_intra_area_prefix_lsa(
            0x02020202u, 0u, 0x2001u, 0u, 0x02020202u, prefixes,
            sizeof(prefixes) / sizeof(prefixes[0]), &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_destroy(&lsa);
}

static void test_v3_origin_builders_report_allocation_failure(void)
{
    static const uint8_t link_local[16] = {
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x53, 0x01,
    };
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    ospf_interface_t iface;
    test_v3_prefix_t prefix;
    libospf_lsa_t lsa;

    alloc_tracker_reset(&tracker);
    tracker.fail_after = 1;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;

    memset(&iface, 0, sizeof(iface));
    iface.id = 7u;
    iface.config.interface_id = 77u;
    iface.config.type = LIBOSPF_IF_POINT_TO_POINT;
    iface.config.cost = 10u;
    iface.config.ipv6_prefix.family = LIBOSPF_ADDR_FAMILY_IPV6;
    iface.config.ipv6_prefix.bytes.ipv6[0] = 0x20;
    iface.config.ipv6_prefix.bytes.ipv6[1] = 0x01;
    iface.config.ipv6_prefix_len = 64u;
    set_prefix(&prefix, 64u, 0x20u, 7u, 0x20u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_NOMEM,
        ospf_origin_build_v3_router_lsa(0x02020202u, &iface, NULL, 0u,
                                        &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM,
                       ospf_origin_build_v3_network_lsa(0x02020202u, &iface,
                                                        NULL, 0u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_NOMEM,
        ospf_origin_build_v3_link_lsa(0x02020202u, 77u, 9u, 0x000013u,
                                      link_local, &prefix, 1u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_NOMEM,
        ospf_origin_build_v3_intra_area_prefix_lsa(
            0x02020202u, 0u, 0x2001u, 0u, 0x02020202u, &prefix, 1u,
            &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_NOMEM,
        ospf_origin_build_v3_intra_area_prefix_lsa_for_iface(
            0x02020202u, &iface, 0x2001u, 0u, 0x02020202u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);

    libospf_allocator_reset();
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

    installed1 = libospf_lsdb_lookup(&impl->interfaces[0].link_lsdb,
                                     LIBOSPF_LSA_SCOPE_LINK,
                                     LIBOSPF_LSA_V3_LINK, 101u,
                                     0x02020202u);
    installed2 = libospf_lsdb_lookup(&impl->interfaces[1].link_lsdb,
                                     LIBOSPF_LSA_SCOPE_LINK,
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

static void test_v3_link_lsas_with_same_id_coexist_per_interface(void)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    libospf_if_id_t if1 = 0;
    libospf_if_id_t if2 = 0;
    const libospf_lsa_t *installed1;
    const libospf_lsa_t *installed2;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 77u;
    if_cfg.priority = 3u;
    if_cfg.rxmt_interval_ms = 5000u;
    set_link_local(&if_cfg.tx_src, 0x01);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if1));

    set_link_local(&if_cfg.tx_src, 0x02);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if2));

    impl = engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    installed1 = libospf_lsdb_lookup(&impl->interfaces[0].link_lsdb,
                                     LIBOSPF_LSA_SCOPE_LINK,
                                     LIBOSPF_LSA_V3_LINK, 77u,
                                     0x02020202u);
    installed2 = libospf_lsdb_lookup(&impl->interfaces[1].link_lsdb,
                                     LIBOSPF_LSA_SCOPE_LINK,
                                     LIBOSPF_LSA_V3_LINK, 77u,
                                     0x02020202u);
    TEST_ASSERT(installed1 != NULL);
    TEST_ASSERT(installed2 != NULL);
    TEST_ASSERT(installed1 != installed2);
    TEST_ASSERT_MEM_EQ(impl->interfaces[0].config.tx_src.bytes.ipv6,
                       installed1->body + 4, 16u);
    TEST_ASSERT_MEM_EQ(impl->interfaces[1].config.tx_src.bytes.ipv6,
                       installed2->body + 4, 16u);

    libospf_engine_destroy(&engine);
}

static void test_v3_router_lsa_rejects_null_inputs(void)
{
    ospf_interface_t iface;
    libospf_lsa_t lsa;

    memset(&iface, 0, sizeof(iface));
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_build_v3_router_lsa(
                           0x02020202u, NULL, NULL, 0u, &lsa));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0u, lsa.body_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_origin_build_v3_router_lsa(
                           0x02020202u, &iface, NULL, 0u, NULL));

    libospf_lsa_destroy(&lsa);
}

static void test_v3_router_lsa_dr_originates_transit_link_to_self_network(void)
{
    ospf_interface_t iface;
    ospf_neighbor_t neighbor;
    libospf_lsa_t lsa;
    const uint8_t *link;

    memset(&iface, 0, sizeof(iface));
    iface.id = 9u;
    iface.config.type = LIBOSPF_IF_BROADCAST;
    iface.config.interface_id = 300u;
    iface.config.cost = 7u;
    iface.state = LIBOSPF_INTERFACE_DR;

    memset(&neighbor, 0, sizeof(neighbor));
    neighbor.if_id = iface.id;
    neighbor.router_id = 0x01010101u;
    neighbor.state = LIBOSPF_NEIGHBOR_FULL;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_build_v3_router_lsa(
                           0x02020202u, &iface, &neighbor, 1u, &lsa));

    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_3, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, lsa.scope);
    TEST_ASSERT_EQ_INT(0x2001u, lsa.raw_type);
    TEST_ASSERT_EQ_INT(0u, lsa.id);
    TEST_ASSERT_EQ_INT(0x02020202u, lsa.adv_router);
    TEST_ASSERT_EQ_SIZE(20u, lsa.body_len);
    link = lsa.body + 4u;
    TEST_ASSERT_EQ_INT(2u, link[0]);
    TEST_ASSERT_EQ_INT(7u, get_be16(link + 2u));
    TEST_ASSERT_EQ_INT(300u, get_be32(link + 4u));
    TEST_ASSERT_EQ_INT(300u, get_be32(link + 8u));
    TEST_ASSERT_EQ_INT(0x02020202u, get_be32(link + 12u));

    libospf_lsa_destroy(&lsa);
}

static void test_v3_router_lsa_originates_for_full_p2p_neighbor(void)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_if_id_t if_id = 0;
    const libospf_lsa_t *router_lsa;
    const uint8_t *link;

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
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    drain_outgoing(&engine);
    impl = engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    area = ospf_area_find(impl, 0);
    TEST_ASSERT(area != NULL);
    router_lsa = libospf_lsdb_lookup_raw_type(
        &area->lsdb, LIBOSPF_LSA_SCOPE_AREA, 0x2001u, 0u, cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, router_lsa->type);
    TEST_ASSERT_EQ_SIZE(20u, router_lsa->body_len);
    link = router_lsa->body + 4u;
    TEST_ASSERT_EQ_INT(1u, link[0]);
    TEST_ASSERT_EQ_INT(12u, get_be16(link + 2u));
    TEST_ASSERT_EQ_INT(100u, get_be32(link + 4u));
    TEST_ASSERT_EQ_INT(0u, get_be32(link + 8u));
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(link + 12u));

    libospf_engine_destroy(&engine);
}

static void test_v3_router_lsa_aggregates_same_area_interfaces(void)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_if_id_t if1 = 0;
    libospf_if_id_t if2 = 0;
    const libospf_lsa_t *router_lsa;
    const uint8_t *link1;
    const uint8_t *link2;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 100u;
    if_cfg.cost = 11u;
    if_cfg.rxmt_interval_ms = 5000u;
    set_link_local(&if_cfg.tx_src, 0x02);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if1));

    if_cfg.interface_id = 200u;
    if_cfg.cost = 22u;
    set_link_local(&if_cfg.tx_src, 0x03);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if2));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if1, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if2, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    drain_outgoing(&engine);
    impl = engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    area = ospf_area_find(impl, 0);
    TEST_ASSERT(area != NULL);
    router_lsa = libospf_lsdb_lookup_raw_type(
        &area->lsdb, LIBOSPF_LSA_SCOPE_AREA, 0x2001u, 0u, cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT_EQ_SIZE(36u, router_lsa->body_len);

    link1 = router_lsa->body + 4u;
    TEST_ASSERT_EQ_INT(1u, link1[0]);
    TEST_ASSERT_EQ_INT(11u, get_be16(link1 + 2u));
    TEST_ASSERT_EQ_INT(100u, get_be32(link1 + 4u));
    TEST_ASSERT_EQ_INT(0u, get_be32(link1 + 8u));
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(link1 + 12u));

    link2 = router_lsa->body + 20u;
    TEST_ASSERT_EQ_INT(1u, link2[0]);
    TEST_ASSERT_EQ_INT(22u, get_be16(link2 + 2u));
    TEST_ASSERT_EQ_INT(200u, get_be32(link2 + 4u));
    TEST_ASSERT_EQ_INT(0u, get_be32(link2 + 8u));
    TEST_ASSERT_EQ_INT(0x03030303u, get_be32(link2 + 12u));

    libospf_engine_destroy(&engine);
}

static void test_v3_router_lsa_virtual_link_includes_only_full_neighbors(void)
{
    ospf_interface_t iface;
    ospf_neighbor_t neighbors[3];
    libospf_lsa_t lsa;
    const uint8_t *link;

    memset(&iface, 0, sizeof(iface));
    iface.id = 7u;
    iface.config.type = LIBOSPF_IF_VIRTUAL_LINK;
    iface.config.interface_id = 700u;
    iface.config.cost = 13u;

    memset(neighbors, 0, sizeof(neighbors));
    neighbors[0].if_id = iface.id;
    neighbors[0].router_id = 0x01010101u;
    neighbors[0].state = LIBOSPF_NEIGHBOR_FULL;
    neighbors[1].if_id = iface.id;
    neighbors[1].router_id = 0x03030303u;
    neighbors[1].state = LIBOSPF_NEIGHBOR_TWO_WAY;
    neighbors[2].if_id = 99u;
    neighbors[2].router_id = 0x04040404u;
    neighbors[2].state = LIBOSPF_NEIGHBOR_FULL;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_build_v3_router_lsa(
                           0x02020202u, &iface, neighbors, 3u, &lsa));

    TEST_ASSERT_EQ_SIZE(20u, lsa.body_len);
    link = lsa.body + 4u;
    TEST_ASSERT_EQ_INT(1u, link[0]);
    TEST_ASSERT_EQ_INT(13u, get_be16(link + 2u));
    TEST_ASSERT_EQ_INT(700u, get_be32(link + 4u));
    TEST_ASSERT_EQ_INT(0u, get_be32(link + 8u));
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(link + 12u));

    libospf_lsa_destroy(&lsa);
}

static void test_v3_network_lsa_originates_for_dr_with_full_neighbor(void)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_if_id_t if_id = 0;
    const libospf_lsa_t *network_lsa;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 300u;
    if_cfg.priority = 1u;
    if_cfg.rxmt_interval_ms = 5000u;
    set_link_local(&if_cfg.tx_src, 0x02);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    impl = engine.impl;
    impl->interfaces[0].state = LIBOSPF_INTERFACE_DR;
    impl->interfaces[0].designated_router = cfg.router_id;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    drain_outgoing(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    area = ospf_area_find(impl, 0);
    TEST_ASSERT(area != NULL);
    network_lsa = libospf_lsdb_lookup_raw_type(
        &area->lsdb, LIBOSPF_LSA_SCOPE_AREA, 0x2002u, 300u, cfg.router_id);
    TEST_ASSERT(network_lsa != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NETWORK, network_lsa->type);
    TEST_ASSERT_EQ_SIZE(12u, network_lsa->body_len);
    TEST_ASSERT_EQ_INT(cfg.router_id, get_be32(network_lsa->body + 4u));
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(network_lsa->body + 8u));

    libospf_engine_destroy(&engine);
}

static void test_v3_router_lsa_transit_link_points_to_dr(void)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_if_id_t if_id = 0;
    const libospf_lsa_t *router_lsa;
    const uint8_t *link;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 300u;
    if_cfg.cost = 7u;
    if_cfg.priority = 1u;
    if_cfg.rxmt_interval_ms = 5000u;
    set_link_local(&if_cfg.tx_src, 0x02);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    impl = engine.impl;
    impl->interfaces[0].state = LIBOSPF_INTERFACE_DROTHER;
    impl->interfaces[0].designated_router = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    impl->neighbors[0].interface_id = 900u;

    drain_events(&engine);
    drain_outgoing(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    area = ospf_area_find(impl, 0);
    TEST_ASSERT(area != NULL);
    router_lsa = libospf_lsdb_lookup_raw_type(
        &area->lsdb, LIBOSPF_LSA_SCOPE_AREA, 0x2001u, 0u, cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);
    TEST_ASSERT_EQ_SIZE(20u, router_lsa->body_len);
    link = router_lsa->body + 4u;
    TEST_ASSERT_EQ_INT(2u, link[0]);
    TEST_ASSERT_EQ_INT(7u, get_be16(link + 2u));
    TEST_ASSERT_EQ_INT(300u, get_be32(link + 4u));
    TEST_ASSERT_EQ_INT(900u, get_be32(link + 8u));
    TEST_ASSERT_EQ_INT(0x01010101u, get_be32(link + 12u));

    libospf_engine_destroy(&engine);
}

static void test_v3_router_lsa_uses_default_metric_for_zero_cost(void)
{
    ospf_interface_t iface;
    ospf_neighbor_t neighbor;
    libospf_lsa_t lsa;
    const uint8_t *link;

    memset(&iface, 0, sizeof(iface));
    iface.id = 9u;
    iface.config.type = LIBOSPF_IF_POINT_TO_POINT;
    iface.config.interface_id = 300u;
    iface.config.cost = 0u;

    memset(&neighbor, 0, sizeof(neighbor));
    neighbor.if_id = iface.id;
    neighbor.router_id = 0x01010101u;
    neighbor.state = LIBOSPF_NEIGHBOR_FULL;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_build_v3_router_lsa(
                           0x02020202u, &iface, &neighbor, 1u, &lsa));

    TEST_ASSERT_EQ_SIZE(20u, lsa.body_len);
    link = lsa.body + 4u;
    TEST_ASSERT_EQ_INT(10u, get_be16(link + 2u));

    libospf_lsa_destroy(&lsa);
}

static void test_v3_router_lsa_clamps_metric_to_uint16(void)
{
    ospf_interface_t iface;
    ospf_neighbor_t neighbor;
    libospf_lsa_t lsa;
    const uint8_t *link;

    memset(&iface, 0, sizeof(iface));
    iface.id = 9u;
    iface.config.type = LIBOSPF_IF_POINT_TO_POINT;
    iface.config.interface_id = 300u;
    iface.config.cost = 70000u;

    memset(&neighbor, 0, sizeof(neighbor));
    neighbor.if_id = iface.id;
    neighbor.router_id = 0x01010101u;
    neighbor.state = LIBOSPF_NEIGHBOR_FULL;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_build_v3_router_lsa(
                           0x02020202u, &iface, &neighbor, 1u, &lsa));

    TEST_ASSERT_EQ_SIZE(20u, lsa.body_len);
    link = lsa.body + 4u;
    TEST_ASSERT_EQ_INT(65535u, get_be16(link + 2u));

    libospf_lsa_destroy(&lsa);
}

static void test_v3_intra_area_prefix_originates_for_interface_prefix(void)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_if_id_t if_id = 0;
    const libospf_lsa_t *prefix_lsa;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 100u;
    if_cfg.cost = 9u;
    if_cfg.rxmt_interval_ms = 5000u;
    set_link_local(&if_cfg.tx_src, 0x02);
    if_cfg.ipv6_prefix.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.ipv6_prefix.bytes.ipv6[0] = 0x20u;
    if_cfg.ipv6_prefix.bytes.ipv6[1] = 0x01u;
    if_cfg.ipv6_prefix.bytes.ipv6[2] = 0x0du;
    if_cfg.ipv6_prefix.bytes.ipv6[3] = 0xb8u;
    if_cfg.ipv6_prefix.bytes.ipv6[15] = 0xffu;
    if_cfg.ipv6_prefix_len = 64u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    drain_events(&engine);
    drain_outgoing(&engine);
    impl = engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    area = ospf_area_find(impl, 0);
    TEST_ASSERT(area != NULL);
    prefix_lsa = libospf_lsdb_lookup_raw_type(
        &area->lsdb, LIBOSPF_LSA_SCOPE_AREA, 0x2009u, 100u, cfg.router_id);
    TEST_ASSERT(prefix_lsa != NULL);
    TEST_ASSERT_EQ_SIZE(24u, prefix_lsa->body_len);
    TEST_ASSERT_EQ_INT(1u, get_be16(prefix_lsa->body));
    TEST_ASSERT_EQ_INT(0x2001u, get_be16(prefix_lsa->body + 2u));
    TEST_ASSERT_EQ_INT(0u, get_be32(prefix_lsa->body + 4u));
    TEST_ASSERT_EQ_INT(cfg.router_id, get_be32(prefix_lsa->body + 8u));
    TEST_ASSERT_EQ_INT(64u, prefix_lsa->body[12]);
    TEST_ASSERT_EQ_INT(9u, get_be16(prefix_lsa->body + 14u));
    TEST_ASSERT_EQ_INT(0u, prefix_lsa->body[20]);
    TEST_ASSERT_EQ_INT(0u, prefix_lsa->body[21]);
    TEST_ASSERT_EQ_INT(0u, prefix_lsa->body[22]);
    TEST_ASSERT_EQ_INT(0u, prefix_lsa->body[23]);

    libospf_engine_destroy(&engine);
}

static void test_v3_broadcast_dr_prefix_references_network_lsa(void)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_if_id_t if_id = 0;
    const libospf_lsa_t *prefix_lsa;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 300u;
    if_cfg.cost = 17u;
    if_cfg.priority = 1u;
    if_cfg.rxmt_interval_ms = 5000u;
    set_link_local(&if_cfg.tx_src, 0x02);
    if_cfg.ipv6_prefix.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.ipv6_prefix.bytes.ipv6[0] = 0x20u;
    if_cfg.ipv6_prefix.bytes.ipv6[1] = 0x01u;
    if_cfg.ipv6_prefix.bytes.ipv6[2] = 0x0du;
    if_cfg.ipv6_prefix.bytes.ipv6[3] = 0xb8u;
    if_cfg.ipv6_prefix_len = 64u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    impl = engine.impl;
    impl->interfaces[0].state = LIBOSPF_INTERFACE_DR;
    impl->interfaces[0].designated_router = cfg.router_id;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    drain_outgoing(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    area = ospf_area_find(impl, 0);
    TEST_ASSERT(area != NULL);
    prefix_lsa = libospf_lsdb_lookup_raw_type(
        &area->lsdb, LIBOSPF_LSA_SCOPE_AREA, 0x2009u, 300u, cfg.router_id);
    TEST_ASSERT(prefix_lsa != NULL);
    TEST_ASSERT_EQ_INT(0x2002u, get_be16(prefix_lsa->body + 2u));
    TEST_ASSERT_EQ_INT(300u, get_be32(prefix_lsa->body + 4u));
    TEST_ASSERT_EQ_INT(cfg.router_id, get_be32(prefix_lsa->body + 8u));
    TEST_ASSERT_EQ_INT(17u, get_be16(prefix_lsa->body + 14u));

    libospf_engine_destroy(&engine);
}

static void test_v3_drother_without_reachable_dr_suppresses_router_lsa(void)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 300u;
    if_cfg.cost = 7u;
    if_cfg.priority = 1u;
    if_cfg.rxmt_interval_ms = 5000u;
    set_link_local(&if_cfg.tx_src, 0x02);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    impl = engine.impl;
    impl->interfaces[0].state = LIBOSPF_INTERFACE_DROTHER;
    impl->interfaces[0].designated_router = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));

    drain_events(&engine);
    drain_outgoing(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));

    area = ospf_area_find(impl, 0);
    TEST_ASSERT(area != NULL);
    TEST_ASSERT(libospf_lsdb_lookup_raw_type(&area->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                             0x2001u, 0u,
                                             cfg.router_id) == NULL);

    libospf_engine_destroy(&engine);
}

static void test_v3_interface_remove_flushes_intra_area_prefix(void)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_engine_t engine;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_if_id_t if_id = 0;
    const libospf_lsa_t *prefix_lsa;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 100u;
    if_cfg.cost = 9u;
    if_cfg.rxmt_interval_ms = 5000u;
    set_link_local(&if_cfg.tx_src, 0x02);
    if_cfg.ipv6_prefix.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.ipv6_prefix.bytes.ipv6[0] = 0x20u;
    if_cfg.ipv6_prefix.bytes.ipv6[1] = 0x01u;
    if_cfg.ipv6_prefix.bytes.ipv6[2] = 0x0du;
    if_cfg.ipv6_prefix.bytes.ipv6[3] = 0xb8u;
    if_cfg.ipv6_prefix_len = 64u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    drain_events(&engine);
    drain_outgoing(&engine);
    impl = engine.impl;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_origin_refresh_self_lsas(impl));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_interface_remove(impl, if_id));

    area = ospf_area_find(impl, 0);
    TEST_ASSERT(area != NULL);
    prefix_lsa = libospf_lsdb_lookup_raw_type(
        &area->lsdb, LIBOSPF_LSA_SCOPE_AREA, 0x2009u, 100u, cfg.router_id);
    TEST_ASSERT(prefix_lsa != NULL);
    TEST_ASSERT_EQ_INT(3600u, prefix_lsa->age);

    libospf_engine_destroy(&engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"v3 link lsa body encodes link-local and prefix options",
         test_v3_link_lsa_body_encodes_link_local_and_prefix_options},
        {"v3 link lsa masks partial prefix and zeroes padding",
         test_v3_link_lsa_masks_partial_prefix_and_zeroes_padding},
        {"v3 link lsa encodes default prefix without prefix bytes",
         test_v3_link_lsa_encodes_default_prefix_without_prefix_bytes},
        {"v3 network lsa attached router boundaries",
         test_v3_network_lsa_attached_router_boundaries},
        {"v3 link lsa rejects null output lsa",
         test_v3_link_lsa_rejects_null_output_lsa},
        {"v3 link lsa rejects null link-local address",
         test_v3_link_lsa_rejects_null_link_local_address},
        {"v3 link lsa rejects options above 24 bits",
         test_v3_link_lsa_rejects_options_above_24_bits},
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
        {"v3 intra-area-prefix lsa rejects null output lsa",
         test_v3_intra_area_prefix_lsa_rejects_null_output_lsa},
        {"v3 intra-area-prefix lsa rejects prefix count above uint16",
         test_v3_intra_area_prefix_lsa_rejects_prefix_count_above_uint16},
        {"v3 intra-area-prefix lsa rejects null prefix array with count",
         test_v3_intra_area_prefix_lsa_rejects_null_prefix_array_with_count},
        {"v3 intra-area-prefix lsa rejects invalid prefix length",
         test_v3_intra_area_prefix_lsa_rejects_invalid_prefix_length},
        {"v3 intra-area-prefix lsa rejects oversized encoded body",
         test_v3_intra_area_prefix_lsa_rejects_oversized_encoded_body},
        {"v3 origin builders report allocation failure",
         test_v3_origin_builders_report_allocation_failure},
        {"v3 link lsas flood only on matching interface",
         test_v3_link_lsas_flood_only_on_matching_interface},
        {"v3 link LSAs with same id coexist per interface",
         test_v3_link_lsas_with_same_id_coexist_per_interface},
        {"v3 Router-LSA rejects null inputs",
         test_v3_router_lsa_rejects_null_inputs},
        {"v3 Router-LSA DR originates transit link to self network",
         test_v3_router_lsa_dr_originates_transit_link_to_self_network},
        {"v3 Router-LSA originates for full P2P neighbor",
         test_v3_router_lsa_originates_for_full_p2p_neighbor},
        {"v3 Router-LSA aggregates same-area interfaces",
         test_v3_router_lsa_aggregates_same_area_interfaces},
        {"v3 Router-LSA virtual link includes only full neighbors",
         test_v3_router_lsa_virtual_link_includes_only_full_neighbors},
        {"v3 Network-LSA originates for DR with full neighbor",
         test_v3_network_lsa_originates_for_dr_with_full_neighbor},
        {"v3 Router-LSA transit link points to DR",
         test_v3_router_lsa_transit_link_points_to_dr},
        {"v3 Router-LSA uses default metric for zero cost",
         test_v3_router_lsa_uses_default_metric_for_zero_cost},
        {"v3 Router-LSA clamps metric to uint16",
         test_v3_router_lsa_clamps_metric_to_uint16},
        {"v3 intra-area-prefix originates for interface prefix",
         test_v3_intra_area_prefix_originates_for_interface_prefix},
        {"v3 broadcast DR prefix references Network-LSA",
         test_v3_broadcast_dr_prefix_references_network_lsa},
        {"v3 DROther without reachable DR suppresses Router-LSA",
         test_v3_drother_without_reachable_dr_suppresses_router_lsa},
        {"v3 interface remove flushes intra-area-prefix",
         test_v3_interface_remove_flushes_intra_area_prefix},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
