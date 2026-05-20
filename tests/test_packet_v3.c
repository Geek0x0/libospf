#include <libospf/packet.h>

#include "fixtures/ospf_packets.h"
#include "test_main.h"

static const uint8_t test_v3_src[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0,
                                        0,    0,    0, 0, 0, 0, 0, 1};
static const uint8_t test_v3_dst[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0,
                                        0,    0,    0, 0, 0, 0, 0, 5};

static void test_put_u16(uint8_t *buf, uint16_t value)
{
    buf[0] = (uint8_t)(value >> 8);
    buf[1] = (uint8_t)value;
}

static void test_put_u32(uint8_t *buf, uint32_t value)
{
    buf[0] = (uint8_t)(value >> 24);
    buf[1] = (uint8_t)(value >> 16);
    buf[2] = (uint8_t)(value >> 8);
    buf[3] = (uint8_t)value;
}

static uint16_t test_checksum_v3(const uint8_t *buf, size_t len)
{
    uint32_t sum;
    size_t i;

    sum = 0;
    for (i = 0; i < len; i += 2) {
        uint8_t high;
        uint8_t low;
        uint16_t word;

        high = (i == 12u || i == 13u) ? 0 : buf[i];
        low = 0;
        if (i + 1u < len)
            low = (i + 1u == 12u || i + 1u == 13u) ? 0 : buf[i + 1u];

        word = (uint16_t)(((uint16_t)high << 8) | low);
        sum += word;
        while ((sum >> 16) != 0)
            sum = (sum & 0xffffU) + (sum >> 16);
    }

    return (uint16_t)(~sum & 0xffffU);
}

static uint16_t test_checksum_v3_pseudo(const uint8_t src[16],
                                        const uint8_t dst[16],
                                        const uint8_t *buf, size_t len)
{
    uint32_t sum;
    size_t i;
    uint8_t pseudo[40];

    memset(pseudo, 0, sizeof(pseudo));
    memcpy(pseudo, src, 16);
    memcpy(pseudo + 16, dst, 16);
    test_put_u32(pseudo + 32, (uint32_t)len);
    pseudo[39] = 89;

    sum = 0;
    for (i = 0; i < sizeof(pseudo); i += 2) {
        uint16_t word = (uint16_t)(((uint16_t)pseudo[i] << 8) | pseudo[i + 1]);

        sum += word;
        while ((sum >> 16) != 0)
            sum = (sum & 0xffffU) + (sum >> 16);
    }

    for (i = 0; i < len; i += 2) {
        uint8_t high;
        uint8_t low;
        uint16_t word;

        high = (i == 12u || i == 13u) ? 0 : buf[i];
        low = 0;
        if (i + 1u < len)
            low = (i + 1u == 12u || i + 1u == 13u) ? 0 : buf[i + 1u];

        word = (uint16_t)(((uint16_t)high << 8) | low);
        sum += word;
        while ((sum >> 16) != 0)
            sum = (sum & 0xffffU) + (sum >> 16);
    }

    return (uint16_t)(~sum & 0xffffU);
}

static void test_make_v3_context(libospf_packet_io_context_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    ctx->dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(ctx->src.bytes.ipv6, test_v3_src, sizeof(test_v3_src));
    memcpy(ctx->dst.bytes.ipv6, test_v3_dst, sizeof(test_v3_dst));
}

static void test_set_v3_pseudo_checksum(uint8_t *buf, size_t len)
{
    test_put_u16(buf + 12,
                 test_checksum_v3_pseudo(test_v3_src, test_v3_dst, buf, len));
}

static void test_parse_v3_hello(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv3_hello)];
    size_t consumed;

    memcpy(fixture, fixture_ospfv3_hello, sizeof(fixture));
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_3, pkt.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_HELLO, pkt.type);
    TEST_ASSERT_EQ_INT(10, pkt.body.hello.hello_interval);
    TEST_ASSERT_EQ_INT(40, pkt.body.hello.dead_interval);
    TEST_ASSERT_EQ_INT(1, pkt.body.hello.priority);
    libospf_packet_destroy(&pkt);
}

static void test_parse_v3_hello_rfc5340_field_offsets(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[40];
    size_t consumed;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_HELLO;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_put_u32(fixture + 16, 0x10203040u);
    fixture[20] = 7;
    fixture[21] = 0x00;
    fixture[22] = 0x12;
    fixture[23] = 0x34;
    test_put_u16(fixture + 24, 10);
    test_put_u16(fixture + 26, 40);
    test_put_u32(fixture + 28, 0x02020202u);
    test_put_u32(fixture + 32, 0x03030303u);
    test_put_u32(fixture + 36, 0x04040404u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
    TEST_ASSERT_EQ_INT(0x10203040, pkt.body.hello.interface_id);
    TEST_ASSERT_EQ_INT(7, pkt.body.hello.priority);
    TEST_ASSERT_EQ_INT(0x1234, pkt.body.hello.options);
    TEST_ASSERT_EQ_INT(10, pkt.body.hello.hello_interval);
    TEST_ASSERT_EQ_INT(40, pkt.body.hello.dead_interval);
    TEST_ASSERT_EQ_INT(0x02020202, pkt.body.hello.designated_router);
    TEST_ASSERT_EQ_INT(0x03030303, pkt.body.hello.backup_designated_router);
    TEST_ASSERT_EQ_INT(1, pkt.body.hello.neighbor_count);
    TEST_ASSERT_EQ_INT(0x04040404, pkt.body.hello.neighbors[0]);
    libospf_packet_destroy(&pkt);
}

static void test_write_v3_hello_roundtrip(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv3_hello)];
    uint8_t out[64];
    size_t consumed;
    size_t written;

    memcpy(fixture, fixture_ospfv3_hello, sizeof(fixture));
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    consumed = 0;
    written = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), written);
    TEST_ASSERT_MEM_EQ(fixture, out, written);
    libospf_packet_destroy(&pkt);
}

static void test_write_v3_hello_neighbor_after_20_byte_body(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    libospf_packet_t parsed;
    uint32_t neighbors[1];
    uint8_t out[64];
    size_t consumed;
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = 0x01010101U;
    pkt.body.hello.hello_interval = 10;
    pkt.body.hello.dead_interval = 40;
    pkt.body.hello.priority = 1;
    pkt.body.hello.neighbor_count = 1;
    pkt.body.hello.neighbors = neighbors;
    neighbors[0] = 0x01020304U;
    test_make_v3_context(&ctx);

    written = 0;
    memset(out, 0xff, sizeof(out));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(40u, written);
    TEST_ASSERT_EQ_INT(0x01, out[36]);
    TEST_ASSERT_EQ_INT(0x02, out[37]);
    TEST_ASSERT_EQ_INT(0x03, out[38]);
    TEST_ASSERT_EQ_INT(0x04, out[39]);

    consumed = 0;
    libospf_packet_init(&parsed);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &parsed, LIBOSPF_VERSION_3, &ctx, out, written,
                           &consumed));
    TEST_ASSERT_EQ_SIZE(written, consumed);
    TEST_ASSERT_EQ_INT(0, parsed.body.hello.backup_designated_router);
    TEST_ASSERT_EQ_INT(1, parsed.body.hello.neighbor_count);
    TEST_ASSERT_EQ_INT(0x01020304, parsed.body.hello.neighbors[0]);
    libospf_packet_destroy(&parsed);
}

static void test_write_v3_hello_uses_rfc5340_field_offsets(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[40];
    uint32_t neighbors[1];
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = 0x01010101u;
    pkt.body.hello.interface_id = 0x10203040u;
    pkt.body.hello.priority = 7;
    pkt.body.hello.options = 0x1234u;
    pkt.body.hello.hello_interval = 10;
    pkt.body.hello.dead_interval = 40;
    pkt.body.hello.designated_router = 0x02020202u;
    pkt.body.hello.backup_designated_router = 0x03030303u;
    pkt.body.hello.neighbor_count = 1;
    pkt.body.hello.neighbors = neighbors;
    neighbors[0] = 0x04040404u;
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);
    TEST_ASSERT_EQ_INT(0x10, out[16]);
    TEST_ASSERT_EQ_INT(0x20, out[17]);
    TEST_ASSERT_EQ_INT(0x30, out[18]);
    TEST_ASSERT_EQ_INT(0x40, out[19]);
    TEST_ASSERT_EQ_INT(7, out[20]);
    TEST_ASSERT_EQ_INT(0x00, out[21]);
    TEST_ASSERT_EQ_INT(0x12, out[22]);
    TEST_ASSERT_EQ_INT(0x34, out[23]);
    TEST_ASSERT_EQ_INT(0x00, out[24]);
    TEST_ASSERT_EQ_INT(0x0a, out[25]);
    TEST_ASSERT_EQ_INT(0x00, out[26]);
    TEST_ASSERT_EQ_INT(0x28, out[27]);
    TEST_ASSERT_EQ_INT(0x02, out[28]);
    TEST_ASSERT_EQ_INT(0x03, out[32]);
    TEST_ASSERT_EQ_INT(0x04, out[36]);
}

static void test_parse_v3_hello_with_ipv6_pseudo_header_checksum(void)
{
    static const uint8_t src[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0,
                                    0,    0,    0, 0, 0, 0, 0, 1};
    static const uint8_t dst[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0,
                                    0,    0,    0, 0, 0, 0, 0, 5};
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[36];
    size_t consumed;

    memcpy(fixture, fixture_ospfv3_hello, sizeof(fixture));
    test_put_u16(fixture + 12,
                 test_checksum_v3_pseudo(src, dst, fixture, sizeof(fixture)));

    memset(&ctx, 0, sizeof(ctx));
    ctx.src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    ctx.dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(ctx.src.bytes.ipv6, src, sizeof(src));
    memcpy(ctx.dst.bytes.ipv6, dst, sizeof(dst));

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
    libospf_packet_destroy(&pkt);

    test_put_u16(fixture + 12, test_checksum_v3(fixture, sizeof(fixture)));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_CHECKSUM,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
}

static void test_write_v3_hello_with_ipv6_pseudo_header_checksum(void)
{
    static const uint8_t src[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0,
                                    0,    0,    0, 0, 0, 0, 0, 1};
    static const uint8_t dst[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0,
                                    0,    0,    0, 0, 0, 0, 0, 5};
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[36];
    size_t written;

    memset(&ctx, 0, sizeof(ctx));
    ctx.src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    ctx.dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(ctx.src.bytes.ipv6, src, sizeof(src));
    memcpy(ctx.dst.bytes.ipv6, dst, sizeof(dst));

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = 0x01010101u;
    pkt.body.hello.hello_interval = 10;
    pkt.body.hello.dead_interval = 40;
    pkt.body.hello.priority = 1;
    pkt.body.hello.options = 2;

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);
    TEST_ASSERT_EQ_INT(test_checksum_v3_pseudo(src, dst, out, written),
                       (uint16_t)((out[12] << 8) | out[13]));
}

static void test_reject_v3_hello_invalid_neighbor_remainder(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[38];
    size_t consumed;

    memset(fixture, 0, sizeof(fixture));
    memcpy(fixture, fixture_ospfv3_hello, sizeof(fixture_ospfv3_hello));
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    libospf_packet_destroy(&pkt);
}

static void test_reject_v3_hello_body_shorter_than_rfc_minimum(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 19u];
    size_t consumed = 123u;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_HELLO;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_v3_db_desc_minimum_body_roundtrip(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    libospf_packet_t parsed;
    uint8_t out[LIBOSPF_OSPFV3_HEADER_LEN + 12u];
    size_t consumed;
    size_t written;

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_type = LIBOSPF_PACKET_DB_DESC;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.header.instance_id = 3;
    pkt.body.db_desc.interface_mtu = 1500;
    pkt.body.db_desc.options = 0x00a1b2c3u;
    pkt.body.db_desc.flags = 0x07u;
    pkt.body.db_desc.sequence = 0x10203040u;
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);
    TEST_ASSERT_EQ_INT(0x00, out[16]);
    TEST_ASSERT_EQ_INT(0xa1, out[17]);
    TEST_ASSERT_EQ_INT(0xb2, out[18]);
    TEST_ASSERT_EQ_INT(0xc3, out[19]);
    TEST_ASSERT_EQ_INT(0x05, out[20]);
    TEST_ASSERT_EQ_INT(0xdc, out[21]);
    TEST_ASSERT_EQ_INT(0x00, out[22]);
    TEST_ASSERT_EQ_INT(0x07, out[23]);
    TEST_ASSERT_EQ_INT(0x10, out[24]);
    TEST_ASSERT_EQ_INT(0x20, out[25]);
    TEST_ASSERT_EQ_INT(0x30, out[26]);
    TEST_ASSERT_EQ_INT(0x40, out[27]);

    consumed = 0;
    libospf_packet_init(&parsed);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &parsed, LIBOSPF_VERSION_3, &ctx, out, written,
                           &consumed));
    TEST_ASSERT_EQ_SIZE(written, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, parsed.type);
    TEST_ASSERT_EQ_INT(1500, parsed.body.db_desc.interface_mtu);
    TEST_ASSERT_EQ_INT(0x00a1b2c3, parsed.body.db_desc.options);
    TEST_ASSERT_EQ_INT(0x07, parsed.body.db_desc.flags);
    TEST_ASSERT_EQ_INT(0x10203040, parsed.body.db_desc.sequence);
    TEST_ASSERT(parsed.raw_body == NULL);
    TEST_ASSERT_EQ_SIZE(0, parsed.raw_body_len);
    libospf_packet_destroy(&parsed);
}

static void test_reject_v3_db_desc_short_body(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 11u];
    size_t consumed;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_DB_DESC;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    libospf_packet_destroy(&pkt);
}

static void test_v3_db_desc_preserves_lsa_header_bytes(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    libospf_packet_t parsed;
    uint8_t raw_body[20];
    uint8_t out[LIBOSPF_OSPFV3_HEADER_LEN + 12u + sizeof(raw_body)];
    size_t consumed = 0;
    size_t written = 0;

    memset(raw_body, 0, sizeof(raw_body));
    raw_body[2] = 0x20;
    raw_body[3] = LIBOSPF_LSA_ROUTER;
    test_put_u32(raw_body + 4, 0x01020304u);
    test_put_u32(raw_body + 8, 0x05060708u);
    test_put_u32(raw_body + 12, 0x80000001u);
    test_put_u16(raw_body + 18, 20u);

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_type = LIBOSPF_PACKET_DB_DESC;
    pkt.header.router_id = 0x01010101u;
    pkt.body.db_desc.interface_mtu = 1500;
    pkt.body.db_desc.options = 0x00010203u;
    pkt.body.db_desc.flags = 0x03u;
    pkt.body.db_desc.sequence = 0x10203040u;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    test_make_v3_context(&ctx);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);

    libospf_packet_init(&parsed);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &parsed, LIBOSPF_VERSION_3, &ctx, out, written,
                           &consumed));
    TEST_ASSERT_EQ_SIZE(written, consumed);
    TEST_ASSERT_EQ_SIZE(sizeof(raw_body), parsed.raw_body_len);
    TEST_ASSERT_MEM_EQ(raw_body, parsed.raw_body, sizeof(raw_body));
    libospf_packet_destroy(&parsed);
}

static void test_reject_v3_db_desc_partial_lsa_header(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 12u + 19u];
    size_t consumed = 123u;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_DB_DESC;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_put_u32(fixture + 16, 0x00010203u);
    test_put_u16(fixture + 20, 1500u);
    fixture[23] = 0x03u;
    test_put_u32(fixture + 24, 0x10203040u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_v3_ls_request_roundtrip_preserves_requested_lsas(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    libospf_packet_t parsed;
    libospf_ls_request_entry_t requests[2];
    uint8_t out[LIBOSPF_OSPFV3_HEADER_LEN + 24u];
    size_t consumed;
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_REQ;
    pkt.raw_type = LIBOSPF_PACKET_LS_REQ;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.body.ls_req.request_count = 2;
    pkt.body.ls_req.requests = requests;
    requests[0].type = 0x2001u;
    requests[0].id = 0x01020304u;
    requests[0].adv_router = 0x05060708u;
    requests[1].type = 0x2009u;
    requests[1].id = 0x0a0b0c0du;
    requests[1].adv_router = 0x0e0f1011u;
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);

    consumed = 0;
    libospf_packet_init(&parsed);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &parsed, LIBOSPF_VERSION_3, &ctx, out, written,
                           &consumed));
    TEST_ASSERT_EQ_SIZE(written, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_REQ, parsed.type);
    TEST_ASSERT_EQ_SIZE(2, parsed.body.ls_req.request_count);
    TEST_ASSERT_EQ_INT(0x2001, parsed.body.ls_req.requests[0].type);
    TEST_ASSERT_EQ_INT(0x01020304, parsed.body.ls_req.requests[0].id);
    TEST_ASSERT_EQ_INT(0x05060708, parsed.body.ls_req.requests[0].adv_router);
    TEST_ASSERT_EQ_INT(0x2009, parsed.body.ls_req.requests[1].type);
    TEST_ASSERT_EQ_INT(0x0a0b0c0d, parsed.body.ls_req.requests[1].id);
    TEST_ASSERT_EQ_INT(0x0e0f1011, parsed.body.ls_req.requests[1].adv_router);
    libospf_packet_destroy(&parsed);
}

static void test_parse_v3_ls_request_empty_body(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN];
    size_t consumed = 0;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_REQ;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
    TEST_ASSERT_EQ_SIZE(0, pkt.body.ls_req.request_count);
    TEST_ASSERT(pkt.body.ls_req.requests == NULL);
    libospf_packet_destroy(&pkt);
}

static void test_v3_ls_update_roundtrip_preserves_lsa_count_and_body(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    libospf_packet_t parsed;
    libospf_lsa_t lsa;
    uint8_t body[4] = {0x01u, 0x02u, 0x03u, 0x04u};
    uint8_t out[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 24u];
    size_t consumed;
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    libospf_lsa_init(&lsa);
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = 0x01010101u;
    pkt.body.ls_update.lsa_count = 1;
    pkt.body.ls_update.lsas = &lsa;
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.age = 1;
    lsa.id = 0x01020304u;
    lsa.adv_router = 0x05060708u;
    lsa.sequence = 0x80000001u;
    lsa.checksum = 0x1234u;
    lsa.length = 24;
    lsa.body = body;
    lsa.body_len = sizeof(body);
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);

    consumed = 0;
    libospf_packet_init(&parsed);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &parsed, LIBOSPF_VERSION_3, &ctx, out, written,
                           &consumed));
    TEST_ASSERT_EQ_SIZE(written, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, parsed.type);
    TEST_ASSERT_EQ_SIZE(1, parsed.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, parsed.body.ls_update.lsas[0].type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA,
                       parsed.body.ls_update.lsas[0].scope);
    TEST_ASSERT_EQ_INT(0x01020304, parsed.body.ls_update.lsas[0].id);
    TEST_ASSERT_EQ_INT(0x05060708, parsed.body.ls_update.lsas[0].adv_router);
    TEST_ASSERT_EQ_SIZE(sizeof(body), parsed.body.ls_update.lsas[0].body_len);
    TEST_ASSERT_MEM_EQ(body, parsed.body.ls_update.lsas[0].body, sizeof(body));
    libospf_packet_destroy(&parsed);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
}

static void test_v3_ls_ack_roundtrip_preserves_lsa_headers(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    libospf_packet_t parsed;
    libospf_lsa_t headers[2];
    uint8_t out[LIBOSPF_OSPFV3_HEADER_LEN + 40u];
    size_t consumed;
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    memset(headers, 0, sizeof(headers));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_ACK;
    pkt.raw_type = LIBOSPF_PACKET_LS_ACK;
    pkt.header.router_id = 0x01010101u;
    pkt.body.ls_ack.lsa_count = 2;
    pkt.body.ls_ack.headers = headers;
    headers[0].version = LIBOSPF_VERSION_3;
    headers[0].type = LIBOSPF_LSA_ROUTER;
    headers[0].scope = LIBOSPF_LSA_SCOPE_AREA;
    headers[0].age = 10;
    headers[0].id = 0x01020304u;
    headers[0].adv_router = 0x05060708u;
    headers[0].sequence = 0x80000001u;
    headers[0].checksum = 0x1111u;
    headers[0].length = 24;
    headers[1].version = LIBOSPF_VERSION_3;
    headers[1].type = LIBOSPF_LSA_V3_LINK;
    headers[1].scope = LIBOSPF_LSA_SCOPE_LINK;
    headers[1].age = 20;
    headers[1].id = 0x11121314u;
    headers[1].adv_router = 0x15161718u;
    headers[1].sequence = 0x80000002u;
    headers[1].checksum = 0x2222u;
    headers[1].length = 20;
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);

    consumed = 0;
    libospf_packet_init(&parsed);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &parsed, LIBOSPF_VERSION_3, &ctx, out, written,
                           &consumed));
    TEST_ASSERT_EQ_SIZE(written, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_ACK, parsed.type);
    TEST_ASSERT_EQ_SIZE(2, parsed.body.ls_ack.lsa_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, parsed.body.ls_ack.headers[0].type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, parsed.body.ls_ack.headers[0].scope);
    TEST_ASSERT_EQ_INT(0x01020304, parsed.body.ls_ack.headers[0].id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_V3_LINK, parsed.body.ls_ack.headers[1].type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_LINK, parsed.body.ls_ack.headers[1].scope);
    TEST_ASSERT_EQ_INT(0x11121314, parsed.body.ls_ack.headers[1].id);
    libospf_packet_destroy(&parsed);
}

static void test_reject_v3_ls_request_partial_entry(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 11u];
    size_t consumed;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_REQ;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_reject_v3_ls_update_count_without_headers(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 4u];
    size_t consumed;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_UPDATE;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_put_u32(fixture + 16, 1u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_reject_v3_ls_ack_partial_header(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 19u];
    size_t consumed;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_ACK;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_reject_v3_ls_update_body_shorter_than_count_field(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 3u];
    size_t consumed = 123u;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_UPDATE;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_reject_v3_ls_update_lsa_declared_length_shorter_than_header(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 20u];
    size_t consumed = 123u;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_UPDATE;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_put_u32(fixture + 16, 1u);
    fixture[22] = 0x20;
    fixture[23] = LIBOSPF_LSA_ROUTER;
    test_put_u32(fixture + 24, 0x01020304u);
    test_put_u32(fixture + 28, 0x05060708u);
    test_put_u32(fixture + 32, 0x80000001u);
    test_put_u16(fixture + 38, 19u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_reject_v3_ls_update_extra_octet_after_counted_lsa(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 20u + 1u];
    size_t consumed = 123u;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_UPDATE;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_put_u32(fixture + 16, 1u);
    fixture[22] = 0x20;
    fixture[23] = LIBOSPF_LSA_ROUTER;
    test_put_u32(fixture + 24, 0x01020304u);
    test_put_u32(fixture + 28, 0x05060708u);
    test_put_u32(fixture + 32, 0x80000001u);
    test_put_u16(fixture + 38, 20u);
    fixture[40] = 0xffu;
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_parse_v3_ls_ack_as_scoped_unknown_lsa_type(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 20u];
    size_t consumed = 0;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_ACK;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    fixture[18] = 0x40u;
    fixture[19] = 0x0au;
    test_put_u32(fixture + 20, 0x01020304u);
    test_put_u32(fixture + 24, 0x05060708u);
    test_put_u32(fixture + 28, 0x80000001u);
    test_put_u16(fixture + 32, 0x1234u);
    test_put_u16(fixture + 34, 20u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
    TEST_ASSERT_EQ_SIZE(1, pkt.body.ls_ack.lsa_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_UNKNOWN, pkt.body.ls_ack.headers[0].type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, pkt.body.ls_ack.headers[0].scope);
    TEST_ASSERT_EQ_INT(0x400a, pkt.body.ls_ack.headers[0].raw_type);
    libospf_packet_destroy(&pkt);
}

static void test_write_v3_ls_ack_header_uses_nonzero_raw_lsa_type(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    libospf_lsa_t header;
    uint8_t out[LIBOSPF_OSPFV3_HEADER_LEN + 20u];
    size_t written = 0;

    memset(&pkt, 0, sizeof(pkt));
    memset(&header, 0, sizeof(header));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_ACK;
    pkt.raw_type = LIBOSPF_PACKET_LS_ACK;
    pkt.header.router_id = 0x01010101u;
    pkt.body.ls_ack.lsa_count = 1;
    pkt.body.ls_ack.headers = &header;
    header.version = LIBOSPF_VERSION_3;
    header.type = LIBOSPF_LSA_UNKNOWN;
    header.raw_type = 0x400au;
    header.scope = LIBOSPF_LSA_SCOPE_AS;
    header.age = 1;
    header.id = 0x01020304u;
    header.adv_router = 0x05060708u;
    header.sequence = 0x80000001u;
    header.checksum = 0x1234u;
    header.length = 20u;
    test_make_v3_context(&ctx);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);
    TEST_ASSERT_EQ_INT(0x40, out[18]);
    TEST_ASSERT_EQ_INT(0x0a, out[19]);
}

static void test_write_v3_db_desc_rejects_options_larger_than_24_bits(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[LIBOSPF_OSPFV3_HEADER_LEN + 12u];
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.body.db_desc.options = 0x01000000u;
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
}

static void test_write_v3_db_desc_rejects_partial_lsa_header(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t raw_body[19];
    uint8_t out[LIBOSPF_OSPFV3_HEADER_LEN + 12u + sizeof(raw_body)];
    size_t written = 123u;

    memset(raw_body, 0, sizeof(raw_body));
    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    test_make_v3_context(&ctx);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(0, written);
}

static void test_write_v3_hello_rejects_options_larger_than_24_bits(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[LIBOSPF_OSPFV3_HEADER_LEN + 20u];
    size_t written = 123u;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.body.hello.options = 0x01000000u;
    test_make_v3_context(&ctx);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(0, written);
}

static void test_write_v3_hello_rejects_missing_neighbor_list(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.body.hello.neighbor_count = 1;
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
}

static void test_write_v3_ls_request_rejects_missing_structured_entries(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_REQ;
    pkt.body.ls_req.request_count = 1;
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
}

static void test_write_v3_ls_ack_rejects_missing_structured_headers(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_ACK;
    pkt.body.ls_ack.lsa_count = 1;
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
}

static void test_write_v3_known_packets_reject_missing_raw_body(void)
{
    static const libospf_packet_type_t types[] = {
        LIBOSPF_PACKET_DB_DESC,
        LIBOSPF_PACKET_LS_REQ,
        LIBOSPF_PACKET_LS_UPDATE,
        LIBOSPF_PACKET_LS_ACK,
    };
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t written;

    test_make_v3_context(&ctx);
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        memset(&pkt, 0, sizeof(pkt));
        pkt.version = LIBOSPF_VERSION_3;
        pkt.type = types[i];
        pkt.raw_type = types[i];
        pkt.raw_body_len = 1u;

        written = 123u;
        TEST_ASSERT_EQ_INT(
            LIBOSPF_ERR_INVALID,
            libospf_packet_write_with_context(&pkt, &ctx, out, sizeof(out),
                                              &written));
        TEST_ASSERT_EQ_SIZE(0u, written);
    }
}

static void test_write_v3_rejects_missing_raw_body_for_unknown_packet(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_UNKNOWN;
    pkt.raw_type = 99;
    pkt.raw_body_len = 1;
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
}

static void test_write_v3_returns_buffer_error_when_output_is_too_small(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[LIBOSPF_OSPFV3_HEADER_LEN - 1u];
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.body.hello.hello_interval = 10;
    pkt.body.hello.dead_interval = 40;
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BUFFER,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(0, written);
}

static void test_write_v3_unknown_packet_preserves_raw_body(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    libospf_packet_t parsed;
    uint8_t raw_body[3] = {0xaau, 0xbbu, 0xccu};
    uint8_t out[LIBOSPF_OSPFV3_HEADER_LEN + sizeof(raw_body)];
    size_t consumed;
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_UNKNOWN;
    pkt.raw_type = 99;
    pkt.header.router_id = 0x01010101u;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    test_make_v3_context(&ctx);

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);
    TEST_ASSERT_EQ_INT(99, out[1]);

    consumed = 0;
    libospf_packet_init(&parsed);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &parsed, LIBOSPF_VERSION_3, &ctx, out, written,
                           &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_UNKNOWN, parsed.type);
    TEST_ASSERT_EQ_INT(99, parsed.raw_type);
    TEST_ASSERT_EQ_SIZE(sizeof(raw_body), parsed.raw_body_len);
    TEST_ASSERT_MEM_EQ(raw_body, parsed.raw_body, sizeof(raw_body));
    libospf_packet_destroy(&parsed);
}

static void test_write_v3_ls_update_rejects_null_structured_lsa_array(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t written = 0;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.body.ls_update.lsa_count = 1;
    pkt.body.ls_update.lsas = NULL;
    test_make_v3_context(&ctx);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
}

static void test_write_v3_rejects_packets_exceeding_16bit_length(void)
{
    static uint32_t neighbors[16375];
    static libospf_ls_request_entry_t requests[5461];
    static libospf_lsa_t ack_headers[3276];
    static uint8_t raw_body[UINT16_MAX];
    static uint8_t db_desc_body[65520];
    static uint8_t lsa_body[UINT16_MAX];
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    libospf_lsa_t lsa;
    uint8_t out[1];
    size_t written;

    test_make_v3_context(&ctx);

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.body.hello.neighbor_count = sizeof(neighbors) / sizeof(neighbors[0]);
    pkt.body.hello.neighbors = neighbors;
    written = 123u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out), &written));

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_body = db_desc_body;
    pkt.raw_body_len = sizeof(db_desc_body);
    written = 123u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out), &written));

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_REQ;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    written = 123u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out), &written));

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_REQ;
    pkt.body.ls_req.request_count = sizeof(requests) / sizeof(requests[0]);
    pkt.body.ls_req.requests = requests;
    written = 123u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out), &written));

    memset(&lsa, 0, sizeof(lsa));
    lsa.body = lsa_body;
    lsa.body_len = sizeof(lsa_body);
    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.body.ls_update.lsa_count = 1u;
    pkt.body.ls_update.lsas = &lsa;
    written = 123u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out), &written));

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    written = 123u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out), &written));

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_ACK;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    written = 123u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out), &written));

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_ACK;
    pkt.body.ls_ack.lsa_count = sizeof(ack_headers) / sizeof(ack_headers[0]);
    pkt.body.ls_ack.headers = ack_headers;
    written = 123u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out), &written));

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_UNKNOWN;
    pkt.raw_type = 99;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    written = 123u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out), &written));
}

static void test_parse_v3_unknown_packet_with_empty_body(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN];
    size_t consumed = 0;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = 99u;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_UNKNOWN, pkt.type);
    TEST_ASSERT_EQ_INT(99, pkt.raw_type);
    TEST_ASSERT_EQ_SIZE(0, pkt.raw_body_len);
    TEST_ASSERT(pkt.raw_body == NULL);
    libospf_packet_destroy(&pkt);
}

static void test_public_v3_parse_requires_ipv6_context(void)
{
    libospf_packet_t pkt;
    size_t consumed;

    consumed = 123u;
    libospf_packet_init(&pkt);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_3,
                                            fixture_ospfv3_hello,
                                            sizeof(fixture_ospfv3_hello),
                                            &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);

    libospf_packet_destroy(&pkt);
}

static void test_public_v3_write_requires_ipv6_context(void)
{
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.body.hello.hello_interval = 10;
    pkt.body.hello.dead_interval = 40;

    written = 123u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write(&pkt, out, sizeof(out),
                                            &written));
    TEST_ASSERT_EQ_SIZE(0, written);
}

static void test_reject_v3_wrong_version_byte(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv3_hello)];
    size_t consumed = 123u;
    libospf_err_t err;

    memcpy(fixture, fixture_ospfv3_hello, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_2;
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    err = libospf_packet_parse_with_context(&pkt, LIBOSPF_VERSION_3, &ctx,
                                            fixture, sizeof(fixture),
                                            &consumed);
    TEST_ASSERT(err != LIBOSPF_OK);
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_v3_parse_rejects_ipv4_source_or_destination_context(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv3_hello)];
    size_t consumed = 123u;

    memcpy(fixture, fixture_ospfv3_hello, sizeof(fixture));
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    ctx.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);

    consumed = 123u;
    test_make_v3_context(&ctx);
    ctx.dst.family = LIBOSPF_ADDR_FAMILY_IPV4;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_reject_v3_declared_length_shorter_than_header(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv3_hello)];
    size_t consumed = 123u;

    memcpy(fixture, fixture_ospfv3_hello, sizeof(fixture));
    test_put_u16(fixture + 2, LIBOSPF_OSPFV3_HEADER_LEN - 1u);
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_reject_v3_declared_length_larger_than_buffer(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv3_hello)];
    size_t consumed = 123u;

    memcpy(fixture, fixture_ospfv3_hello, sizeof(fixture));
    test_put_u16(fixture + 2, sizeof(fixture) + 1u);
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_parse_v3_ls_update_zero_count_exact_body(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 4u];
    size_t consumed = 0;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_UPDATE;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_put_u32(fixture + 16, 0u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
    TEST_ASSERT_EQ_SIZE(0, pkt.body.ls_update.lsa_count);
    TEST_ASSERT(pkt.body.ls_update.lsas == NULL);
    libospf_packet_destroy(&pkt);
}

static void test_reject_v3_ls_update_zero_count_with_extra_body(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 5u];
    size_t consumed = 123u;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_UPDATE;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_put_u32(fixture + 16, 0u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_parse_v3_ls_ack_empty_body(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN];
    size_t consumed = 0;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_ACK;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
    TEST_ASSERT_EQ_SIZE(0, pkt.body.ls_ack.lsa_count);
    TEST_ASSERT(pkt.body.ls_ack.headers == NULL);
    libospf_packet_destroy(&pkt);
}

static void test_parse_v3_lsa_headers_maps_rfc_lsa_functions_and_scopes(void)
{
    static const struct {
        uint16_t raw_type;
        libospf_lsa_type_t type;
        libospf_lsa_scope_t scope;
    } cases[] = {
        {0x2001u, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA},
        {0x2002u, LIBOSPF_LSA_NETWORK, LIBOSPF_LSA_SCOPE_AREA},
        {0x2003u, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA},
        {0x2004u, LIBOSPF_LSA_ASBR_SUMMARY, LIBOSPF_LSA_SCOPE_AREA},
        {0x4005u, LIBOSPF_LSA_AS_EXTERNAL, LIBOSPF_LSA_SCOPE_AS},
        {0x2007u, LIBOSPF_LSA_NSSA, LIBOSPF_LSA_SCOPE_AREA},
        {0x0008u, LIBOSPF_LSA_V3_LINK, LIBOSPF_LSA_SCOPE_LINK},
        {0x2009u, LIBOSPF_LSA_V3_INTRA_AREA_PREFIX,
         LIBOSPF_LSA_SCOPE_AREA},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        libospf_packet_io_context_t ctx;
        libospf_packet_t pkt;
        uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 20u];
        size_t consumed = 0;

        memset(fixture, 0, sizeof(fixture));
        fixture[0] = LIBOSPF_VERSION_3;
        fixture[1] = LIBOSPF_PACKET_LS_ACK;
        test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
        test_put_u32(fixture + 4, 0x01010101u);
        test_put_u16(fixture + 18, cases[i].raw_type);
        test_put_u32(fixture + 20, 0x01020304u);
        test_put_u32(fixture + 24, 0x05060708u);
        test_put_u32(fixture + 28, 0x80000001u);
        test_put_u16(fixture + 32, 0x1234u);
        test_put_u16(fixture + 34, 20u);
        test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
        test_make_v3_context(&ctx);

        libospf_packet_init(&pkt);
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_parse_with_context(
                               &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                               sizeof(fixture), &consumed));
        TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
        TEST_ASSERT_EQ_SIZE(1u, pkt.body.ls_ack.lsa_count);
        TEST_ASSERT_EQ_INT(cases[i].raw_type,
                           pkt.body.ls_ack.headers[0].raw_type);
        TEST_ASSERT_EQ_INT(cases[i].type, pkt.body.ls_ack.headers[0].type);
        TEST_ASSERT_EQ_INT(cases[i].scope, pkt.body.ls_ack.headers[0].scope);
        libospf_packet_destroy(&pkt);
    }
}

static void test_parse_v3_ls_update_rejects_truncated_second_lsa_header(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 40u];
    size_t consumed = 123u;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_UPDATE;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_put_u32(fixture + 16, 2u);

    test_put_u16(fixture + 22, 0x2001u);
    test_put_u32(fixture + 24, 0x01020304u);
    test_put_u32(fixture + 28, 0x05060708u);
    test_put_u32(fixture + 32, 0x80000001u);
    test_put_u16(fixture + 36, 0x1234u);
    test_put_u16(fixture + 38, 37u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_parse_v3_ls_update_rejects_reserved_lsa_scope(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 20u];
    size_t consumed = 123u;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_UPDATE;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_put_u32(fixture + 16, 1u);
    test_put_u16(fixture + 22, 0x600au);
    test_put_u32(fixture + 24, 0x01020304u);
    test_put_u32(fixture + 28, 0x05060708u);
    test_put_u32(fixture + 32, 0x80000001u);
    test_put_u16(fixture + 36, 0x1234u);
    test_put_u16(fixture + 38, 20u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_parse_v3_ls_ack_rejects_reserved_lsa_scope(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV3_HEADER_LEN + 20u];
    size_t consumed = 123u;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_LS_ACK;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_put_u16(fixture + 18, 0x600au);
    test_put_u32(fixture + 20, 0x01020304u);
    test_put_u32(fixture + 24, 0x05060708u);
    test_put_u32(fixture + 28, 0x80000001u);
    test_put_u16(fixture + 32, 0x1234u);
    test_put_u16(fixture + 34, 20u);
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_packet_destroy(&pkt);
}

static void test_packet_v3_parse_with_context_rejects_null_arguments(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv3_hello)];
    size_t consumed = 123u;

    memcpy(fixture, fixture_ospfv3_hello, sizeof(fixture));
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    test_make_v3_context(&ctx);
    libospf_packet_init(&pkt);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_parse_with_context(
                           NULL, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, NULL,
                           sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), NULL));
    libospf_packet_destroy(&pkt);
}

static void test_packet_v3_write_with_context_rejects_null_arguments(void)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t written = 123u;

    test_make_v3_context(&ctx);
    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write_with_context(NULL, &ctx, out,
                                                         sizeof(out), &written));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write_with_context(&pkt, &ctx, NULL,
                                                         sizeof(out), &written));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out), NULL));
}

int main(void)
{
    const test_case_t tests[] = {
        {"parse v3 hello", test_parse_v3_hello},
        {"parse v3 hello RFC5340 field offsets",
         test_parse_v3_hello_rfc5340_field_offsets},
        {"write v3 hello roundtrip", test_write_v3_hello_roundtrip},
        {"write v3 hello neighbor after 20 byte body",
         test_write_v3_hello_neighbor_after_20_byte_body},
        {"write v3 hello uses RFC5340 field offsets",
         test_write_v3_hello_uses_rfc5340_field_offsets},
        {"parse v3 hello with IPv6 pseudo-header checksum",
         test_parse_v3_hello_with_ipv6_pseudo_header_checksum},
        {"write v3 hello with IPv6 pseudo-header checksum",
         test_write_v3_hello_with_ipv6_pseudo_header_checksum},
        {"reject v3 hello invalid neighbor remainder",
         test_reject_v3_hello_invalid_neighbor_remainder},
        {"reject v3 hello body shorter than RFC minimum",
         test_reject_v3_hello_body_shorter_than_rfc_minimum},
        {"v3 db desc minimum body roundtrip",
         test_v3_db_desc_minimum_body_roundtrip},
        {"reject v3 db desc short body", test_reject_v3_db_desc_short_body},
        {"v3 DBDesc preserves LSA header bytes",
         test_v3_db_desc_preserves_lsa_header_bytes},
        {"reject v3 DBDesc partial LSA header",
         test_reject_v3_db_desc_partial_lsa_header},
        {"v3 LSRequest roundtrip preserves requested LSAs",
         test_v3_ls_request_roundtrip_preserves_requested_lsas},
        {"parse v3 LSRequest empty body",
         test_parse_v3_ls_request_empty_body},
        {"v3 LSUpdate roundtrip preserves LSA count and body",
         test_v3_ls_update_roundtrip_preserves_lsa_count_and_body},
        {"v3 LSAck roundtrip preserves LSA headers",
         test_v3_ls_ack_roundtrip_preserves_lsa_headers},
        {"reject v3 LSRequest partial entry",
         test_reject_v3_ls_request_partial_entry},
        {"reject v3 LSUpdate count without headers",
         test_reject_v3_ls_update_count_without_headers},
        {"reject v3 LSAck partial header",
         test_reject_v3_ls_ack_partial_header},
        {"reject v3 LSUpdate body shorter than count field",
         test_reject_v3_ls_update_body_shorter_than_count_field},
        {"reject v3 LSUpdate LSA declared length shorter than header",
         test_reject_v3_ls_update_lsa_declared_length_shorter_than_header},
        {"reject v3 LSUpdate extra octet after counted LSA",
         test_reject_v3_ls_update_extra_octet_after_counted_lsa},
        {"parse v3 LSAck AS scoped unknown LSA type",
         test_parse_v3_ls_ack_as_scoped_unknown_lsa_type},
        {"write v3 LSAck header uses nonzero raw LSA type",
         test_write_v3_ls_ack_header_uses_nonzero_raw_lsa_type},
        {"write v3 DBDesc rejects options larger than 24 bits",
         test_write_v3_db_desc_rejects_options_larger_than_24_bits},
        {"write v3 DBDesc rejects partial LSA header",
         test_write_v3_db_desc_rejects_partial_lsa_header},
        {"write v3 Hello rejects options larger than 24 bits",
         test_write_v3_hello_rejects_options_larger_than_24_bits},
        {"write v3 Hello rejects missing neighbor list",
         test_write_v3_hello_rejects_missing_neighbor_list},
        {"write v3 LSRequest rejects missing structured entries",
         test_write_v3_ls_request_rejects_missing_structured_entries},
        {"write v3 LSAck rejects missing structured headers",
         test_write_v3_ls_ack_rejects_missing_structured_headers},
        {"write v3 known packets reject missing raw body",
         test_write_v3_known_packets_reject_missing_raw_body},
        {"write v3 rejects missing raw body for unknown packet",
         test_write_v3_rejects_missing_raw_body_for_unknown_packet},
        {"write v3 returns buffer error when output is too small",
         test_write_v3_returns_buffer_error_when_output_is_too_small},
        {"write v3 unknown packet preserves raw body",
         test_write_v3_unknown_packet_preserves_raw_body},
        {"write v3 LSUpdate rejects null structured LSA array",
         test_write_v3_ls_update_rejects_null_structured_lsa_array},
        {"write v3 rejects packets exceeding 16-bit length",
         test_write_v3_rejects_packets_exceeding_16bit_length},
        {"parse v3 unknown packet with empty body",
         test_parse_v3_unknown_packet_with_empty_body},
        {"public v3 parse requires IPv6 context",
         test_public_v3_parse_requires_ipv6_context},
        {"public v3 write requires IPv6 context",
         test_public_v3_write_requires_ipv6_context},
        {"reject v3 wrong version byte", test_reject_v3_wrong_version_byte},
        {"v3 parse rejects IPv4 source or destination context",
         test_v3_parse_rejects_ipv4_source_or_destination_context},
        {"reject v3 declared length shorter than header",
         test_reject_v3_declared_length_shorter_than_header},
        {"reject v3 declared length larger than buffer",
         test_reject_v3_declared_length_larger_than_buffer},
        {"parse v3 LSUpdate zero count exact body",
         test_parse_v3_ls_update_zero_count_exact_body},
        {"reject v3 LSUpdate zero count with extra body",
         test_reject_v3_ls_update_zero_count_with_extra_body},
        {"parse v3 LSAck empty body", test_parse_v3_ls_ack_empty_body},
        {"parse v3 LSA headers maps RFC LSA functions and scopes",
         test_parse_v3_lsa_headers_maps_rfc_lsa_functions_and_scopes},
        {"parse v3 LSUpdate rejects truncated second LSA header",
         test_parse_v3_ls_update_rejects_truncated_second_lsa_header},
        {"parse v3 LSUpdate rejects reserved LSA scope",
         test_parse_v3_ls_update_rejects_reserved_lsa_scope},
        {"parse v3 LSAck rejects reserved LSA scope",
         test_parse_v3_ls_ack_rejects_reserved_lsa_scope},
        {"packet v3 parse with context rejects null arguments",
         test_packet_v3_parse_with_context_rejects_null_arguments},
        {"packet v3 write with context rejects null arguments",
         test_packet_v3_write_with_context_rejects_null_arguments},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
