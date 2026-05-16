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
        {"v3 db desc minimum body roundtrip",
         test_v3_db_desc_minimum_body_roundtrip},
        {"reject v3 db desc short body", test_reject_v3_db_desc_short_body},
        {"write v3 LSUpdate rejects null structured LSA array",
         test_write_v3_ls_update_rejects_null_structured_lsa_array},
        {"public v3 parse requires IPv6 context",
         test_public_v3_parse_requires_ipv6_context},
        {"public v3 write requires IPv6 context",
         test_public_v3_write_requires_ipv6_context},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
