#include <libospf/packet.h>

#include "fixtures/ospf_packets.h"
#include "test_main.h"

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

static void test_parse_v3_hello(void)
{
    libospf_packet_t pkt;
    size_t consumed;

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_3,
                                            fixture_ospfv3_hello,
                                            sizeof(fixture_ospfv3_hello),
                                            &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture_ospfv3_hello), consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_3, pkt.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_HELLO, pkt.type);
    TEST_ASSERT_EQ_INT(10, pkt.body.hello.hello_interval);
    TEST_ASSERT_EQ_INT(40, pkt.body.hello.dead_interval);
    TEST_ASSERT_EQ_INT(1, pkt.body.hello.priority);
    libospf_packet_destroy(&pkt);
}

static void test_write_v3_hello_roundtrip(void)
{
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t consumed;
    size_t written;

    consumed = 0;
    written = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_3,
                                            fixture_ospfv3_hello,
                                            sizeof(fixture_ospfv3_hello),
                                            &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture_ospfv3_hello), written);
    TEST_ASSERT_MEM_EQ(fixture_ospfv3_hello, out, written);
    libospf_packet_destroy(&pkt);
}

static void test_write_v3_hello_neighbor_after_20_byte_body(void)
{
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

    written = 0;
    memset(out, 0xff, sizeof(out));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(40u, written);
    TEST_ASSERT_EQ_INT(0x01, out[36]);
    TEST_ASSERT_EQ_INT(0x02, out[37]);
    TEST_ASSERT_EQ_INT(0x03, out[38]);
    TEST_ASSERT_EQ_INT(0x04, out[39]);

    consumed = 0;
    libospf_packet_init(&parsed);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&parsed, LIBOSPF_VERSION_3, out,
                                            written, &consumed));
    TEST_ASSERT_EQ_SIZE(written, consumed);
    TEST_ASSERT_EQ_INT(0, parsed.body.hello.backup_designated_router);
    TEST_ASSERT_EQ_INT(1, parsed.body.hello.neighbor_count);
    TEST_ASSERT_EQ_INT(0x01020304, parsed.body.hello.neighbors[0]);
    libospf_packet_destroy(&parsed);
}

static void test_reject_v3_hello_invalid_neighbor_remainder(void)
{
    libospf_packet_t pkt;
    uint8_t fixture[38];
    size_t consumed;

    memset(fixture, 0, sizeof(fixture));
    memcpy(fixture, fixture_ospfv3_hello, sizeof(fixture_ospfv3_hello));
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u16(fixture + 12, test_checksum_v3(fixture, sizeof(fixture)));

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_3, fixture,
                                            sizeof(fixture), &consumed));
    libospf_packet_destroy(&pkt);
}

static void test_v3_raw_db_desc_roundtrip(void)
{
    libospf_packet_t pkt;
    uint8_t fixture[20];
    uint8_t out[32];
    size_t consumed;
    size_t written;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_3;
    fixture[1] = LIBOSPF_PACKET_DB_DESC;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101U);
    fixture[16] = 0xde;
    fixture[17] = 0xad;
    fixture[18] = 0xbe;
    fixture[19] = 0xef;
    test_put_u16(fixture + 12, test_checksum_v3(fixture, sizeof(fixture)));

    consumed = 0;
    written = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_3, fixture,
                                            sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, pkt.type);
    TEST_ASSERT_EQ_SIZE(4u, pkt.raw_body_len);
    TEST_ASSERT_MEM_EQ(fixture + 16, pkt.raw_body, pkt.raw_body_len);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), written);
    TEST_ASSERT_MEM_EQ(fixture, out, written);
    libospf_packet_destroy(&pkt);
}

int main(void)
{
    const test_case_t tests[] = {
        {"parse v3 hello", test_parse_v3_hello},
        {"write v3 hello roundtrip", test_write_v3_hello_roundtrip},
        {"write v3 hello neighbor after 20 byte body",
         test_write_v3_hello_neighbor_after_20_byte_body},
        {"reject v3 hello invalid neighbor remainder",
         test_reject_v3_hello_invalid_neighbor_remainder},
        {"v3 raw db desc roundtrip", test_v3_raw_db_desc_roundtrip},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
