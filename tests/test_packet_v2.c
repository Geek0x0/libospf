#include <libospf/packet.h>

#include "fixtures/ospf_packets.h"
#include "test_main.h"

static uint16_t test_get_u16(const uint8_t *buf)
{
    return (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
}

static void test_put_u16(uint8_t *buf, uint16_t value)
{
    buf[0] = (uint8_t)(value >> 8);
    buf[1] = (uint8_t)value;
}

static uint16_t test_checksum_v2(const uint8_t *buf, size_t len)
{
    uint32_t sum;
    size_t i;

    sum = 0;
    for (i = 0; i < len; i += 2) {
        uint8_t high;
        uint8_t low;
        uint16_t word;

        high = (i == 12u || i == 13u || (i >= 16u && i <= 23u)) ? 0 : buf[i];
        low = 0;
        if (i + 1u < len) {
            low = (i + 1u == 12u || i + 1u == 13u ||
                   (i + 1u >= 16u && i + 1u <= 23u))
                      ? 0
                      : buf[i + 1u];
        }

        word = (uint16_t)(((uint16_t)high << 8) | low);
        sum += word;
        while ((sum >> 16) != 0)
            sum = (sum & 0xffffU) + (sum >> 16);
    }

    return (uint16_t)(~sum & 0xffffU);
}

static uint16_t test_checksum_normal(const uint8_t *buf, size_t len)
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

static void build_simple_auth_hello(uint8_t *buf, size_t len)
{
    memcpy(buf, fixture_ospfv2_hello_noauth, len);
    test_put_u16(buf + 14, LIBOSPF_AUTH_SIMPLE);
    memcpy(buf + 16, "password", 8);
    test_put_u16(buf + 12, test_checksum_v2(buf, len));
}

static void test_parse_v2_hello(void)
{
    libospf_packet_t pkt;
    size_t consumed;

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2,
                                            fixture_ospfv2_hello_noauth,
                                            sizeof(fixture_ospfv2_hello_noauth),
                                            &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture_ospfv2_hello_noauth), consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_2, pkt.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_HELLO, pkt.type);
    TEST_ASSERT_EQ_INT(10, pkt.body.hello.hello_interval);
    TEST_ASSERT_EQ_INT(40, pkt.body.hello.dead_interval);
    TEST_ASSERT_EQ_INT(1, pkt.body.hello.priority);
    libospf_packet_destroy(&pkt);
}

static void test_write_v2_hello_roundtrip(void)
{
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t consumed;
    size_t written;

    consumed = 0;
    written = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2,
                                            fixture_ospfv2_hello_noauth,
                                            sizeof(fixture_ospfv2_hello_noauth),
                                            &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture_ospfv2_hello_noauth), written);
    TEST_ASSERT_MEM_EQ(fixture_ospfv2_hello_noauth, out, written);
    libospf_packet_destroy(&pkt);
}

static void test_simple_auth_v2_hello_roundtrip(void)
{
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv2_hello_noauth)];
    uint8_t out[64];
    size_t consumed;
    size_t written;

    build_simple_auth_hello(fixture, sizeof(fixture));
    consumed = 0;
    written = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, fixture,
                                            sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_AUTH_SIMPLE, pkt.header.auth_type);
    TEST_ASSERT_MEM_EQ("password", pkt.header.auth_data,
                       sizeof(pkt.header.auth_data));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), written);
    TEST_ASSERT_MEM_EQ(fixture, out, written);
    libospf_packet_destroy(&pkt);
}

static void test_crypto_auth_write_leaves_checksum_zero(void)
{
    libospf_packet_t pkt;
    uint8_t out[64];
    uint16_t normal_checksum;
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = 0x01010101U;
    pkt.header.area_id = 0;
    pkt.header.auth_type = LIBOSPF_AUTH_CRYPTO;
    memcpy(pkt.header.auth_data, "digest!!", 8);
    pkt.body.hello.network_mask = 0xffffff00U;
    pkt.body.hello.hello_interval = 10;
    pkt.body.hello.options = 2;
    pkt.body.hello.priority = 1;
    pkt.body.hello.dead_interval = 40;

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture_ospfv2_hello_noauth), written);
    TEST_ASSERT_EQ_INT(0, test_get_u16(out + 12));
    normal_checksum = test_checksum_normal(out, written);
    TEST_ASSERT(normal_checksum != 0);
}

static void test_reject_v2_simple_auth_bad_checksum(void)
{
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv2_hello_noauth)];
    size_t consumed;

    build_simple_auth_hello(fixture, sizeof(fixture));
    fixture[24] ^= 0x01u;
    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_CHECKSUM,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, fixture,
                                            sizeof(fixture), &consumed));
    libospf_packet_destroy(&pkt);
}

static void test_reject_v2_bad_length(void)
{
    libospf_packet_t pkt;
    size_t consumed;

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2,
                                            fixture_ospfv2_hello_noauth, 10,
                                            &consumed));
    libospf_packet_destroy(&pkt);
}

int main(void)
{
    const test_case_t tests[] = {
        {"parse v2 hello", test_parse_v2_hello},
        {"write v2 hello roundtrip", test_write_v2_hello_roundtrip},
        {"simple auth v2 hello roundtrip", test_simple_auth_v2_hello_roundtrip},
        {"crypto auth write leaves checksum zero",
         test_crypto_auth_write_leaves_checksum_zero},
        {"reject v2 simple auth bad checksum",
         test_reject_v2_simple_auth_bad_checksum},
        {"reject v2 bad length", test_reject_v2_bad_length},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
