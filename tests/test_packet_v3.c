#include <libospf/packet.h>

#include "fixtures/ospf_packets.h"
#include "test_main.h"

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

int main(void)
{
    const test_case_t tests[] = {
        {"parse v3 hello", test_parse_v3_hello},
        {"write v3 hello roundtrip", test_write_v3_hello_roundtrip},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
