#include <libospf/packet.h>

#include "fixtures/ospf_packets.h"
#include "test_main.h"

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
        {"reject v2 bad length", test_reject_v2_bad_length},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
