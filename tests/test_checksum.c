#include "test_main.h"

#include "fixtures/ospf_packets.h"

#include "internal.h"

static void test_invalid_checksum_offsets_return_zero(void)
{
    TEST_ASSERT_EQ_INT(0, ospf_checksum_valid(fixture_ospfv2_hello_noauth,
                                              sizeof(fixture_ospfv2_hello_noauth),
                                              (size_t)-1));
    TEST_ASSERT_EQ_INT(0, ospf_inet_checksum(fixture_ospfv2_hello_noauth,
                                             sizeof(fixture_ospfv2_hello_noauth),
                                             (size_t)-1));
    TEST_ASSERT_EQ_INT(0, ospf_fletcher16(fixture_ospfv2_hello_noauth,
                                          sizeof(fixture_ospfv2_hello_noauth),
                                          (size_t)-1));
}

static void test_ospfv2_hello_checksum_valid(void)
{
    TEST_ASSERT_EQ_INT(1, ospf_checksum_valid(fixture_ospfv2_hello_noauth,
                                              sizeof(fixture_ospfv2_hello_noauth),
                                              12));
}

static void test_inet_checksum_handles_odd_offset_and_length(void)
{
    static const uint8_t odd_offset_packet[] = {
        0x11, 0x00, 0x00, 0x22, 0x33,
    };
    static const uint8_t odd_length_packet[] = {
        0x12, 0x34, 0x00, 0x00, 0x56,
    };

    TEST_ASSERT_EQ_INT(0xbbdd, ospf_inet_checksum(odd_offset_packet,
                                                  sizeof(odd_offset_packet),
                                                  1));
    TEST_ASSERT_EQ_INT(0x97cb, ospf_inet_checksum(odd_length_packet,
                                                  sizeof(odd_length_packet),
                                                  2));
}

static void test_checksum_valid_rejects_mismatch(void)
{
    uint8_t packet[sizeof(fixture_ospfv2_hello_noauth)];

    memcpy(packet, fixture_ospfv2_hello_noauth, sizeof(packet));
    packet[0] ^= 0xffu;

    TEST_ASSERT_EQ_INT(0, ospf_checksum_valid(packet, sizeof(packet), 12));
}

static void
test_ospfv3_hello_checksum_valid_with_zeroed_pseudo_header_absent(void)
{
    TEST_ASSERT_EQ_INT(1, ospf_checksum_valid(fixture_ospfv3_hello,
                                              sizeof(fixture_ospfv3_hello),
                                              12));
}

static void test_fletcher16_is_stable(void)
{
    static const uint8_t lsa_body[20] = {
        0x00, 0x01, 0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02,
        0x02, 0x02, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14,
    };

    TEST_ASSERT_EQ_INT(0xe0a4, ospf_fletcher16(lsa_body, sizeof(lsa_body), 16));
}

int main(void)
{
    const test_case_t tests[] = {
        {"invalid checksum offsets return zero",
         test_invalid_checksum_offsets_return_zero},
        {"OSPFv2 hello checksum valid", test_ospfv2_hello_checksum_valid},
        {"inet checksum handles odd offset and length",
         test_inet_checksum_handles_odd_offset_and_length},
        {"checksum valid rejects mismatch", test_checksum_valid_rejects_mismatch},
        {"OSPFv3 hello checksum valid with zeroed pseudo header absent",
         test_ospfv3_hello_checksum_valid_with_zeroed_pseudo_header_absent},
        {"Fletcher-16 is stable", test_fletcher16_is_stable},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
