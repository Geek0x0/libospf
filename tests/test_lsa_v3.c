#include <libospf/lsa.h>

#include "test_main.h"

#include <string.h>

static const uint8_t router_lsa_v3[24] = {
    0x00, 0x01, 0x20, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x02, 0x02, 0x02, 0x02, 0x80, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00
};

static void test_parse_router_lsa_v3_scope_from_type(void)
{
    libospf_lsa_t lsa;
    size_t consumed = 0;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_LINK,
                                         router_lsa_v3,
                                         sizeof(router_lsa_v3), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, lsa.scope);
    TEST_ASSERT_EQ_SIZE(sizeof(router_lsa_v3), consumed);
    TEST_ASSERT_EQ_SIZE(4, lsa.body_len);
    libospf_lsa_destroy(&lsa);
}

static void test_write_router_lsa_v3_roundtrip(void)
{
    libospf_lsa_t lsa;
    uint8_t out[sizeof(router_lsa_v3)];
    size_t consumed = 0;
    size_t written = 0;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         router_lsa_v3,
                                         sizeof(router_lsa_v3), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(router_lsa_v3), written);
    TEST_ASSERT_MEM_EQ(router_lsa_v3, out, written);
    libospf_lsa_destroy(&lsa);
}

static void test_link_scope_type_derives_link_scope(void)
{
    uint8_t link_lsa[sizeof(router_lsa_v3)];
    libospf_lsa_t lsa;
    size_t consumed = 0;

    memcpy(link_lsa, router_lsa_v3, sizeof(link_lsa));
    link_lsa[2] = 0x00;
    link_lsa[3] = LIBOSPF_LSA_V3_LINK;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA, link_lsa,
                                         sizeof(link_lsa), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_V3_LINK, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_LINK, lsa.scope);
    libospf_lsa_destroy(&lsa);
}

static void test_as_scope_external_derives_as_scope(void)
{
    uint8_t external_lsa[sizeof(router_lsa_v3)];
    libospf_lsa_t lsa;
    size_t consumed = 0;

    memcpy(external_lsa, router_lsa_v3, sizeof(external_lsa));
    external_lsa[2] = 0x40;
    external_lsa[3] = LIBOSPF_LSA_AS_EXTERNAL;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         external_lsa, sizeof(external_lsa),
                                         &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, lsa.scope);
    libospf_lsa_destroy(&lsa);
}

static void test_summary_types_parse_write_and_validate_area_scope(void)
{
    uint8_t summary_lsa[sizeof(router_lsa_v3)];
    uint8_t asbr_summary_lsa[sizeof(router_lsa_v3)];
    uint8_t out[sizeof(router_lsa_v3)];
    libospf_lsa_t lsa;
    size_t consumed = 0;
    size_t written = 0;

    memcpy(summary_lsa, router_lsa_v3, sizeof(summary_lsa));
    summary_lsa[2] = 0x20;
    summary_lsa[3] = 0x03;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_LINK, summary_lsa,
                                         sizeof(summary_lsa), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SUMMARY, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, lsa.scope);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(summary_lsa), written);
    TEST_ASSERT_MEM_EQ(summary_lsa, out, written);
    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    libospf_lsa_destroy(&lsa);

    memcpy(asbr_summary_lsa, router_lsa_v3, sizeof(asbr_summary_lsa));
    asbr_summary_lsa[2] = 0x20;
    asbr_summary_lsa[3] = 0x04;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_LINK,
                                         asbr_summary_lsa,
                                         sizeof(asbr_summary_lsa), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ASBR_SUMMARY, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, lsa.scope);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(asbr_summary_lsa), written);
    TEST_ASSERT_MEM_EQ(asbr_summary_lsa, out, written);
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    libospf_lsa_destroy(&lsa);
}

static void test_lsa_checksum_v3_canonicalizes_zero_high_byte(void)
{
    uint8_t checksum_body[] = {0x30};
    libospf_lsa_t lsa;
    uint16_t checksum = 0;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.age = 1;
    lsa.id = 1;
    lsa.adv_router = 0x02020202;
    lsa.sequence = 0x80000001;
    lsa.length = 21;
    lsa.body = checksum_body;
    lsa.body_len = sizeof(checksum_body);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(&lsa, &checksum));
    TEST_ASSERT_EQ_INT(0xff0f, checksum);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
}

static void test_parse_rejects_declared_length_larger_than_input(void)
{
    uint8_t bad_lsa[sizeof(router_lsa_v3)];
    libospf_lsa_t lsa;
    size_t consumed = 123;

    memcpy(bad_lsa, router_lsa_v3, sizeof(bad_lsa));
    bad_lsa[18] = 0x00;
    bad_lsa[19] = 0x1c;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA, bad_lsa,
                                         sizeof(bad_lsa), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_lsa_destroy(&lsa);
}

static void test_unknown_function_raw_type_roundtrip(void)
{
    uint8_t unknown_lsa[sizeof(router_lsa_v3)];
    libospf_lsa_t lsa;
    uint8_t out[sizeof(unknown_lsa)];
    size_t consumed = 0;
    size_t written = 0;

    memcpy(unknown_lsa, router_lsa_v3, sizeof(unknown_lsa));
    unknown_lsa[2] = 0x60;
    unknown_lsa[3] = 0x7f;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         unknown_lsa, sizeof(unknown_lsa),
                                         &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_UNKNOWN, lsa.type);
    TEST_ASSERT_EQ_INT(0x607f, lsa.raw_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(unknown_lsa), written);
    TEST_ASSERT_MEM_EQ(unknown_lsa, out, written);
    libospf_lsa_destroy(&lsa);
}

static void test_validate_v3_length_scope_and_checksum(void)
{
    libospf_lsa_t lsa;
    uint16_t checksum = 0;
    size_t consumed = 0;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_LINK,
                                         router_lsa_v3,
                                         sizeof(router_lsa_v3), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(&lsa, &checksum));
    lsa.checksum = checksum;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_CHECKSUM));
    lsa.checksum ^= 0x0001;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_CHECKSUM,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_CHECKSUM));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_UNSUPPORTED,
                       libospf_lsa_validate(&lsa, 1u << 8));
    libospf_lsa_destroy(&lsa);
}

int main(void)
{
    const test_case_t tests[] = {
        {"parse router lsa v3 scope from type",
         test_parse_router_lsa_v3_scope_from_type},
        {"write router lsa v3 roundtrip", test_write_router_lsa_v3_roundtrip},
        {"link scope type derives link scope",
         test_link_scope_type_derives_link_scope},
        {"as scope external derives as scope",
         test_as_scope_external_derives_as_scope},
        {"summary types parse write and validate area scope",
         test_summary_types_parse_write_and_validate_area_scope},
        {"LSA checksum v3 canonicalizes zero high byte",
         test_lsa_checksum_v3_canonicalizes_zero_high_byte},
        {"parse rejects oversized declared length",
         test_parse_rejects_declared_length_larger_than_input},
        {"unknown function raw type roundtrip",
         test_unknown_function_raw_type_roundtrip},
        {"validate v3 length scope and checksum",
         test_validate_v3_length_scope_and_checksum},
    };
    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
