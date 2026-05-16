#include <libospf/alloc.h>
#include <libospf/lsa.h>

#include "test_main.h"

#include <stdlib.h>

static const uint8_t router_lsa_v2[24] = {
    0x00, 0x01, 0x02, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x02, 0x02, 0x02, 0x02, 0x80, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00
};

static void *always_fail_malloc(void *ctx, size_t size)
{
    (void)ctx;
    (void)size;
    return NULL;
}

static void *always_fail_calloc(void *ctx, size_t nmemb, size_t size)
{
    (void)ctx;
    (void)nmemb;
    (void)size;
    return NULL;
}

static void *always_fail_realloc(void *ctx, void *ptr, size_t size)
{
    (void)ctx;
    (void)ptr;
    (void)size;
    return NULL;
}

static void test_free(void *ctx, void *ptr)
{
    (void)ctx;
    free(ptr);
}

static void test_parse_router_lsa_v2(void)
{
    libospf_lsa_t lsa;
    size_t consumed = 0;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         router_lsa_v2,
                                         sizeof(router_lsa_v2), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(router_lsa_v2), consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_2, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, lsa.scope);
    TEST_ASSERT_EQ_INT(1, lsa.age);
    TEST_ASSERT_EQ_INT(0x02, lsa.options);
    TEST_ASSERT_EQ_INT(0x01010101, lsa.id);
    TEST_ASSERT_EQ_INT(0x02020202, lsa.adv_router);
    TEST_ASSERT_EQ_INT(0x80000001, lsa.sequence);
    TEST_ASSERT_EQ_INT(24, lsa.length);
    TEST_ASSERT_EQ_SIZE(4, lsa.body_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
    libospf_lsa_destroy(&lsa);
}

static void test_validate_rejects_network_lsa_without_attached_router(void)
{
    uint8_t network_lsa[sizeof(router_lsa_v2)];
    libospf_lsa_t lsa;
    size_t consumed = 0;

    memcpy(network_lsa, router_lsa_v2, sizeof(network_lsa));
    network_lsa[3] = LIBOSPF_LSA_NETWORK;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         network_lsa, sizeof(network_lsa),
                                         &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
    libospf_lsa_destroy(&lsa);
}

static void test_validate_rejects_router_lsa_link_count_length_mismatch(void)
{
    uint8_t bad_lsa[sizeof(router_lsa_v2)];
    libospf_lsa_t lsa;
    size_t consumed = 0;

    memcpy(bad_lsa, router_lsa_v2, sizeof(bad_lsa));
    bad_lsa[22] = 0x00;
    bad_lsa[23] = 0x01;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA, bad_lsa,
                                         sizeof(bad_lsa), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
    libospf_lsa_destroy(&lsa);
}

static void test_validate_accepts_router_lsa_tos_metric_entries(void)
{
    uint8_t lsa_buf[44];
    libospf_lsa_t lsa;
    size_t consumed = 0;

    memset(lsa_buf, 0, sizeof(lsa_buf));
    lsa_buf[2] = 0x02;
    lsa_buf[3] = LIBOSPF_LSA_ROUTER;
    lsa_buf[4] = 0x01;
    lsa_buf[7] = 0x01;
    lsa_buf[8] = 0x02;
    lsa_buf[11] = 0x02;
    lsa_buf[12] = 0x80;
    lsa_buf[15] = 0x01;
    lsa_buf[18] = 0x00;
    lsa_buf[19] = sizeof(lsa_buf);
    lsa_buf[23] = 0x01;
    lsa_buf[24] = 0x0a;
    lsa_buf[27] = 0x01;
    lsa_buf[28] = 0x0a;
    lsa_buf[31] = 0x02;
    lsa_buf[32] = 0x01;
    lsa_buf[33] = 0x02;
    lsa_buf[35] = 0x0a;
    lsa_buf[36] = 0x03;
    lsa_buf[39] = 0x14;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA, lsa_buf,
                                         sizeof(lsa_buf), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(lsa_buf), consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
    libospf_lsa_destroy(&lsa);
}

static void test_router_lsa_v2_known_good_checksum(void)
{
    uint8_t checked_lsa[sizeof(router_lsa_v2)];
    libospf_lsa_t lsa;
    uint16_t checksum = 0;
    size_t consumed = 0;

    memcpy(checked_lsa, router_lsa_v2, sizeof(checked_lsa));
    checked_lsa[16] = 0x15;
    checked_lsa[17] = 0x42;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         checked_lsa, sizeof(checked_lsa),
                                         &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_CHECKSUM));
    libospf_lsa_destroy(&lsa);

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         router_lsa_v2,
                                         sizeof(router_lsa_v2), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(&lsa, &checksum));
    TEST_ASSERT_EQ_INT(0x1542, checksum);
    libospf_lsa_destroy(&lsa);
}

static void test_lsa_checksum_v2_canonicalizes_zero_high_byte(void)
{
    uint8_t checksum_body[] = {0x44};
    libospf_lsa_t lsa;
    uint16_t checksum = 0;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_2;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.age = 1;
    lsa.options = 0x02;
    lsa.id = 1;
    lsa.adv_router = 0x02020202;
    lsa.sequence = 0x80000001;
    lsa.length = 21;
    lsa.body = checksum_body;
    lsa.body_len = sizeof(checksum_body);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(&lsa, &checksum));
    TEST_ASSERT_EQ_INT(0xff19, checksum);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
}

static void test_validate_v2_rejects_unknown_flags(void)
{
    libospf_lsa_t lsa;
    size_t consumed = 0;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         router_lsa_v2,
                                         sizeof(router_lsa_v2), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_UNSUPPORTED,
                       libospf_lsa_validate(&lsa, 1u << 8));
    libospf_lsa_destroy(&lsa);
}

static void test_parse_allocation_failure_leaves_lsa_empty(void)
{
    libospf_allocator_t allocator;
    libospf_lsa_t lsa;
    size_t consumed = 123;

    allocator.malloc_fn = always_fail_malloc;
    allocator.calloc_fn = always_fail_calloc;
    allocator.realloc_fn = always_fail_realloc;
    allocator.free_fn = test_free;
    allocator.ctx = NULL;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         router_lsa_v2,
                                         sizeof(router_lsa_v2), &consumed));
    libospf_allocator_reset();

    TEST_ASSERT_EQ_SIZE(0, consumed);
    TEST_ASSERT_EQ_INT(0, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_UNKNOWN, lsa.type);
    TEST_ASSERT_EQ_INT(0, lsa.length);
    TEST_ASSERT_EQ_SIZE(0, lsa.body_len);
    TEST_ASSERT(lsa.body == NULL);
    libospf_lsa_destroy(&lsa);
}

static void test_write_router_lsa_v2_roundtrip(void)
{
    libospf_lsa_t lsa;
    uint8_t out[32];
    size_t consumed = 0;
    size_t written = 0;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         router_lsa_v2,
                                         sizeof(router_lsa_v2), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(router_lsa_v2), written);
    TEST_ASSERT_MEM_EQ(router_lsa_v2, out, written);
    libospf_lsa_destroy(&lsa);
}

static void test_parse_rejects_short_header(void)
{
    libospf_lsa_t lsa;
    size_t consumed = 123;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         router_lsa_v2, 19, &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_lsa_destroy(&lsa);
}

static void test_parse_rejects_declared_length_larger_than_input(void)
{
    uint8_t bad_lsa[sizeof(router_lsa_v2)];
    libospf_lsa_t lsa;
    size_t consumed = 123;

    memcpy(bad_lsa, router_lsa_v2, sizeof(bad_lsa));
    bad_lsa[18] = 0x00;
    bad_lsa[19] = 0x1c;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA, bad_lsa,
                                         sizeof(bad_lsa), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_lsa_destroy(&lsa);
}

static void test_write_rejects_small_buffer(void)
{
    libospf_lsa_t lsa;
    uint8_t out[23];
    size_t consumed = 0;
    size_t written = 123;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         router_lsa_v2,
                                         sizeof(router_lsa_v2), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BUFFER,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(0, written);
    libospf_lsa_destroy(&lsa);
}

static void test_unknown_raw_type_roundtrip(void)
{
    uint8_t unknown_lsa[24];
    libospf_lsa_t lsa;
    uint8_t out[24];
    size_t consumed = 0;
    size_t written = 0;

    memcpy(unknown_lsa, router_lsa_v2, sizeof(unknown_lsa));
    unknown_lsa[3] = 42;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA, unknown_lsa,
                                         sizeof(unknown_lsa), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_UNKNOWN, lsa.type);
    TEST_ASSERT_EQ_INT(42, lsa.raw_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(unknown_lsa), written);
    TEST_ASSERT_MEM_EQ(unknown_lsa, out, written);
    libospf_lsa_destroy(&lsa);
}

int main(void)
{
    const test_case_t tests[] = {
        {"parse router lsa v2", test_parse_router_lsa_v2},
        {"validate rejects network lsa without attached router",
         test_validate_rejects_network_lsa_without_attached_router},
        {"validate rejects router lsa link count length mismatch",
         test_validate_rejects_router_lsa_link_count_length_mismatch},
        {"validate accepts router lsa TOS metric entries",
         test_validate_accepts_router_lsa_tos_metric_entries},
        {"router lsa v2 known good checksum",
         test_router_lsa_v2_known_good_checksum},
        {"LSA checksum v2 canonicalizes zero high byte",
         test_lsa_checksum_v2_canonicalizes_zero_high_byte},
        {"validate v2 rejects unknown flags",
         test_validate_v2_rejects_unknown_flags},
        {"parse allocation failure leaves lsa empty",
         test_parse_allocation_failure_leaves_lsa_empty},
        {"write router lsa v2 roundtrip", test_write_router_lsa_v2_roundtrip},
        {"parse rejects short lsa header", test_parse_rejects_short_header},
        {"parse rejects oversized declared length",
         test_parse_rejects_declared_length_larger_than_input},
        {"write rejects small lsa buffer", test_write_rejects_small_buffer},
        {"unknown lsa raw type roundtrip", test_unknown_raw_type_roundtrip},
    };
    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
