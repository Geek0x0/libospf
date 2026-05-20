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

static void test_lsa_init_destroy_null_are_noops(void)
{
    libospf_lsa_init(NULL);
    libospf_lsa_destroy(NULL);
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

    consumed = 123;
    bad_lsa[18] = 0x00;
    bad_lsa[19] = 0x13;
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

static void test_lsa_public_api_rejects_invalid_arguments_and_versions(void)
{
    libospf_lsa_t lsa;
    uint8_t out[sizeof(router_lsa_v2)];
    size_t count;
    uint16_t checksum;

    libospf_lsa_init(&lsa);
    count = 99;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_parse(NULL, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA, router_lsa_v2,
                                         sizeof(router_lsa_v2), &count));
    TEST_ASSERT_EQ_SIZE(99, count);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA, NULL,
                                         sizeof(router_lsa_v2), &count));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA, router_lsa_v2,
                                         sizeof(router_lsa_v2), NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_lsa_parse(&lsa, (libospf_version_t)99,
                                         LIBOSPF_LSA_SCOPE_AREA, router_lsa_v2,
                                         sizeof(router_lsa_v2), &count));

    count = 99;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_write(NULL, out, sizeof(out), &count));
    TEST_ASSERT_EQ_SIZE(99, count);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_write(&lsa, NULL, sizeof(out), &count));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_write(&lsa, out, sizeof(out), NULL));
    lsa.version = (libospf_version_t)99;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_lsa_write(&lsa, out, sizeof(out), &count));
    TEST_ASSERT_EQ_SIZE(0, count);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(NULL,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_checksum(NULL, &checksum));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_checksum(&lsa, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_lsa_checksum(&lsa, &checksum));
}

static void test_validate_accepts_network_lsa_with_attached_router(void)
{
    uint8_t network_lsa[28];
    libospf_lsa_t lsa;
    size_t consumed = 0;

    memset(network_lsa, 0, sizeof(network_lsa));
    network_lsa[3] = LIBOSPF_LSA_NETWORK;
    network_lsa[7] = 0x01;
    network_lsa[11] = 0x02;
    network_lsa[12] = 0x80;
    network_lsa[15] = 0x01;
    network_lsa[19] = sizeof(network_lsa);
    network_lsa[20] = 0xff;
    network_lsa[21] = 0xff;
    network_lsa[22] = 0xff;
    network_lsa[24] = 0x01;
    network_lsa[25] = 0x02;
    network_lsa[26] = 0x03;
    network_lsa[27] = 0x04;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA, network_lsa,
                                         sizeof(network_lsa), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NETWORK, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));
    libospf_lsa_destroy(&lsa);
}

static void test_validate_accepts_summary_lsa_with_tos_metric(void)
{
    uint8_t summary_lsa[32];
    libospf_lsa_t lsa;
    size_t consumed = 0;

    memset(summary_lsa, 0, sizeof(summary_lsa));
    summary_lsa[3] = LIBOSPF_LSA_SUMMARY;
    summary_lsa[7] = 0x01;
    summary_lsa[11] = 0x02;
    summary_lsa[12] = 0x80;
    summary_lsa[15] = 0x01;
    summary_lsa[19] = sizeof(summary_lsa);
    summary_lsa[20] = 0xff;
    summary_lsa[21] = 0xff;
    summary_lsa[22] = 0xff;
    summary_lsa[25] = 0x0a;
    summary_lsa[28] = 0x01;
    summary_lsa[31] = 0x14;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AREA, summary_lsa,
                                         sizeof(summary_lsa), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SUMMARY, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));
    libospf_lsa_destroy(&lsa);
}

static void test_validate_rejects_external_lsa_partial_tos_route(void)
{
    uint8_t external_lsa[43];
    libospf_lsa_t lsa;
    size_t consumed = 0;

    memset(external_lsa, 0, sizeof(external_lsa));
    external_lsa[3] = LIBOSPF_LSA_AS_EXTERNAL;
    external_lsa[7] = 0x01;
    external_lsa[11] = 0x02;
    external_lsa[12] = 0x80;
    external_lsa[15] = 0x01;
    external_lsa[19] = sizeof(external_lsa);

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_2,
                                         LIBOSPF_LSA_SCOPE_AS, external_lsa,
                                         sizeof(external_lsa), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
    libospf_lsa_destroy(&lsa);
}

static void test_validate_v2_enforces_lsa_scope_by_type(void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_2;
    lsa.type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.length = 20;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.type = LIBOSPF_LSA_OPAQUE_LINK;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.type = LIBOSPF_LSA_OPAQUE_AREA;
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.type = LIBOSPF_LSA_OPAQUE_AS;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
}

static void init_v2_lsa(libospf_lsa_t *lsa, libospf_lsa_type_t type,
                        libospf_lsa_scope_t scope, uint8_t *body,
                        size_t body_len)
{
    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = type;
    lsa->scope = scope;
    lsa->age = 1;
    lsa->options = 0x02;
    lsa->id = 0x01010101u;
    lsa->adv_router = 0x02020202u;
    lsa->sequence = 0x80000001u;
    lsa->length = (uint16_t)(20u + body_len);
    lsa->body = body;
    lsa->body_len = body_len;
}

static void test_write_v2_preserves_matching_known_raw_type(void)
{
    libospf_lsa_t lsa;
    uint8_t body[4] = {0};
    uint8_t out[24];
    size_t written = 0;

    init_v2_lsa(&lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));
    lsa.raw_type = LIBOSPF_LSA_ROUTER;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_write(&lsa, out, sizeof(out),
                                                     &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, out[3]);
}

static void test_validate_rejects_router_lsa_shorter_than_base_body(void)
{
    libospf_lsa_t lsa;
    uint8_t body[3] = {0};

    init_v2_lsa(&lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
}

static void test_validate_rejects_router_lsa_truncated_tos_metrics(void)
{
    libospf_lsa_t lsa;
    uint8_t body[17];

    memset(body, 0, sizeof(body));
    body[3] = 1;
    body[13] = 1;
    init_v2_lsa(&lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
}

static void test_validate_rejects_partial_network_lsa_attached_router(void)
{
    libospf_lsa_t lsa;
    uint8_t body[10];

    memset(body, 0, sizeof(body));
    init_v2_lsa(&lsa, LIBOSPF_LSA_NETWORK, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
}

static void test_validate_rejects_short_summary_lsa(void)
{
    libospf_lsa_t lsa;
    uint8_t body[7] = {0};

    init_v2_lsa(&lsa, LIBOSPF_LSA_ASBR_SUMMARY, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
}

static void test_validate_accepts_nssa_lsa_with_additional_tos_route(void)
{
    libospf_lsa_t lsa;
    uint8_t body[28];

    memset(body, 0, sizeof(body));
    init_v2_lsa(&lsa, LIBOSPF_LSA_NSSA, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));
}

static void test_validate_accepts_base_summary_external_and_unknown_lengths(void)
{
    libospf_lsa_t lsa;
    uint8_t summary_body[8];
    uint8_t external_body[16];
    uint8_t unknown_body[3];

    memset(summary_body, 0, sizeof(summary_body));
    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA,
                summary_body, sizeof(summary_body));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    memset(external_body, 0, sizeof(external_body));
    init_v2_lsa(&lsa, LIBOSPF_LSA_AS_EXTERNAL, LIBOSPF_LSA_SCOPE_AS,
                external_body, sizeof(external_body));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    memset(unknown_body, 0, sizeof(unknown_body));
    init_v2_lsa(&lsa, LIBOSPF_LSA_UNKNOWN, LIBOSPF_LSA_SCOPE_AREA,
                unknown_body, sizeof(unknown_body));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));
}

static void test_write_rejects_body_length_over_v2_wire_limit(void)
{
    libospf_lsa_t lsa;
    uint8_t out[24];
    size_t written = 123;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_2;
    lsa.type = LIBOSPF_LSA_UNKNOWN;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.body_len = UINT16_MAX;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(0, written);
}

static void test_lsa_compare_freshness_reports_newer_same_and_older(void)
{
    libospf_lsa_t a;
    libospf_lsa_t b;
    libospf_lsa_freshness_t result;
    uint8_t body[] = {0};

    init_v2_lsa(&a, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));
    init_v2_lsa(&b, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));

    a.sequence = 0x80000002u;
    b.sequence = 0x80000001u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_compare_freshness(&a, &b, &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NEWER, result);

    b.sequence = 0x80000002u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_compare_freshness(&a, &b, &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SAME, result);

    a.sequence = 0x80000001u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_compare_freshness(&a, &b, &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OLDER, result);

    a.sequence = 0x80000001u;
    b.sequence = 0x7fffffffu;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_compare_freshness(&a, &b, &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OLDER, result);
}

static void test_lsa_compare_freshness_uses_checksum_and_age_tiebreakers(void)
{
    libospf_lsa_t candidate;
    libospf_lsa_t current;
    libospf_lsa_freshness_t result;
    uint8_t body[] = {0};

    init_v2_lsa(&candidate, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));
    init_v2_lsa(&current, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));

    candidate.checksum = 0x2222u;
    current.checksum = 0x1111u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_compare_freshness(&candidate, &current,
                                                     &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NEWER, result);

    candidate.checksum = current.checksum;
    candidate.age = 3600u;
    current.age = 1u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_compare_freshness(&candidate, &current,
                                                     &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NEWER, result);

    candidate.age = 10u;
    current.age = 1000u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_compare_freshness(&candidate, &current,
                                                     &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NEWER, result);

    candidate.age = 100u;
    current.age = 999u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_compare_freshness(&candidate, &current,
                                                     &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SAME, result);
}

static void test_validate_rejects_v2_lsa_misaligned_body_shapes(void)
{
    libospf_lsa_t lsa;
    uint8_t router_body[20];
    uint8_t network_body[11];
    uint8_t summary_body[9];
    uint8_t external_body[17];

    memset(router_body, 0, sizeof(router_body));
    router_body[3] = 2;
    init_v2_lsa(&lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA,
                router_body, sizeof(router_body));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));

    memset(network_body, 0, sizeof(network_body));
    init_v2_lsa(&lsa, LIBOSPF_LSA_NETWORK, LIBOSPF_LSA_SCOPE_AREA,
                network_body, sizeof(network_body));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));

    memset(summary_body, 0, sizeof(summary_body));
    init_v2_lsa(&lsa, LIBOSPF_LSA_SUMMARY, LIBOSPF_LSA_SCOPE_AREA,
                summary_body, sizeof(summary_body));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));

    memset(external_body, 0, sizeof(external_body));
    init_v2_lsa(&lsa, LIBOSPF_LSA_AS_EXTERNAL, LIBOSPF_LSA_SCOPE_AS,
                external_body, sizeof(external_body));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
}

static void test_lsa_compare_freshness_reports_remaining_tiebreakers(void)
{
    libospf_lsa_t candidate;
    libospf_lsa_t current;
    libospf_lsa_freshness_t result;
    uint8_t body[] = {0};

    init_v2_lsa(&candidate, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));
    init_v2_lsa(&current, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));

    candidate.checksum = 0x1111u;
    current.checksum = 0x2222u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_compare_freshness(&candidate, &current,
                                                     &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OLDER, result);

    candidate.checksum = current.checksum;
    candidate.age = 1u;
    current.age = 3600u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_compare_freshness(&candidate, &current,
                                                     &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OLDER, result);

    candidate.age = 1000u;
    current.age = 10u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_compare_freshness(&candidate, &current,
                                                     &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OLDER, result);
}

static void test_write_rejects_missing_body_storage(void)
{
    libospf_lsa_t lsa;
    uint8_t out[24];
    size_t written = 123;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_2;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.body = NULL;
    lsa.body_len = 4;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(0, written);
}

static void test_checksum_reports_allocation_failure(void)
{
    libospf_allocator_t allocator;
    libospf_lsa_t lsa;
    uint8_t body[4] = {0};
    uint16_t checksum = 0xffffu;

    init_v2_lsa(&lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));
    allocator.malloc_fn = always_fail_malloc;
    allocator.calloc_fn = always_fail_calloc;
    allocator.realloc_fn = always_fail_realloc;
    allocator.free_fn = test_free;
    allocator.ctx = NULL;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM,
                       libospf_lsa_checksum(&lsa, &checksum));
    libospf_allocator_reset();
    TEST_ASSERT_EQ_INT(0, checksum);
}

static void test_validate_rejects_lsa_age_above_maxage(void)
{
    libospf_lsa_t lsa;
    uint8_t body[4] = {0};

    init_v2_lsa(&lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));
    lsa.age = 3601u;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
}

static void test_lsa_compare_freshness_rejects_invalid_arguments(void)
{
    libospf_lsa_t lsa;
    libospf_lsa_freshness_t result = LIBOSPF_LSA_SAME;
    uint8_t body[] = {0};

    init_v2_lsa(&lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA, body,
                sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_compare_freshness(NULL, &lsa, &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_compare_freshness(&lsa, NULL, &result));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_compare_freshness(&lsa, &lsa, NULL));
}

int main(void)
{
    const test_case_t tests[] = {
        {"LSA init destroy null are noops", test_lsa_init_destroy_null_are_noops},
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
        {"LSA public API rejects invalid arguments and versions",
         test_lsa_public_api_rejects_invalid_arguments_and_versions},
        {"validate accepts network lsa with attached router",
         test_validate_accepts_network_lsa_with_attached_router},
        {"validate accepts summary lsa with TOS metric",
         test_validate_accepts_summary_lsa_with_tos_metric},
        {"validate rejects external lsa partial TOS route",
         test_validate_rejects_external_lsa_partial_tos_route},
        {"validate v2 enforces lsa scope by type",
         test_validate_v2_enforces_lsa_scope_by_type},
        {"write v2 preserves matching known raw type",
         test_write_v2_preserves_matching_known_raw_type},
        {"validate rejects router LSA shorter than base body",
         test_validate_rejects_router_lsa_shorter_than_base_body},
        {"validate rejects router LSA truncated TOS metrics",
         test_validate_rejects_router_lsa_truncated_tos_metrics},
        {"validate rejects partial network LSA attached router",
         test_validate_rejects_partial_network_lsa_attached_router},
        {"validate rejects short summary LSA",
         test_validate_rejects_short_summary_lsa},
        {"validate accepts NSSA LSA with additional TOS route",
         test_validate_accepts_nssa_lsa_with_additional_tos_route},
        {"validate accepts base summary external and unknown lengths",
         test_validate_accepts_base_summary_external_and_unknown_lengths},
        {"write rejects body length over v2 wire limit",
         test_write_rejects_body_length_over_v2_wire_limit},
        {"LSA freshness reports newer same and older",
         test_lsa_compare_freshness_reports_newer_same_and_older},
        {"LSA freshness uses checksum and age tiebreakers",
         test_lsa_compare_freshness_uses_checksum_and_age_tiebreakers},
        {"validate rejects v2 LSA misaligned body shapes",
         test_validate_rejects_v2_lsa_misaligned_body_shapes},
        {"LSA freshness reports remaining tiebreakers",
         test_lsa_compare_freshness_reports_remaining_tiebreakers},
        {"write rejects missing body storage",
         test_write_rejects_missing_body_storage},
        {"checksum reports allocation failure",
         test_checksum_reports_allocation_failure},
        {"validate rejects LSA age above MaxAge",
         test_validate_rejects_lsa_age_above_maxage},
        {"LSA freshness rejects invalid arguments",
         test_lsa_compare_freshness_rejects_invalid_arguments},
    };
    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
