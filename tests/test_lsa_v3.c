#include <libospf/alloc.h>
#include <libospf/lsa.h>

#include "internal.h"

#include "test_main.h"

#include <stdlib.h>
#include <string.h>

#define TEST_V3_ROUTER_LSA_BASE_LEN 4u
#define TEST_V3_NETWORK_LSA_BASE_LEN 4u
#define TEST_V3_LINK_LSA_BASE_LEN 24u
#define TEST_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN 12u
#define TEST_V3_PREFIX_ENTRY_BASE_LEN 4u
#define TEST_V3_INTER_AREA_PREFIX_LSA_MIN_BODY_LEN 8u
#define TEST_V3_EXTERNAL_LSA_MIN_BODY_LEN 8u

static const uint8_t router_lsa_v3[24] = {
    0x00, 0x01, 0x20, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x02, 0x02, 0x02, 0x02, 0x80, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00
};

static void __attribute__((unused)) init_v3_lsa_with_body(libospf_lsa_t *lsa,
                                  libospf_lsa_type_t type,
                                  libospf_lsa_scope_t scope,
                                  uint16_t raw_type, uint8_t *body,
                                  size_t body_len)
{
    uint16_t checksum = 0;

    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = type;
    lsa->scope = scope;
    lsa->raw_type = raw_type;
    lsa->id = 0;
    lsa->adv_router = 0x01010101u;
    lsa->sequence = 0x80000001u;
    lsa->body = body;
    lsa->body_len = body_len;
    lsa->length = 20u + body_len;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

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

static void test_v3_inter_area_and_external_types_parse_write_validate(void)
{
    static const struct {
        uint16_t raw_type;
        libospf_lsa_type_t type;
        libospf_lsa_scope_t scope;
    } cases[] = {
        {0x2003, LIBOSPF_LSA_V3_INTER_AREA_PREFIX, LIBOSPF_LSA_SCOPE_AREA},
        {0x2004, LIBOSPF_LSA_V3_INTER_AREA_ROUTER, LIBOSPF_LSA_SCOPE_AREA},
        {0x4005, LIBOSPF_LSA_V3_AS_EXTERNAL, LIBOSPF_LSA_SCOPE_AS},
        {0x2007, LIBOSPF_LSA_V3_NSSA, LIBOSPF_LSA_SCOPE_AREA},
    };
    uint8_t lsa_buf[sizeof(router_lsa_v3)];
    uint8_t out[sizeof(router_lsa_v3)];
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        libospf_lsa_t lsa;
        size_t consumed = 0;
        size_t written = 0;

        memcpy(lsa_buf, router_lsa_v3, sizeof(lsa_buf));
        lsa_buf[2] = (uint8_t)(cases[i].raw_type >> 8);
        lsa_buf[3] = (uint8_t)cases[i].raw_type;

        libospf_lsa_init(&lsa);
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                             LIBOSPF_LSA_SCOPE_LINK, lsa_buf,
                                             sizeof(lsa_buf), &consumed));
        TEST_ASSERT_EQ_SIZE(sizeof(lsa_buf), consumed);
        TEST_ASSERT_EQ_INT(cases[i].type, lsa.type);
        TEST_ASSERT_EQ_INT(cases[i].raw_type, lsa.raw_type);
        TEST_ASSERT_EQ_INT(cases[i].scope, lsa.scope);
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_lsa_validate(&lsa,
                                                LIBOSPF_LSA_VALIDATE_SCOPE));
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_lsa_write(&lsa, out, sizeof(out),
                                             &written));
        TEST_ASSERT_EQ_SIZE(sizeof(lsa_buf), written);
        TEST_ASSERT_MEM_EQ(lsa_buf, out, written);
        libospf_lsa_destroy(&lsa);
    }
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

    consumed = 123;
    bad_lsa[18] = 0x00;
    bad_lsa[19] = 0x13;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA, bad_lsa,
                                         sizeof(bad_lsa), &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_lsa_destroy(&lsa);
}

static void test_parse_v3_allocation_failure_leaves_lsa_empty(void)
{
    libospf_allocator_t allocator;
    libospf_lsa_t lsa;
    libospf_err_t set_err;
    libospf_err_t parse_err;
    size_t consumed = 123;

    allocator.malloc_fn = always_fail_malloc;
    allocator.calloc_fn = always_fail_calloc;
    allocator.realloc_fn = always_fail_realloc;
    allocator.free_fn = test_free;
    allocator.ctx = NULL;

    libospf_lsa_init(&lsa);
    set_err = libospf_allocator_set(&allocator);
    parse_err = libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                  LIBOSPF_LSA_SCOPE_AREA, router_lsa_v3,
                                  sizeof(router_lsa_v3), &consumed);
    libospf_allocator_reset();

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, set_err);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, parse_err);
    TEST_ASSERT_EQ_SIZE(0, consumed);
    TEST_ASSERT_EQ_SIZE(0, lsa.body_len);
    TEST_ASSERT(lsa.body == NULL);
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

static void test_validate_v3_router_lsa_rejects_partial_link(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_ROUTER_LSA_BASE_LEN + 1u] = {0};

    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_ROUTER,
                          LIBOSPF_LSA_SCOPE_AREA, 0x2001u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_network_lsa_rejects_partial_attached_router(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_NETWORK_LSA_BASE_LEN + 1u] = {0};

    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_NETWORK,
                          LIBOSPF_LSA_SCOPE_AREA, 0x2002u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_link_lsa_rejects_bad_prefix_count(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_LINK_LSA_BASE_LEN] = {0};

    body[23] = 1u;
    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_LINK,
                          LIBOSPF_LSA_SCOPE_LINK, 0x0008u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_intra_area_prefix_lsa_rejects_bad_ref_type(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN] = {0};

    body[2] = 0x20u;
    body[3] = 0x03u;
    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_INTRA_AREA_PREFIX,
                          LIBOSPF_LSA_SCOPE_AREA, 0x2009u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_external_lsa_rejects_truncated_forwarding_addr(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_EXTERNAL_LSA_MIN_BODY_LEN] = {0};

    body[0] = 0x40u;
    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                          LIBOSPF_LSA_SCOPE_AS, 0x4005u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_external_lsa_accepts_referenced_lsa_id(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_EXTERNAL_LSA_MIN_BODY_LEN + 4u] = {0};

    body[4] = 0u;
    body[6] = 0x20u;
    body[7] = 0x09u;
    body[8] = 0x01u;
    body[9] = 0x02u;
    body[10] = 0x03u;
    body[11] = 0x04u;
    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                          LIBOSPF_LSA_SCOPE_AS, 0x4005u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_nssa_lsa_rejects_truncated_referenced_lsa_id(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_EXTERNAL_LSA_MIN_BODY_LEN + 3u] = {0};

    body[4] = 0u;
    body[6] = 0x20u;
    body[7] = 0x09u;
    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_NSSA,
                          LIBOSPF_LSA_SCOPE_AREA, 0x2007u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_inter_area_prefix_lsa_rejects_trailing_octet(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_INTER_AREA_PREFIX_LSA_MIN_BODY_LEN + 1u] = {0};

    body[4] = 0u;
    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_INTER_AREA_PREFIX,
                          LIBOSPF_LSA_SCOPE_AREA, 0x2003u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_inter_area_router_lsa_accepts_exact_length(void)
{
    libospf_lsa_t lsa;
    uint8_t body[12u] = {0};

    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_INTER_AREA_ROUTER,
                          LIBOSPF_LSA_SCOPE_AREA, 0x2004u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_external_lsa_accepts_forwarding_addr_and_tag(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_EXTERNAL_LSA_MIN_BODY_LEN + 20u] = {0};

    body[0] = 0x60u;
    body[4] = 0u;
    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                          LIBOSPF_LSA_SCOPE_AS, 0x4005u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_external_lsa_rejects_truncated_route_tag(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_EXTERNAL_LSA_MIN_BODY_LEN + 3u] = {0};

    body[0] = 0x20u;
    body[4] = 0u;
    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                          LIBOSPF_LSA_SCOPE_AS, 0x4005u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_external_lsa_rejects_prefix_length_over_128(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_EXTERNAL_LSA_MIN_BODY_LEN] = {0};

    body[4] = 129u;
    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                          LIBOSPF_LSA_SCOPE_AS, 0x4005u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_intra_area_prefix_lsa_accepts_network_ref(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN] = {0};

    body[2] = 0x20u;
    body[3] = 0x02u;
    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_INTRA_AREA_PREFIX,
                          LIBOSPF_LSA_SCOPE_AREA, 0x2009u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}

static void test_validate_v3_intra_area_prefix_lsa_rejects_trailing_octet(void)
{
    libospf_lsa_t lsa;
    uint8_t body[TEST_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN +
                 TEST_V3_PREFIX_ENTRY_BASE_LEN + 1u] = {0};

    body[1] = 1u;
    body[2] = 0x20u;
    body[3] = 0x01u;
    body[TEST_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN] = 0u;
    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_V3_INTRA_AREA_PREFIX,
                          LIBOSPF_LSA_SCOPE_AREA, 0x2009u, body,
                          sizeof(body));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM |
                                                LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.body = NULL;
}
static void test_validate_v3_rejects_reserved_scope_bits(void)
{
    uint8_t reserved_scope_lsa[sizeof(router_lsa_v3)];
    libospf_lsa_t lsa;
    size_t consumed = 0;

    memcpy(reserved_scope_lsa, router_lsa_v3, sizeof(reserved_scope_lsa));
    reserved_scope_lsa[2] = 0x60;
    reserved_scope_lsa[3] = LIBOSPF_LSA_ROUTER;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA,
                                         reserved_scope_lsa,
                                         sizeof(reserved_scope_lsa), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, lsa.type);
    TEST_ASSERT_EQ_INT(0x6001, lsa.raw_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    libospf_lsa_destroy(&lsa);
}

static void test_v3_lsa_write_encodes_scope_for_known_types(void)
{
    static uint8_t body[] = {0x00, 0x01, 0x02, 0x03};
    libospf_lsa_t lsa;
    uint8_t out[sizeof(router_lsa_v3)];
    size_t written = 0;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_V3_INTRA_AREA_PREFIX;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.age = 1;
    lsa.id = 0x01020304u;
    lsa.adv_router = 0x05060708u;
    lsa.sequence = 0x80000001u;
    lsa.length = sizeof(router_lsa_v3);
    lsa.body_len = sizeof(body);
    lsa.body = body;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);
    TEST_ASSERT_EQ_INT(0x20, out[2]);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_V3_INTRA_AREA_PREFIX, out[3]);
    TEST_ASSERT_MEM_EQ(body, out + 20, sizeof(body));

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
}

static void test_v3_lsa_write_rejects_missing_body_and_oversized_body(void)
{
    libospf_lsa_t lsa;
    uint8_t out[sizeof(router_lsa_v3)];
    size_t written = 99;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.body_len = 4;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(0, written);

    lsa.body_len = UINT16_MAX;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
    libospf_lsa_destroy(&lsa);
}

static void test_v3_lsa_write_preserves_matching_known_raw_type(void)
{
    static uint8_t body[] = {0x00, 0x01, 0x02, 0x03};
    libospf_lsa_t lsa;
    uint8_t out[sizeof(router_lsa_v3)];
    size_t written = 0;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.raw_type = 0x2001;
    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    lsa.age = 1;
    lsa.id = 0x01020304u;
    lsa.adv_router = 0x05060708u;
    lsa.sequence = 0x80000001u;
    lsa.length = sizeof(router_lsa_v3);
    lsa.body = body;
    lsa.body_len = sizeof(body);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);
    TEST_ASSERT_EQ_INT(0x20, out[2]);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, out[3]);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
}

static void test_validate_v3_rejects_known_lsa_wrong_scopes(void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.length = 20;
    lsa.type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa.raw_type = 0x2005;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.type = LIBOSPF_LSA_V3_LINK;
    lsa.raw_type = 0x2008;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.type = LIBOSPF_LSA_NSSA;
    lsa.raw_type = 0x4007;
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));

    libospf_lsa_destroy(&lsa);
}

static void test_validate_v3_accepts_unknown_nonreserved_scope(void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_UNKNOWN;
    lsa.raw_type = 0x407f;
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    lsa.length = 20;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    libospf_lsa_destroy(&lsa);
}

static void test_parse_v3_rejects_shorter_than_header(void)
{
    libospf_lsa_t lsa;
    size_t consumed = 123;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA, router_lsa_v3,
                                         19, &consumed));
    TEST_ASSERT_EQ_SIZE(0, consumed);
    libospf_lsa_destroy(&lsa);
}

static void test_v3_lsa_public_api_rejects_null_arguments(void)
{
    libospf_lsa_t lsa;
    uint8_t out[sizeof(router_lsa_v3)];
    uint16_t checksum = 0;
    size_t consumed = 0;
    size_t written = 0;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.length = 20;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_parse(NULL, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA, router_lsa_v3,
                                         sizeof(router_lsa_v3), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA, NULL,
                                         sizeof(router_lsa_v3), &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA, router_lsa_v3,
                                         sizeof(router_lsa_v3), NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_write(NULL, out, sizeof(out), &written));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_write(&lsa, NULL, sizeof(out), &written));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_write(&lsa, out, sizeof(out), NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(NULL,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_lsa_checksum(NULL,
                                                                 &checksum));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_lsa_checksum(&lsa, NULL));

    libospf_lsa_destroy(&lsa);
}

static void test_v3_lsa_write_rejects_small_output_buffer(void)
{
    libospf_lsa_t lsa;
    uint8_t out[sizeof(router_lsa_v3) - 1u];
    size_t written = 0;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.length = sizeof(router_lsa_v3);
    lsa.body = (uint8_t *)router_lsa_v3 + 20;
    lsa.body_len = 4;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BUFFER,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(0, written);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
}

static void test_validate_v3_length_rejects_mismatched_header_length(void)
{
    libospf_lsa_t lsa;
    size_t consumed = 0;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_parse(&lsa, LIBOSPF_VERSION_3,
                                         LIBOSPF_LSA_SCOPE_AREA, router_lsa_v3,
                                         sizeof(router_lsa_v3), &consumed));
    lsa.length--;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
    libospf_lsa_destroy(&lsa);
}

static void test_v3_network_lsa_scope_validation_is_area_only(void)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_NETWORK;
    lsa.raw_type = 0x2002;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.length = 20;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));

    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_SCOPE));
    libospf_lsa_destroy(&lsa);
}

static void test_v3_lsa_checksum_reports_allocation_failure(void)
{
    libospf_allocator_t allocator;
    libospf_lsa_t lsa;
    uint8_t body[4] = {0};
    uint16_t checksum = 0xffffu;

    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA,
                          0x2001u, body, sizeof(body));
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

static void test_v3_validate_rejects_lsa_age_above_maxage(void)
{
    libospf_lsa_t lsa;
    uint8_t body[4] = {0};

    init_v3_lsa_with_body(&lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA,
                          0x2001u, body, sizeof(body));
    lsa.age = 3601u;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH));
}

static void test_v3_lsa_write_derives_as_scope_for_known_external_type(void)
{
    libospf_lsa_t lsa;
    uint8_t out[sizeof(router_lsa_v3)];
    size_t written = 0;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    lsa.age = 1;
    lsa.id = 0x01020304u;
    lsa.adv_router = 0x05060708u;
    lsa.sequence = 0x80000001u;
    lsa.length = 20;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(&lsa, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(20, written);
    TEST_ASSERT_EQ_INT(0x40, out[2]);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL, out[3]);

    libospf_lsa_destroy(&lsa);
}

static void test_lsa_v3_static_branch_helper(void)
{
    TEST_ASSERT(ospf_lsa_v3_test_static_branch_coverage() > 0u);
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
        {"v3 inter-area and external types parse write validate",
         test_v3_inter_area_and_external_types_parse_write_validate},
        {"LSA checksum v3 canonicalizes zero high byte",
         test_lsa_checksum_v3_canonicalizes_zero_high_byte},
        {"parse rejects oversized declared length",
         test_parse_rejects_declared_length_larger_than_input},
        {"parse v3 allocation failure leaves lsa empty",
         test_parse_v3_allocation_failure_leaves_lsa_empty},
        {"unknown function raw type roundtrip",
         test_unknown_function_raw_type_roundtrip},
        {"validate v3 length scope and checksum",
         test_validate_v3_length_scope_and_checksum},
        {"validate v3 Router-LSA rejects partial link",
         test_validate_v3_router_lsa_rejects_partial_link},
        {"validate v3 Network-LSA rejects partial attached router",
         test_validate_v3_network_lsa_rejects_partial_attached_router},
        {"validate v3 Link-LSA rejects bad prefix count",
         test_validate_v3_link_lsa_rejects_bad_prefix_count},
        {"validate v3 Intra-Area-Prefix-LSA rejects bad ref type",
         test_validate_v3_intra_area_prefix_lsa_rejects_bad_ref_type},
        {"validate v3 External-LSA rejects truncated forwarding addr",
         test_validate_v3_external_lsa_rejects_truncated_forwarding_addr},
        {"validate v3 External-LSA accepts referenced LSA ID",
         test_validate_v3_external_lsa_accepts_referenced_lsa_id},
        {"validate v3 NSSA-LSA rejects truncated referenced LSA ID",
         test_validate_v3_nssa_lsa_rejects_truncated_referenced_lsa_id},
        {"validate v3 Inter-Area-Prefix-LSA rejects trailing octet",
         test_validate_v3_inter_area_prefix_lsa_rejects_trailing_octet},
        {"validate v3 Inter-Area-Router-LSA accepts exact length",
         test_validate_v3_inter_area_router_lsa_accepts_exact_length},
        {"validate v3 External-LSA accepts forwarding addr and tag",
         test_validate_v3_external_lsa_accepts_forwarding_addr_and_tag},
        {"validate v3 External-LSA rejects truncated route tag",
         test_validate_v3_external_lsa_rejects_truncated_route_tag},
        {"validate v3 External-LSA rejects prefix length over 128",
         test_validate_v3_external_lsa_rejects_prefix_length_over_128},
        {"validate v3 Intra-Area-Prefix-LSA accepts network ref",
         test_validate_v3_intra_area_prefix_lsa_accepts_network_ref},
        {"validate v3 Intra-Area-Prefix-LSA rejects trailing octet",
         test_validate_v3_intra_area_prefix_lsa_rejects_trailing_octet},
        {"validate v3 rejects reserved scope bits",
         test_validate_v3_rejects_reserved_scope_bits},
        {"v3 lsa write encodes scope for known types",
         test_v3_lsa_write_encodes_scope_for_known_types},
        {"v3 lsa write rejects missing body and oversized body",
         test_v3_lsa_write_rejects_missing_body_and_oversized_body},
        {"v3 lsa write preserves matching known raw type",
         test_v3_lsa_write_preserves_matching_known_raw_type},
        {"validate v3 rejects known lsa wrong scopes",
         test_validate_v3_rejects_known_lsa_wrong_scopes},
        {"validate v3 accepts unknown nonreserved scope",
         test_validate_v3_accepts_unknown_nonreserved_scope},
        {"parse v3 rejects shorter than header",
         test_parse_v3_rejects_shorter_than_header},
        {"v3 LSA public API rejects null arguments",
         test_v3_lsa_public_api_rejects_null_arguments},
        {"v3 LSA write rejects small output buffer",
         test_v3_lsa_write_rejects_small_output_buffer},
        {"validate v3 length rejects mismatched header length",
         test_validate_v3_length_rejects_mismatched_header_length},
        {"v3 Network-LSA scope validation is area only",
         test_v3_network_lsa_scope_validation_is_area_only},
        {"v3 LSA checksum reports allocation failure",
         test_v3_lsa_checksum_reports_allocation_failure},
        {"v3 validate rejects LSA age above MaxAge",
         test_v3_validate_rejects_lsa_age_above_maxage},
        {"v3 LSA write derives AS scope for known external type",
         test_v3_lsa_write_derives_as_scope_for_known_external_type},
        {"v3 LSA static branch helper", test_lsa_v3_static_branch_helper},
    };
    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
