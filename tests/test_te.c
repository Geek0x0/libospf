#include <libospf/opaque.h>
#include <libospf/te.h>

#include "test_main.h"

#include <string.h>

typedef struct te_origin_ctx {
    const uint8_t *payload;
    size_t payload_len;
    uint32_t adv_router;
    uint8_t calls;
} te_origin_ctx_t;

static void test_router_address_tlv_bytes(void)
{
    uint8_t buf[8];
    size_t written = 0;
    const uint8_t expected[] = {0x00, 0x01, 0x00, 0x04,
                                0xc0, 0x00, 0x02, 0x01};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_te_tlv_router_address(0xc0000201u, buf,
                                                     sizeof(buf), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(expected), written);
    TEST_ASSERT_MEM_EQ(expected, buf, sizeof(expected));
}

static void test_metric_bandwidth_and_admin_group_subtlv_bytes(void)
{
    uint8_t buf[32];
    size_t written = 0;
    size_t offset = 0;
    const uint8_t expected[] = {
        0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x30, 0x39,
        0x00, 0x06, 0x00, 0x04, 0x47, 0xc3, 0x50, 0x00,
        0x00, 0x09, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef,
    };

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_te_subtlv_metric(12345u, buf + offset,
                                                sizeof(buf) - offset,
                                                &written));
    offset += written;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_te_subtlv_bandwidth(0x47c35000u, buf + offset,
                                                   sizeof(buf) - offset,
                                                   &written));
    offset += written;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_te_subtlv_admin_group(0xdeadbeefu,
                                                     buf + offset,
                                                     sizeof(buf) - offset,
                                                     &written));
    offset += written;

    TEST_ASSERT_EQ_SIZE(sizeof(expected), offset);
    TEST_ASSERT_MEM_EQ(expected, buf, sizeof(expected));
}

static void test_link_tlv_wraps_padded_subtlvs(void)
{
    uint8_t buf[16];
    size_t written = 0;
    const uint8_t subtlv[] = {0x00, 0x01, 0x00, 0x01, 0x01};
    const uint8_t expected[] = {0x00, 0x02, 0x00, 0x05,
                                0x00, 0x01, 0x00, 0x01,
                                0x01, 0x00, 0x00, 0x00};

    memset(buf, 0xff, sizeof(buf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_te_tlv_link(subtlv, sizeof(subtlv), buf,
                                           sizeof(buf), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(expected), written);
    TEST_ASSERT_MEM_EQ(expected, buf, sizeof(expected));
}

static void test_parse_fixture_iterates_top_level_tlvs(void)
{
    const uint8_t fixture[] = {
        0x00, 0x01, 0x00, 0x04, 0xcb, 0x00, 0x71, 0x01,
        0x00, 0x02, 0x00, 0x08, 0x00, 0x05, 0x00, 0x04,
        0x00, 0x00, 0x00, 0x64,
    };
    libospf_te_tlv_t tlv;
    size_t offset = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_te_tlv_parse(fixture,
                                                        sizeof(fixture),
                                                        &offset, &tlv));
    TEST_ASSERT_EQ_INT(LIBOSPF_TE_TLV_ROUTER_ADDRESS, tlv.type);
    TEST_ASSERT_EQ_SIZE(4, tlv.length);
    TEST_ASSERT_EQ_SIZE(8, tlv.wire_len);
    TEST_ASSERT_EQ_INT(0xcb, tlv.value[0]);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_te_tlv_parse(fixture,
                                                        sizeof(fixture),
                                                        &offset, &tlv));
    TEST_ASSERT_EQ_INT(LIBOSPF_TE_TLV_LINK, tlv.type);
    TEST_ASSERT_EQ_SIZE(8, tlv.length);
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), offset);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_te_tlv_parse(fixture, sizeof(fixture), &offset,
                                            &tlv));
}

static void test_parse_rejects_truncated_and_nonzero_padding(void)
{
    const uint8_t truncated[] = {0x00, 0x01, 0x00, 0x04, 0x01, 0x02};
    const uint8_t bad_padding[] = {0x00, 0x01, 0x00, 0x05, 0x01, 0x02,
                                   0x03, 0x04, 0x05, 0xff, 0x00, 0x00};
    libospf_te_tlv_t tlv;
    size_t offset = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_te_tlv_parse(truncated, sizeof(truncated),
                                            &offset, &tlv));
    offset = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_PARSE,
                       libospf_te_tlv_parse(bad_padding, sizeof(bad_padding),
                                            &offset, &tlv));
}

static libospf_err_t te_payload_callback(void *arg, libospf_lsa_t *lsa)
{
    te_origin_ctx_t *ctx = arg;

    ctx->calls++;
    lsa->adv_router = ctx->adv_router;
    return libospf_te_lsa_set_payload(lsa, ctx->payload, ctx->payload_len);
}

static libospf_err_t te_invalid_payload_callback(void *arg, libospf_lsa_t *lsa)
{
    (void)arg;

    lsa->body = NULL;
    lsa->body_len = 1u;
    lsa->adv_router = 0x01020304u;
    return LIBOSPF_OK;
}

static void test_link_tlv_allows_empty_value_and_parses_without_padding(void)
{
    uint8_t buf[4];
    libospf_te_tlv_t tlv;
    size_t offset = 0;
    size_t written = 0;
    const uint8_t expected[] = {0x00, 0x02, 0x00, 0x00};

    memset(buf, 0xff, sizeof(buf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_te_tlv_link(NULL, 0, buf, sizeof(buf),
                                           &written));
    TEST_ASSERT_EQ_SIZE(sizeof(expected), written);
    TEST_ASSERT_MEM_EQ(expected, buf, sizeof(expected));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_te_tlv_parse(buf, written, &offset, &tlv));
    TEST_ASSERT_EQ_INT(LIBOSPF_TE_TLV_LINK, tlv.type);
    TEST_ASSERT_EQ_SIZE(0, tlv.length);
    TEST_ASSERT_EQ_SIZE(4, tlv.wire_len);
    TEST_ASSERT_EQ_SIZE(written, offset);
}

static void test_tlv_writer_rejects_invalid_arguments_and_short_buffer(void)
{
    uint8_t buf[8];
    uint8_t short_buf[7];
    size_t written = 99;
    const uint8_t value[] = {0x00};

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_tlv_router_address(0x0a000001u, NULL, 8,
                                                     &written));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_tlv_router_address(0x0a000001u, buf,
                                                     sizeof(buf), NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_tlv_link(NULL, 1, buf, sizeof(buf),
                                           &written));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_te_tlv_link(value, (size_t)UINT16_MAX + 1u,
                                           buf, sizeof(buf), &written));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BUFFER,
                       libospf_te_tlv_router_address(0x0a000001u, short_buf,
                                                     sizeof(short_buf),
                                                     &written));
    TEST_ASSERT_EQ_SIZE(0, written);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_te_tlv_link(value, sizeof(value), buf,
                                           sizeof(buf), &written));
    TEST_ASSERT_EQ_SIZE(8, written);
}

static void test_parse_rejects_invalid_offsets_and_null_arguments(void)
{
    const uint8_t tlv[] = {0x00, 0x01, 0x00, 0x00};
    libospf_te_tlv_t parsed;
    size_t offset = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_tlv_parse(NULL, sizeof(tlv), &offset,
                                            &parsed));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_tlv_parse(tlv, sizeof(tlv), NULL, &parsed));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_tlv_parse(tlv, sizeof(tlv), &offset, NULL));

    offset = sizeof(tlv) + 1u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_te_tlv_parse(tlv, sizeof(tlv), &offset,
                                            &parsed));
    offset = sizeof(tlv) - 2u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_te_tlv_parse(tlv, sizeof(tlv), &offset,
                                            &parsed));
}

static void test_te_lsa_payload_setter_handles_empty_and_invalid_payloads(void)
{
    const uint8_t payload[] = {0x00, 0x01, 0x00, 0x00};
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_te_lsa_set_payload(&lsa, payload,
                                                  sizeof(payload)));
    TEST_ASSERT(lsa.body != NULL);
    TEST_ASSERT_EQ_SIZE(sizeof(payload), lsa.body_len);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_te_lsa_set_payload(&lsa, NULL, 0));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0, lsa.body_len);
    TEST_ASSERT_EQ_INT(20, lsa.length);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_lsa_set_payload(&lsa, NULL, 1));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_lsa_set_payload(NULL, payload,
                                                  sizeof(payload)));

    libospf_lsa_destroy(&lsa);
}

static void test_te_lsa_payload_setter_rejects_oversized_payload(void)
{
    uint8_t payload = 0;
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_te_lsa_set_payload(
                           &lsa, &payload, UINT16_MAX - 20u + 1u));
    TEST_ASSERT(lsa.body == NULL);
    TEST_ASSERT_EQ_SIZE(0, lsa.body_len);

    libospf_lsa_destroy(&lsa);
}

static void test_te_originate_rejects_invalid_instance_and_missing_output(void)
{
    libospf_opaque_registry_t registry;
    libospf_lsa_t lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_opaque_originate(&registry,
                                                   LIBOSPF_LSA_SCOPE_AREA,
                                                   0x01000000u, 0x80000001u,
                                                   1u, 0x02u, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_opaque_originate(&registry,
                                                   LIBOSPF_LSA_SCOPE_AREA, 1u,
                                                   0x80000001u, 1u, 0x02u,
                                                   NULL));

    libospf_lsa_destroy(&lsa);
    libospf_opaque_registry_destroy(&registry);
}

static void test_te_originate_rejects_invalid_scope_and_missing_registration(void)
{
    libospf_opaque_registry_t registry;
    libospf_lsa_t lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    libospf_lsa_init(&lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_opaque_originate(
                           &registry, LIBOSPF_LSA_SCOPE_AS, 1u,
                           0x80000001u, 1u, 0x02u, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_te_opaque_originate(
                           &registry, LIBOSPF_LSA_SCOPE_AREA, 1u,
                           0x80000001u, 1u, 0x02u, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_te_opaque_originate(
                           &registry, LIBOSPF_LSA_SCOPE_LINK, 1u,
                           0x80000001u, 1u, 0x02u, &lsa));

    libospf_lsa_destroy(&lsa);
    libospf_opaque_registry_destroy(&registry);
}

static void test_te_originate_propagates_checksum_validation_errors(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration;
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));

    memset(&registration, 0, sizeof(registration));
    registration.scope = LIBOSPF_LSA_SCOPE_AREA;
    registration.opaque_type = LIBOSPF_TE_OPAQUE_TYPE;
    registration.callbacks.originate = te_invalid_payload_callback;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_te_opaque_originate(
                           &registry, LIBOSPF_LSA_SCOPE_AREA, 1u,
                           0x80000001u, 1u, 0x02u, &lsa));

    lsa.body_len = 0u;
    libospf_lsa_destroy(&lsa);
    libospf_opaque_registry_destroy(&registry);
}

static void test_te_originate_helper_uses_opaque_registration(void)
{
    const uint8_t payload[] = {0x00, 0x01, 0x00, 0x04,
                               0x0a, 0x00, 0x00, 0x01};
    te_origin_ctx_t ctx = {
        .payload = payload,
        .payload_len = sizeof(payload),
        .adv_router = 0x01020304u,
    };
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration;
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));

    memset(&registration, 0, sizeof(registration));
    registration.scope = LIBOSPF_LSA_SCOPE_AREA;
    registration.opaque_type = LIBOSPF_TE_OPAQUE_TYPE;
    registration.callbacks.originate = te_payload_callback;
    registration.callbacks.ctx = &ctx;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_te_opaque_originate(
                           &registry, LIBOSPF_LSA_SCOPE_AREA, 7u,
                           0x80000001u, 30u, 0x02u, &lsa));

    TEST_ASSERT_EQ_INT(1, ctx.calls);
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_2, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AREA, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_TE_OPAQUE_TYPE,
                       LIBOSPF_OPAQUE_LSA_TYPE(lsa.id));
    TEST_ASSERT_EQ_INT(7u, LIBOSPF_OPAQUE_LSA_INSTANCE(lsa.id));
    TEST_ASSERT_EQ_INT(0x01020304u, lsa.adv_router);
    TEST_ASSERT_EQ_INT(0x80000001u, lsa.sequence);
    TEST_ASSERT_EQ_INT(30u, lsa.age);
    TEST_ASSERT_EQ_INT(0x02u, lsa.options);
    TEST_ASSERT_EQ_SIZE(sizeof(payload), lsa.body_len);
    TEST_ASSERT_MEM_EQ(payload, lsa.body, sizeof(payload));
    TEST_ASSERT_EQ_INT(20u + sizeof(payload), lsa.length);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_validate(&lsa,
                                            LIBOSPF_LSA_VALIDATE_LENGTH |
                                                LIBOSPF_LSA_VALIDATE_SCOPE |
                                                LIBOSPF_LSA_VALIDATE_CHECKSUM));

    libospf_lsa_destroy(&lsa);
    libospf_opaque_registry_destroy(&registry);
}

static const test_case_t tests[] = {
    {"router address TLV bytes", test_router_address_tlv_bytes},
    {"metric bandwidth admin group subTLV bytes",
     test_metric_bandwidth_and_admin_group_subtlv_bytes},
    {"link TLV wraps padded subTLVs", test_link_tlv_wraps_padded_subtlvs},
    {"parse fixture iterates top-level TLVs",
     test_parse_fixture_iterates_top_level_tlvs},
    {"parse rejects bad lengths",
     test_parse_rejects_truncated_and_nonzero_padding},
    {"link TLV allows empty value and parses without padding",
     test_link_tlv_allows_empty_value_and_parses_without_padding},
    {"TLV writer rejects invalid arguments and short buffer",
     test_tlv_writer_rejects_invalid_arguments_and_short_buffer},
    {"parse rejects invalid offsets and null arguments",
     test_parse_rejects_invalid_offsets_and_null_arguments},
    {"TE LSA payload setter handles empty and invalid payloads",
     test_te_lsa_payload_setter_handles_empty_and_invalid_payloads},
    {"TE LSA payload setter rejects oversized payload",
     test_te_lsa_payload_setter_rejects_oversized_payload},
    {"TE originate rejects invalid instance and missing output",
     test_te_originate_rejects_invalid_instance_and_missing_output},
    {"TE originate rejects invalid scope and missing registration",
     test_te_originate_rejects_invalid_scope_and_missing_registration},
    {"TE originate propagates checksum validation errors",
     test_te_originate_propagates_checksum_validation_errors},
    {"TE originate helper uses opaque registration",
     test_te_originate_helper_uses_opaque_registration},
};

int main(void)
{
    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
