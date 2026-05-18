#include <libospf/alloc.h>
#include <libospf/auth.h>
#include <libospf/packet.h>

#include "fixtures/alloc_tracker.h"
#include "fixtures/ospf_packets.h"
#include "test_main.h"

#define TEST_OSPF_V2_LSA_HEADER_LEN 20u

static uint16_t test_get_u16(const uint8_t *buf)
{
    return (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
}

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

typedef struct test_digest_ctx {
    unsigned int calls;
    uint8_t key_id;
    uint32_t sequence;
    size_t packet_len;
} test_digest_ctx_t;

static libospf_err_t test_digest_signer(void *ctx,
                                        libospf_auth_digest_request_t *req)
{
    test_digest_ctx_t *digest_ctx = (test_digest_ctx_t *)ctx;

    digest_ctx->calls++;
    digest_ctx->key_id = req->key_id;
    digest_ctx->sequence = req->sequence;
    digest_ctx->packet_len = req->packet_len;

    if (req->version != LIBOSPF_VERSION_2 || req->packet == NULL ||
        req->key == NULL || req->digest == NULL ||
        test_get_u16(req->packet + 12) != 0 ||
        req->key->digest_len != req->digest_len)
        return LIBOSPF_ERR_INVALID;

    for (size_t i = 0; i < req->digest_len; i++)
        req->digest[i] = (uint8_t)(0xd0u + i);
    return LIBOSPF_OK;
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

static void build_v2_lsa(uint8_t *buf, uint8_t type, uint16_t checksum,
                         uint16_t len)
{
    memset(buf, 0, len);
    test_put_u16(buf, 1);
    buf[2] = 0x02u;
    buf[3] = type;
    test_put_u32(buf + 4, 0x01010101u);
    test_put_u32(buf + 8, 0x01010101u);
    test_put_u32(buf + 12, 0x80000001u);
    test_put_u16(buf + 16, checksum);
    test_put_u16(buf + 18, len);
}

static void build_ls_update_packet(uint8_t *buf, size_t len, uint8_t lsa_type,
                                   uint16_t lsa_len)
{
    memset(buf, 0, len);
    buf[0] = LIBOSPF_VERSION_2;
    buf[1] = LIBOSPF_PACKET_LS_UPDATE;
    test_put_u16(buf + 2, (uint16_t)len);
    test_put_u32(buf + 4, 0x01010101u);
    test_put_u32(buf + 24, 1);
    build_v2_lsa(buf + 28, lsa_type, 0x1234u, lsa_len);
    test_put_u16(buf + 12, test_checksum_v2(buf, len));
}

static void build_ls_ack_packet(uint8_t *buf, size_t len, uint8_t lsa_type)
{
    memset(buf, 0, len);
    buf[0] = LIBOSPF_VERSION_2;
    buf[1] = LIBOSPF_PACKET_LS_ACK;
    test_put_u16(buf + 2, (uint16_t)len);
    test_put_u32(buf + 4, 0x01010101u);
    build_v2_lsa(buf + 24, lsa_type, 0x1234u, TEST_OSPF_V2_LSA_HEADER_LEN);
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

static void test_parse_v2_crypto_auth_exposes_trailer(void)
{
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv2_hello_noauth) + 16u];
    const uint8_t digest[16] = {
        0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
        0x18u, 0x19u, 0x1au, 0x1bu, 0x1cu, 0x1du, 0x1eu, 0x1fu,
    };
    size_t consumed;

    memcpy(fixture, fixture_ospfv2_hello_noauth,
           sizeof(fixture_ospfv2_hello_noauth));
    test_put_u16(fixture + 12, 0);
    test_put_u16(fixture + 14, LIBOSPF_AUTH_CRYPTO);
    fixture[16] = 0;
    fixture[17] = 0;
    fixture[18] = 7;
    fixture[19] = sizeof(digest);
    test_put_u32(fixture + 20, 0x01020304u);
    memcpy(fixture + sizeof(fixture_ospfv2_hello_noauth), digest,
           sizeof(digest));

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, fixture,
                                            sizeof(fixture), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(fixture), consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_AUTH_CRYPTO, pkt.header.auth_type);
    TEST_ASSERT_EQ_INT(7, pkt.header.crypto_key_id);
    TEST_ASSERT_EQ_INT(sizeof(digest), pkt.header.crypto_auth_data_len);
    TEST_ASSERT_EQ_INT(0x01020304, pkt.header.crypto_sequence);
    TEST_ASSERT_MEM_EQ(digest, pkt.header.crypto_digest, sizeof(digest));
    libospf_packet_destroy(&pkt);
}

static void test_reject_v2_crypto_auth_nonzero_reserved(void)
{
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv2_hello_noauth) + 16u];
    size_t consumed;

    memcpy(fixture, fixture_ospfv2_hello_noauth,
           sizeof(fixture_ospfv2_hello_noauth));
    test_put_u16(fixture + 12, 0);
    test_put_u16(fixture + 14, LIBOSPF_AUTH_CRYPTO);
    fixture[16] = 1;
    fixture[17] = 0;
    fixture[18] = 7;
    fixture[19] = 16;
    test_put_u32(fixture + 20, 0x01020304u);
    memset(fixture + sizeof(fixture_ospfv2_hello_noauth), 0xacu, 16u);

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, fixture,
                                            sizeof(fixture), &consumed));
    libospf_packet_destroy(&pkt);
}

static void test_write_v2_crypto_auth_appends_trailer(void)
{
    libospf_packet_t pkt;
    uint8_t out[sizeof(fixture_ospfv2_hello_noauth) + 16u];
    const uint8_t digest[16] = {
        0xa0u, 0xa1u, 0xa2u, 0xa3u, 0xa4u, 0xa5u, 0xa6u, 0xa7u,
        0xa8u, 0xa9u, 0xaau, 0xabu, 0xacu, 0xadu, 0xaeu, 0xafu,
    };
    size_t written;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = 0x01010101U;
    pkt.header.area_id = 0;
    pkt.header.auth_type = LIBOSPF_AUTH_CRYPTO;
    pkt.header.crypto_key_id = 9;
    pkt.header.crypto_auth_data_len = sizeof(digest);
    pkt.header.crypto_sequence = 0x11223344u;
    memcpy(pkt.header.crypto_digest, digest, sizeof(digest));
    pkt.body.hello.network_mask = 0xffffff00U;
    pkt.body.hello.hello_interval = 10;
    pkt.body.hello.options = 2;
    pkt.body.hello.priority = 1;
    pkt.body.hello.dead_interval = 40;

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, out, sizeof(out), &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);
    TEST_ASSERT_EQ_INT(sizeof(fixture_ospfv2_hello_noauth),
                       test_get_u16(out + 2));
    TEST_ASSERT_EQ_INT(0, test_get_u16(out + 12));
    TEST_ASSERT_EQ_INT(LIBOSPF_AUTH_CRYPTO, test_get_u16(out + 14));
    TEST_ASSERT_EQ_INT(0, out[16]);
    TEST_ASSERT_EQ_INT(0, out[17]);
    TEST_ASSERT_EQ_INT(9, out[18]);
    TEST_ASSERT_EQ_INT(sizeof(digest), out[19]);
    TEST_ASSERT_MEM_EQ(digest, out + sizeof(fixture_ospfv2_hello_noauth),
                       sizeof(digest));
}

static void test_write_v2_crypto_auth_uses_digest_callback(void)
{
    static const uint8_t secret[] = {'s', 'e', 'c', 'r', 'e', 't'};
    libospf_auth_keyring_t keyring;
    libospf_packet_io_context_t ctx;
    test_digest_ctx_t digest_ctx;
    libospf_packet_t pkt;
    uint8_t out[sizeof(fixture_ospfv2_hello_noauth) + 16u];
    uint8_t expected_digest[16];
    size_t written;

    memset(&digest_ctx, 0, sizeof(digest_ctx));
    memset(&ctx, 0, sizeof(ctx));
    memset(&pkt, 0, sizeof(pkt));
    for (size_t i = 0; i < sizeof(expected_digest); i++)
        expected_digest[i] = (uint8_t)(0xd0u + i);

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 9, "md5",
                                                    secret, sizeof(secret),
                                                    sizeof(expected_digest)));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_signer(&keyring,
                                                       test_digest_signer,
                                                       &digest_ctx));
    ctx.auth_keyring = &keyring;

    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = 0x01010101U;
    pkt.header.auth_type = LIBOSPF_AUTH_CRYPTO;
    pkt.header.crypto_key_id = 9;
    pkt.header.crypto_auth_data_len = sizeof(expected_digest);
    pkt.header.crypto_sequence = 0x11223344u;
    pkt.body.hello.network_mask = 0xffffff00U;
    pkt.body.hello.hello_interval = 10;
    pkt.body.hello.options = 2;
    pkt.body.hello.priority = 1;
    pkt.body.hello.dead_interval = 40;

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);
    TEST_ASSERT_EQ_INT(1, digest_ctx.calls);
    TEST_ASSERT_EQ_INT(9, digest_ctx.key_id);
    TEST_ASSERT_EQ_INT(0x11223344, digest_ctx.sequence);
    TEST_ASSERT_EQ_SIZE(sizeof(fixture_ospfv2_hello_noauth),
                        digest_ctx.packet_len);
    TEST_ASSERT_MEM_EQ(expected_digest,
                       out + sizeof(fixture_ospfv2_hello_noauth),
                       sizeof(expected_digest));

    libospf_auth_keyring_destroy(&keyring);
}

static void test_write_v2_crypto_auth_rejects_replayed_sequence(void)
{
    static const uint8_t secret[] = {'k'};
    libospf_auth_keyring_t keyring;
    libospf_packet_io_context_t ctx;
    test_digest_ctx_t digest_ctx;
    libospf_packet_t pkt;
    uint8_t out[sizeof(fixture_ospfv2_hello_noauth) + 16u];
    size_t written;

    memset(&digest_ctx, 0, sizeof(digest_ctx));
    memset(&ctx, 0, sizeof(ctx));
    memset(&pkt, 0, sizeof(pkt));

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 1, "md5",
                                                    secret, sizeof(secret),
                                                    16));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_signer(&keyring,
                                                       test_digest_signer,
                                                       &digest_ctx));
    ctx.auth_keyring = &keyring;

    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.header.auth_type = LIBOSPF_AUTH_CRYPTO;
    pkt.header.crypto_key_id = 1;
    pkt.header.crypto_auth_data_len = 16;
    pkt.header.crypto_sequence = 22;
    pkt.body.hello.hello_interval = 10;
    pkt.body.hello.dead_interval = 40;

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_AUTH,
                       libospf_packet_write_with_context(&pkt, &ctx, out,
                                                         sizeof(out),
                                                         &written));
    TEST_ASSERT_EQ_SIZE(0, written);
    TEST_ASSERT_EQ_INT(1, digest_ctx.calls);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_reject_v2_crypto_auth_truncated_trailer(void)
{
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv2_hello_noauth) + 15u];
    size_t consumed;

    memcpy(fixture, fixture_ospfv2_hello_noauth,
           sizeof(fixture_ospfv2_hello_noauth));
    test_put_u16(fixture + 12, 0);
    test_put_u16(fixture + 14, LIBOSPF_AUTH_CRYPTO);
    fixture[19] = 16;

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, fixture,
                                            sizeof(fixture), &consumed));
    libospf_packet_destroy(&pkt);
}

static void test_reject_v2_unknown_auth_type(void)
{
    libospf_packet_t pkt;
    uint8_t fixture[sizeof(fixture_ospfv2_hello_noauth)];
    size_t consumed;

    memcpy(fixture, fixture_ospfv2_hello_noauth,
           sizeof(fixture_ospfv2_hello_noauth));
    test_put_u16(fixture + 12, 0);
    test_put_u16(fixture + 14, 99u);

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, fixture,
                                            sizeof(fixture), &consumed));
    libospf_packet_destroy(&pkt);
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

static void test_v2_db_desc_minimum_body_roundtrip(void)
{
    libospf_packet_t pkt;
    libospf_packet_t parsed;
    uint8_t out[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t consumed;
    size_t written;

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_type = LIBOSPF_PACKET_DB_DESC;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.body.db_desc.interface_mtu = 1500;
    pkt.body.db_desc.options = 0x42u;
    pkt.body.db_desc.flags = 0x07u;
    pkt.body.db_desc.sequence = 0x10203040u;

    written = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, out, sizeof(out),
                                            &written));
    TEST_ASSERT_EQ_SIZE(sizeof(out), written);
    TEST_ASSERT_EQ_INT(0x05, out[24]);
    TEST_ASSERT_EQ_INT(0xdc, out[25]);
    TEST_ASSERT_EQ_INT(0x42, out[26]);
    TEST_ASSERT_EQ_INT(0x07, out[27]);
    TEST_ASSERT_EQ_INT(0x10, out[28]);
    TEST_ASSERT_EQ_INT(0x20, out[29]);
    TEST_ASSERT_EQ_INT(0x30, out[30]);
    TEST_ASSERT_EQ_INT(0x40, out[31]);

    consumed = 0;
    libospf_packet_init(&parsed);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&parsed, LIBOSPF_VERSION_2, out,
                                            written, &consumed));
    TEST_ASSERT_EQ_SIZE(written, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, parsed.type);
    TEST_ASSERT_EQ_INT(1500, parsed.body.db_desc.interface_mtu);
    TEST_ASSERT_EQ_INT(0x42, parsed.body.db_desc.options);
    TEST_ASSERT_EQ_INT(0x07, parsed.body.db_desc.flags);
    TEST_ASSERT_EQ_INT(0x10203040, parsed.body.db_desc.sequence);
    TEST_ASSERT(parsed.raw_body == NULL);
    TEST_ASSERT_EQ_SIZE(0, parsed.raw_body_len);
    libospf_packet_destroy(&parsed);
}

static void test_reject_v2_db_desc_short_body(void)
{
    libospf_packet_t pkt;
    uint8_t fixture[LIBOSPF_OSPFV2_HEADER_LEN + 7u];
    size_t consumed;

    memset(fixture, 0, sizeof(fixture));
    fixture[0] = LIBOSPF_VERSION_2;
    fixture[1] = LIBOSPF_PACKET_DB_DESC;
    test_put_u16(fixture + 2, (uint16_t)sizeof(fixture));
    test_put_u32(fixture + 4, 0x01010101u);
    test_put_u16(fixture + 12, test_checksum_v2(fixture, sizeof(fixture)));

    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, fixture,
                                            sizeof(fixture), &consumed));
    libospf_packet_destroy(&pkt);
}

static void test_v2_ls_update_parse_failure_clears_lsa_array_state(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_packet_t pkt;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t consumed = 0;
    libospf_err_t rc;

    build_ls_update_packet(update, sizeof(update), LIBOSPF_LSA_ROUTER, 24);

    alloc_tracker_reset(&tracker);
    tracker.fail_after = 1;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));

    libospf_packet_init(&pkt);
    rc = libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, update, sizeof(update),
                              &consumed);

    libospf_allocator_reset();
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, rc);
    TEST_ASSERT_EQ_SIZE(0, pkt.body.ls_update.lsa_count);
    TEST_ASSERT(pkt.body.ls_update.lsas == NULL);
    libospf_packet_destroy(&pkt);
}

static void test_parse_v2_ls_update_derives_as_external_scope(void)
{
    libospf_packet_t pkt;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 36u];
    size_t consumed = 0;

    build_ls_update_packet(update, sizeof(update), LIBOSPF_LSA_AS_EXTERNAL,
                           36);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, update,
                                            sizeof(update), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(update), consumed);
    TEST_ASSERT_EQ_SIZE(1, pkt.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL,
                       pkt.body.ls_update.lsas[0].type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, pkt.body.ls_update.lsas[0].scope);
    libospf_packet_destroy(&pkt);
}

static void test_write_v2_ls_update_rejects_null_structured_lsa_array(void)
{
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t written = 0;

    memset(&pkt, 0, sizeof(pkt));
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.body.ls_update.lsa_count = 1;
    pkt.body.ls_update.lsas = NULL;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_packet_write(&pkt, out, sizeof(out),
                                            &written));
}

static void test_parse_v2_ls_ack_derives_as_external_scope(void)
{
    libospf_packet_t pkt;
    uint8_t ack[LIBOSPF_OSPFV2_HEADER_LEN + TEST_OSPF_V2_LSA_HEADER_LEN];
    size_t consumed = 0;

    build_ls_ack_packet(ack, sizeof(ack), LIBOSPF_LSA_AS_EXTERNAL);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, ack,
                                            sizeof(ack), &consumed));
    TEST_ASSERT_EQ_SIZE(sizeof(ack), consumed);
    TEST_ASSERT_EQ_SIZE(1, pkt.body.ls_ack.lsa_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL,
                       pkt.body.ls_ack.headers[0].type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, pkt.body.ls_ack.headers[0].scope);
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
        {"parse v2 crypto auth exposes trailer",
         test_parse_v2_crypto_auth_exposes_trailer},
        {"reject v2 crypto auth nonzero reserved",
         test_reject_v2_crypto_auth_nonzero_reserved},
        {"write v2 crypto auth appends trailer",
         test_write_v2_crypto_auth_appends_trailer},
        {"write v2 crypto auth uses digest callback",
         test_write_v2_crypto_auth_uses_digest_callback},
        {"write v2 crypto auth rejects replayed sequence",
         test_write_v2_crypto_auth_rejects_replayed_sequence},
        {"reject v2 crypto auth truncated trailer",
         test_reject_v2_crypto_auth_truncated_trailer},
        {"reject v2 unknown auth type", test_reject_v2_unknown_auth_type},
        {"reject v2 simple auth bad checksum",
         test_reject_v2_simple_auth_bad_checksum},
        {"reject v2 bad length", test_reject_v2_bad_length},
        {"v2 db desc minimum body roundtrip",
         test_v2_db_desc_minimum_body_roundtrip},
        {"reject v2 db desc short body", test_reject_v2_db_desc_short_body},
        {"v2 LSUpdate parse failure clears LSA array state",
         test_v2_ls_update_parse_failure_clears_lsa_array_state},
        {"parse v2 LSUpdate derives AS external scope",
         test_parse_v2_ls_update_derives_as_external_scope},
        {"parse v2 LSAck derives AS external scope",
         test_parse_v2_ls_ack_derives_as_external_scope},
        {"write v2 LSUpdate rejects null structured LSA array",
         test_write_v2_ls_update_rejects_null_structured_lsa_array},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
