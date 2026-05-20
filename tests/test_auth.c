#include <libospf/auth.h>

#include "test_main.h"

#include <stdint.h>
#include <string.h>

typedef struct verifier_ctx {
    unsigned int calls;
    libospf_err_t result;
} verifier_ctx_t;

typedef struct signer_ctx {
    unsigned int calls;
    libospf_err_t result;
} signer_ctx_t;

static libospf_err_t verifier(void *ctx,
                              const libospf_auth_verify_request_t *req)
{
    verifier_ctx_t *verifier_ctx = (verifier_ctx_t *)ctx;

    verifier_ctx->calls++;
    if (req == NULL || req->packet == NULL)
        return LIBOSPF_ERR_INVALID;

    return verifier_ctx->result;
}

static libospf_err_t null_ctx_verifier(void *ctx,
                                       const libospf_auth_verify_request_t *req)
{
    if (ctx != NULL || req == NULL)
        return LIBOSPF_ERR_INVALID;

    return LIBOSPF_OK;
}

static libospf_err_t signer(void *ctx, libospf_auth_digest_request_t *req)
{
    signer_ctx_t *signer_ctx = (signer_ctx_t *)ctx;

    signer_ctx->calls++;
    if (req == NULL || req->packet == NULL || req->key == NULL ||
        req->digest == NULL)
        return LIBOSPF_ERR_INVALID;
    if (req->digest_len != req->key->digest_len)
        return LIBOSPF_ERR_INVALID;

    memset(req->digest, 0xa5, req->digest_len);
    return signer_ctx->result;
}

static void test_simple_password_match_and_mismatch(void)
{
    uint8_t expected[8] = {'s', 'e', 'c', 'r', 'e', 't', 0, 0};
    uint8_t actual[8] = {'s', 'e', 'c', 'r', 'e', 't', 0, 0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_simple_verify(expected, actual));

    actual[0] = 'x';
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_AUTH,
                       libospf_auth_simple_verify(expected, actual));
}

static void test_simple_password_rejects_null_inputs(void)
{
    uint8_t password[8] = {'p', 'a', 's', 's', 'w', 'o', 'r', 'd'};

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_simple_verify(NULL, password));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_simple_verify(password, NULL));
}

static void test_crypto_verifier_callback(void)
{
    const uint8_t packet[] = {'p', 'a', 'c', 'k', 'e', 't'};
    const uint8_t digest[] = {'d', 'i', 'g', 'e', 's', 't'};
    verifier_ctx_t ctx = {0, LIBOSPF_OK};
    libospf_auth_keyring_t keyring;
    libospf_auth_verify_request_t req;

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_verifier(&keyring, verifier,
                                                         &ctx));

    memset(&req, 0, sizeof(req));
    req.version = LIBOSPF_VERSION_2;
    req.packet = packet;
    req.packet_len = sizeof(packet);
    req.key_id = 7;
    req.sequence = 42;
    req.digest = digest;
    req.digest_len = sizeof(digest);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_verify(&keyring, &req));
    TEST_ASSERT_EQ_INT(1, ctx.calls);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_crypto_verify_rejects_replayed_sequence_for_known_key(void)
{
    static const uint8_t secret[] = {'k'};
    static const uint8_t packet[] = {'p'};
    static const uint8_t digest[16] = {0};
    verifier_ctx_t ctx = {0, LIBOSPF_OK};
    libospf_auth_keyring_t keyring;
    libospf_auth_verify_request_t req;

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 7, "md5",
                                                    secret, sizeof(secret),
                                                    sizeof(digest)));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_verifier(&keyring, verifier,
                                                         &ctx));

    memset(&req, 0, sizeof(req));
    req.version = LIBOSPF_VERSION_2;
    req.packet = packet;
    req.packet_len = sizeof(packet);
    req.key_id = 7;
    req.sequence = 100;
    req.digest = digest;
    req.digest_len = sizeof(digest);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_verify(&keyring, &req));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_AUTH,
                       libospf_auth_keyring_verify(&keyring, &req));
    TEST_ASSERT_EQ_INT(1, ctx.calls);

    req.sequence = 101;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_verify(&keyring, &req));
    TEST_ASSERT_EQ_INT(2, ctx.calls);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_keyring_init_and_destroy_reset_fields(void)
{
    libospf_auth_keyring_t keyring;

    keyring.verify_fn = verifier;
    keyring.ctx = &keyring;
    keyring.sign_fn = signer;
    keyring.sign_ctx = &keyring;
    keyring.key_count = 1;

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT(keyring.verify_fn == NULL);
    TEST_ASSERT(keyring.ctx == NULL);
    TEST_ASSERT(keyring.sign_fn == NULL);
    TEST_ASSERT(keyring.sign_ctx == NULL);
    TEST_ASSERT_EQ_SIZE(0, keyring.key_count);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_verifier(&keyring, verifier,
                                                         &keyring));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_signer(&keyring, signer,
                                                       &keyring));
    libospf_auth_keyring_destroy(&keyring);
    TEST_ASSERT(keyring.verify_fn == NULL);
    TEST_ASSERT(keyring.ctx == NULL);
    TEST_ASSERT(keyring.sign_fn == NULL);
    TEST_ASSERT(keyring.sign_ctx == NULL);
    TEST_ASSERT_EQ_SIZE(0, keyring.key_count);
}

static void test_keyring_adds_and_looks_up_keys(void)
{
    static const uint8_t secret[] = {'s', 'e', 'c', 'r', 'e', 't'};
    libospf_auth_keyring_t keyring;
    const libospf_auth_key_t *key;

    libospf_auth_keyring_init(&keyring);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 7, "md5",
                                                    secret, sizeof(secret),
                                                    16));
    key = libospf_auth_keyring_lookup_key(&keyring, 7);
    TEST_ASSERT(key != NULL);
    TEST_ASSERT_EQ_INT(7, key->key_id);
    TEST_ASSERT(strcmp("md5", key->algorithm) == 0);
    TEST_ASSERT_MEM_EQ(secret, key->secret, sizeof(secret));
    TEST_ASSERT_EQ_SIZE(sizeof(secret), key->secret_len);
    TEST_ASSERT_EQ_INT(16, key->digest_len);

    TEST_ASSERT(libospf_auth_keyring_lookup_key(&keyring, 8) == NULL);
    libospf_auth_keyring_destroy(&keyring);
}

static void test_keyring_looks_up_key_by_algorithm(void)
{
    static const uint8_t secret[] = {1, 2, 3, 4};
    libospf_auth_keyring_t keyring;
    const libospf_auth_key_t *key;

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 1, "md5",
                                                    secret, sizeof(secret),
                                                    16));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 2, "sha256",
                                                    secret, sizeof(secret),
                                                    32));

    key = libospf_auth_keyring_lookup_algorithm(&keyring, "sha256");
    TEST_ASSERT(key != NULL);
    TEST_ASSERT_EQ_INT(2, key->key_id);
    TEST_ASSERT(libospf_auth_keyring_lookup_algorithm(&keyring, "sha1") ==
                NULL);
    TEST_ASSERT(libospf_auth_keyring_lookup_algorithm(&keyring, NULL) == NULL);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_keyring_rejects_duplicate_key_ids(void)
{
    static const uint8_t secret[] = {1};
    libospf_auth_keyring_t keyring;

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 3, "md5",
                                                    secret, sizeof(secret),
                                                    16));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_auth_keyring_add_key(&keyring, 3, "sha256",
                                                    secret, sizeof(secret),
                                                    32));
    libospf_auth_keyring_destroy(&keyring);
}

static void test_sign_callback_fills_digest_and_updates_sequence(void)
{
    static const uint8_t secret[] = {'k', 'e', 'y'};
    static const uint8_t packet[] = {'p', 'a', 'c', 'k', 'e', 't'};
    uint8_t digest[16];
    signer_ctx_t ctx = {0, LIBOSPF_OK};
    libospf_auth_keyring_t keyring;
    libospf_auth_digest_request_t req;

    memset(digest, 0, sizeof(digest));
    memset(&req, 0, sizeof(req));
    req.version = LIBOSPF_VERSION_2;
    req.packet = packet;
    req.packet_len = sizeof(packet);
    req.key_id = 9;
    req.sequence = 100;
    req.digest = digest;
    req.digest_len = sizeof(digest);

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 9, "md5",
                                                    secret, sizeof(secret),
                                                    sizeof(digest)));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_signer(&keyring, signer,
                                                       &ctx));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_sign(&keyring, &req));
    TEST_ASSERT_EQ_INT(1, ctx.calls);
    TEST_ASSERT_EQ_INT(0xa5, digest[0]);
    TEST_ASSERT_EQ_INT(100,
                       libospf_auth_keyring_lookup_key(&keyring, 9)
                           ->last_sequence);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_sign_rejects_non_monotonic_sequences_per_key(void)
{
    static const uint8_t secret[] = {'k'};
    static const uint8_t packet[] = {'p'};
    uint8_t digest[16];
    signer_ctx_t ctx = {0, LIBOSPF_OK};
    libospf_auth_keyring_t keyring;
    libospf_auth_digest_request_t req;

    memset(&req, 0, sizeof(req));
    req.version = LIBOSPF_VERSION_2;
    req.packet = packet;
    req.packet_len = sizeof(packet);
    req.key_id = 1;
    req.sequence = 10;
    req.digest = digest;
    req.digest_len = sizeof(digest);

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 1, "md5",
                                                    secret, sizeof(secret),
                                                    sizeof(digest)));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 2, "md5",
                                                    secret, sizeof(secret),
                                                    sizeof(digest)));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_signer(&keyring, signer,
                                                       &ctx));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_sign(&keyring, &req));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_AUTH,
                       libospf_auth_keyring_sign(&keyring, &req));
    req.sequence = 9;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_AUTH,
                       libospf_auth_keyring_sign(&keyring, &req));
    req.key_id = 2;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_sign(&keyring, &req));
    TEST_ASSERT_EQ_INT(2, ctx.calls);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_keyring_accepts_null_verifier_context(void)
{
    libospf_auth_keyring_t keyring;
    libospf_auth_verify_request_t req;

    memset(&req, 0, sizeof(req));
    libospf_auth_keyring_init(&keyring);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_verifier(
                           &keyring, null_ctx_verifier, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_verify(&keyring, &req));

    libospf_auth_keyring_destroy(&keyring);
}

static void test_keyring_rejects_invalid_arguments(void)
{
    libospf_auth_keyring_t keyring;
    libospf_auth_verify_request_t req;

    memset(&req, 0, sizeof(req));
    libospf_auth_keyring_init(&keyring);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_set_verifier(NULL, verifier,
                                                         NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_set_verifier(&keyring, NULL,
                                                         NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_verify(NULL, &req));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_verify(&keyring, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_set_signer(NULL, signer, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_set_signer(&keyring, NULL, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_add_key(NULL, 1, "md5", NULL, 0,
                                                    16));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_sign(NULL, NULL));

    libospf_auth_keyring_destroy(&keyring);
}

static void test_keyring_without_verifier_returns_auth_error(void)
{
    libospf_auth_keyring_t keyring;
    libospf_auth_verify_request_t req;

    memset(&req, 0, sizeof(req));
    libospf_auth_keyring_init(&keyring);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_AUTH,
                       libospf_auth_keyring_verify(&keyring, &req));

    libospf_auth_keyring_destroy(&keyring);
}

static void test_verifier_failure_propagates(void)
{
    uint8_t packet[] = {1};
    verifier_ctx_t ctx = {0, LIBOSPF_ERR_AUTH};
    libospf_auth_keyring_t keyring;
    libospf_auth_verify_request_t req;

    memset(&req, 0, sizeof(req));
    req.packet = packet;
    req.packet_len = sizeof(packet);

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_verifier(&keyring, verifier,
                                                         &ctx));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_AUTH,
                       libospf_auth_keyring_verify(&keyring, &req));
    TEST_ASSERT_EQ_INT(1, ctx.calls);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_ospfv3_external_security_bypasses_verifier(void)
{
    verifier_ctx_t ctx = {0, LIBOSPF_ERR_AUTH};
    libospf_auth_keyring_t keyring;
    libospf_auth_verify_request_t req;

    memset(&req, 0, sizeof(req));
    req.version = LIBOSPF_VERSION_3;
    req.external_security_valid = 1;

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_verifier(&keyring, verifier,
                                                         &ctx));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_verify(&keyring, &req));
    TEST_ASSERT_EQ_INT(0, ctx.calls);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_keyring_null_lifecycle_and_lookup_are_safe(void)
{
    libospf_auth_keyring_init(NULL);
    libospf_auth_keyring_destroy(NULL);
    TEST_ASSERT(libospf_auth_keyring_lookup_key(NULL, 1) == NULL);
    TEST_ASSERT(libospf_auth_keyring_lookup_algorithm(NULL, "md5") == NULL);
}

static void test_keyring_add_key_rejects_invalid_key_material(void)
{
    static const uint8_t secret[] = {'s'};
    libospf_auth_keyring_t keyring;

    libospf_auth_keyring_init(&keyring);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_add_key(&keyring, 1, NULL, secret,
                                                    sizeof(secret), 16));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_add_key(&keyring, 1, "", secret,
                                                    sizeof(secret), 16));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_add_key(&keyring, 1, "md5", NULL,
                                                    sizeof(secret), 16));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_add_key(&keyring, 1, "md5", NULL, 0,
                                                    0));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_auth_keyring_add_key(&keyring, 1,
                                                    "123456789abcdef0", secret,
                                                    sizeof(secret), 16));
    TEST_ASSERT(libospf_auth_keyring_lookup_key(&keyring, 1) == NULL);
    TEST_ASSERT(libospf_auth_keyring_lookup_algorithm(&keyring, "md5") == NULL);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_keyring_rejects_keys_after_capacity_is_full(void)
{
    static const uint8_t secret[] = {'s'};
    libospf_auth_keyring_t keyring;

    libospf_auth_keyring_init(&keyring);

    for (uint8_t key_id = 0; key_id < LIBOSPF_AUTH_KEYRING_MAX_KEYS; key_id++) {
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_auth_keyring_add_key(&keyring, key_id, "md5",
                                                        secret, sizeof(secret),
                                                        16));
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BUFFER,
                       libospf_auth_keyring_add_key(&keyring, 99, "md5", secret,
                                                    sizeof(secret), 16));
    TEST_ASSERT(libospf_auth_keyring_lookup_key(&keyring, 0) != NULL);
    TEST_ASSERT(libospf_auth_keyring_lookup_key(
                    &keyring, LIBOSPF_AUTH_KEYRING_MAX_KEYS - 1u) != NULL);
    TEST_ASSERT(libospf_auth_keyring_lookup_key(&keyring, 99) == NULL);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_sign_rejects_invalid_request_before_callback(void)
{
    static const uint8_t secret[] = {'k'};
    static const uint8_t packet[] = {'p'};
    uint8_t digest[16];
    signer_ctx_t ctx = {0, LIBOSPF_OK};
    libospf_auth_keyring_t keyring;
    libospf_auth_digest_request_t req;

    memset(&req, 0, sizeof(req));
    req.version = LIBOSPF_VERSION_2;
    req.packet = packet;
    req.packet_len = sizeof(packet);
    req.key_id = 1;
    req.sequence = 1;
    req.digest = digest;
    req.digest_len = sizeof(digest);

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 1, "md5", secret,
                                                    sizeof(secret),
                                                    sizeof(digest)));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_signer(&keyring, signer, &ctx));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_sign(&keyring, NULL));
    req.packet = NULL;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_sign(&keyring, &req));
    req.packet = packet;
    req.digest = NULL;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_sign(&keyring, &req));
    req.digest = digest;
    TEST_ASSERT_EQ_INT(0, ctx.calls);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_sign_rejects_missing_signer_key_and_digest_mismatch(void)
{
    static const uint8_t secret[] = {'k'};
    static const uint8_t packet[] = {'p'};
    uint8_t digest[16];
    signer_ctx_t ctx = {0, LIBOSPF_OK};
    libospf_auth_keyring_t keyring;
    libospf_auth_digest_request_t req;

    memset(&req, 0, sizeof(req));
    req.version = LIBOSPF_VERSION_2;
    req.packet = packet;
    req.packet_len = sizeof(packet);
    req.key_id = 1;
    req.sequence = 1;
    req.digest = digest;
    req.digest_len = sizeof(digest);

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_AUTH,
                       libospf_auth_keyring_sign(&keyring, &req));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_signer(&keyring, signer, &ctx));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_auth_keyring_sign(&keyring, &req));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 1, "md5", secret,
                                                    sizeof(secret), 8));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_auth_keyring_sign(&keyring, &req));
    TEST_ASSERT_EQ_INT(0, ctx.calls);

    libospf_auth_keyring_destroy(&keyring);
}

static void test_signer_failure_does_not_advance_sequence(void)
{
    static const uint8_t secret[] = {'k'};
    static const uint8_t packet[] = {'p'};
    uint8_t digest[16];
    signer_ctx_t ctx = {0, LIBOSPF_ERR_AUTH};
    libospf_auth_keyring_t keyring;
    libospf_auth_digest_request_t req;

    memset(&req, 0, sizeof(req));
    req.version = LIBOSPF_VERSION_2;
    req.packet = packet;
    req.packet_len = sizeof(packet);
    req.key_id = 1;
    req.sequence = 1;
    req.digest = digest;
    req.digest_len = sizeof(digest);

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 1, "md5", secret,
                                                    sizeof(secret),
                                                    sizeof(digest)));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_signer(&keyring, signer, &ctx));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_AUTH,
                       libospf_auth_keyring_sign(&keyring, &req));
    TEST_ASSERT_EQ_INT(1, ctx.calls);
    ctx.result = LIBOSPF_OK;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_sign(&keyring, &req));
    TEST_ASSERT_EQ_INT(2, ctx.calls);
    TEST_ASSERT_EQ_INT(0xa5, digest[0]);

    libospf_auth_keyring_destroy(&keyring);
}

int main(void)
{
    const test_case_t tests[] = {
        {"simple password match and mismatch",
         test_simple_password_match_and_mismatch},
        {"simple password rejects null inputs",
         test_simple_password_rejects_null_inputs},
        {"crypto verifier callback", test_crypto_verifier_callback},
        {"crypto verify rejects replayed sequence for known key",
         test_crypto_verify_rejects_replayed_sequence_for_known_key},
        {"keyring init and destroy reset fields",
         test_keyring_init_and_destroy_reset_fields},
        {"keyring adds and looks up keys", test_keyring_adds_and_looks_up_keys},
        {"keyring looks up key by algorithm",
         test_keyring_looks_up_key_by_algorithm},
        {"keyring rejects duplicate key IDs",
         test_keyring_rejects_duplicate_key_ids},
        {"sign callback fills digest and updates sequence",
         test_sign_callback_fills_digest_and_updates_sequence},
        {"sign rejects non-monotonic sequences per key",
         test_sign_rejects_non_monotonic_sequences_per_key},
        {"keyring accepts null verifier context",
         test_keyring_accepts_null_verifier_context},
        {"keyring rejects invalid arguments",
         test_keyring_rejects_invalid_arguments},
        {"keyring without verifier returns auth error",
         test_keyring_without_verifier_returns_auth_error},
        {"verifier failure propagates", test_verifier_failure_propagates},
        {"ospfv3 external security bypasses verifier",
         test_ospfv3_external_security_bypasses_verifier},
        {"keyring null lifecycle and lookup are safe",
         test_keyring_null_lifecycle_and_lookup_are_safe},
        {"keyring add key rejects invalid key material",
         test_keyring_add_key_rejects_invalid_key_material},
        {"keyring rejects keys after capacity is full",
         test_keyring_rejects_keys_after_capacity_is_full},
        {"sign rejects invalid request before callback",
         test_sign_rejects_invalid_request_before_callback},
        {"sign rejects missing signer key and digest mismatch",
         test_sign_rejects_missing_signer_key_and_digest_mismatch},
        {"signer failure does not advance sequence",
         test_signer_failure_does_not_advance_sequence},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
