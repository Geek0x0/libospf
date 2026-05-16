#include <libospf/auth.h>

#include "test_main.h"

#include <stdint.h>
#include <string.h>

typedef struct verifier_ctx {
    unsigned int calls;
    libospf_err_t result;
} verifier_ctx_t;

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

static void test_keyring_init_and_destroy_reset_fields(void)
{
    libospf_auth_keyring_t keyring;

    keyring.verify_fn = verifier;
    keyring.ctx = &keyring;

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT(keyring.verify_fn == NULL);
    TEST_ASSERT(keyring.ctx == NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_verifier(&keyring, verifier,
                                                         &keyring));
    libospf_auth_keyring_destroy(&keyring);
    TEST_ASSERT(keyring.verify_fn == NULL);
    TEST_ASSERT(keyring.ctx == NULL);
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

int main(void)
{
    const test_case_t tests[] = {
        {"simple password match and mismatch",
         test_simple_password_match_and_mismatch},
        {"simple password rejects null inputs",
         test_simple_password_rejects_null_inputs},
        {"crypto verifier callback", test_crypto_verifier_callback},
        {"keyring init and destroy reset fields",
         test_keyring_init_and_destroy_reset_fields},
        {"keyring accepts null verifier context",
         test_keyring_accepts_null_verifier_context},
        {"keyring rejects invalid arguments",
         test_keyring_rejects_invalid_arguments},
        {"keyring without verifier returns auth error",
         test_keyring_without_verifier_returns_auth_error},
        {"verifier failure propagates", test_verifier_failure_propagates},
        {"ospfv3 external security bypasses verifier",
         test_ospfv3_external_security_bypasses_verifier},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
