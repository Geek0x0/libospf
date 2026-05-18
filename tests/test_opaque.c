#include <libospf/opaque.h>

#include "test_main.h"

typedef struct callback_ctx {
    int originate_count;
    int refresh_count;
    int flush_count;
    libospf_lsa_scope_t last_scope;
    libospf_lsa_type_t last_type;
    uint32_t last_id;
} callback_ctx_t;

static libospf_err_t originate_cb(void *arg, libospf_lsa_t *lsa)
{
    callback_ctx_t *ctx = arg;

    ctx->originate_count++;
    ctx->last_scope = lsa->scope;
    ctx->last_type = lsa->type;
    lsa->id = LIBOSPF_OPAQUE_LSA_ID(7, 0x010203u);
    ctx->last_id = lsa->id;
    return LIBOSPF_OK;
}

static libospf_err_t refresh_cb(void *arg, libospf_lsa_t *lsa)
{
    callback_ctx_t *ctx = arg;

    ctx->refresh_count++;
    ctx->last_scope = lsa->scope;
    ctx->last_type = lsa->type;
    ctx->last_id = lsa->id;
    return LIBOSPF_OK;
}

static libospf_err_t flush_cb(void *arg, libospf_lsa_t *lsa)
{
    callback_ctx_t *ctx = arg;

    ctx->flush_count++;
    ctx->last_scope = lsa->scope;
    ctx->last_type = lsa->type;
    ctx->last_id = lsa->id;
    return LIBOSPF_OK;
}

static void test_register_and_lookup_by_scope_and_type(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration;
    const libospf_opaque_registration_t *found;
    callback_ctx_t ctx = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));

    registration.scope = LIBOSPF_LSA_SCOPE_AREA;
    registration.opaque_type = 7;
    registration.callbacks.originate = originate_cb;
    registration.callbacks.refresh = refresh_cb;
    registration.callbacks.flush = flush_cb;
    registration.callbacks.ctx = &ctx;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));

    found = libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_AREA, 7);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, found->scope);
    TEST_ASSERT_EQ_INT(7, found->opaque_type);
    TEST_ASSERT(found->callbacks.originate == originate_cb);
    TEST_ASSERT(found->callbacks.ctx == &ctx);
    TEST_ASSERT(libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_LINK, 7) ==
                NULL);
    TEST_ASSERT(libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_AREA, 8) ==
                NULL);

    libospf_opaque_registry_destroy(&registry);
}

static void test_duplicate_registration_is_rejected(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    registration.scope = LIBOSPF_LSA_SCOPE_LINK;
    registration.opaque_type = 1;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_opaque_register(&registry, &registration));

    libospf_opaque_registry_destroy(&registry);
}

static void test_invalid_scope_and_type_are_rejected(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));

    registration.scope = (libospf_lsa_scope_t)99;
    registration.opaque_type = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_register(&registry, &registration));

    registration.scope = LIBOSPF_LSA_SCOPE_AS;
    registration.opaque_type = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_register(&registry, &registration));

    registration.opaque_type = 255;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_register(NULL, &registration));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_register(&registry, NULL));
    TEST_ASSERT(libospf_opaque_lookup(NULL, LIBOSPF_LSA_SCOPE_AS, 255) == NULL);
    TEST_ASSERT(libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_AS, 0) ==
                NULL);

    libospf_opaque_registry_destroy(&registry);
}

static void test_callbacks_are_invoked_for_registered_type(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};
    callback_ctx_t ctx = {0};
    libospf_lsa_t lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    registration.scope = LIBOSPF_LSA_SCOPE_AS;
    registration.opaque_type = 7;
    registration.callbacks.originate = originate_cb;
    registration.callbacks.refresh = refresh_cb;
    registration.callbacks.flush = flush_cb;
    registration.callbacks.ctx = &ctx;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_originate(&registry, LIBOSPF_LSA_SCOPE_AS, 7, &lsa));
    TEST_ASSERT_EQ_INT(1, ctx.originate_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, ctx.last_scope);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AS, ctx.last_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AS, lsa.raw_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_OPAQUE_LSA_ID(7, 0x010203u), lsa.id);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_refresh(&registry, LIBOSPF_LSA_SCOPE_AS, 7, &lsa));
    TEST_ASSERT_EQ_INT(1, ctx.refresh_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_OPAQUE_LSA_ID(7, 0x010203u), ctx.last_id);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_flush(&registry, LIBOSPF_LSA_SCOPE_AS, 7, &lsa));
    TEST_ASSERT_EQ_INT(1, ctx.flush_count);

    libospf_lsa_destroy(&lsa);
    libospf_opaque_registry_destroy(&registry);
}

static void test_callback_invocation_rejects_missing_callbacks(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};
    libospf_lsa_t lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    registration.scope = LIBOSPF_LSA_SCOPE_AREA;
    registration.opaque_type = 4;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_UNSUPPORTED,
        libospf_opaque_originate(&registry, LIBOSPF_LSA_SCOPE_AREA, 4, &lsa));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_NOT_FOUND,
        libospf_opaque_refresh(&registry, LIBOSPF_LSA_SCOPE_AREA, 5, &lsa));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        libospf_opaque_flush(&registry, LIBOSPF_LSA_SCOPE_AREA, 0, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_flush(&registry, LIBOSPF_LSA_SCOPE_AREA,
                                            4, NULL));

    libospf_lsa_destroy(&lsa);
    libospf_opaque_registry_destroy(&registry);
}

static void test_opaque_lsa_scope_mapping_for_flooding(void)
{
    libospf_lsa_type_t lsa_type;
    libospf_lsa_scope_t scope;

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_lsa_type_for_scope(LIBOSPF_LSA_SCOPE_LINK, &lsa_type));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_LINK, lsa_type);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_scope_for_lsa_type(LIBOSPF_LSA_OPAQUE_LINK, &scope));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_LINK, scope);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_lsa_type_for_scope(LIBOSPF_LSA_SCOPE_AREA, &lsa_type));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AREA, lsa_type);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_scope_for_lsa_type(LIBOSPF_LSA_OPAQUE_AREA, &scope));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, scope);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_lsa_type_for_scope(LIBOSPF_LSA_SCOPE_AS, &lsa_type));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AS, lsa_type);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_scope_for_lsa_type(LIBOSPF_LSA_OPAQUE_AS, &scope));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, scope);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        libospf_opaque_lsa_type_for_scope((libospf_lsa_scope_t)99,
                                          &lsa_type));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_lsa_type_for_scope(
                           LIBOSPF_LSA_SCOPE_AREA, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_opaque_scope_for_lsa_type(LIBOSPF_LSA_ROUTER,
                                                        &scope));
}

int main(void)
{
    const test_case_t tests[] = {
        {"register and lookup by scope and type",
         test_register_and_lookup_by_scope_and_type},
        {"duplicate registration is rejected",
         test_duplicate_registration_is_rejected},
        {"invalid scope and type are rejected",
         test_invalid_scope_and_type_are_rejected},
        {"callbacks are invoked for registered type",
         test_callbacks_are_invoked_for_registered_type},
        {"callback invocation rejects missing callbacks",
         test_callback_invocation_rejects_missing_callbacks},
        {"opaque LSA scope mapping for flooding",
         test_opaque_lsa_scope_mapping_for_flooding},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
