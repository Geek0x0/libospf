#include <libospf/auth.h>

#include <stddef.h>
#include <stdint.h>

void libospf_auth_keyring_init(libospf_auth_keyring_t *keyring)
{
    if (keyring == NULL)
        return;

    keyring->verify_fn = NULL;
    keyring->ctx = NULL;
}

void libospf_auth_keyring_destroy(libospf_auth_keyring_t *keyring)
{
    libospf_auth_keyring_init(keyring);
}

libospf_err_t
libospf_auth_keyring_set_verifier(libospf_auth_keyring_t *keyring,
                                  libospf_auth_verify_fn verify_fn, void *ctx)
{
    if (keyring == NULL || verify_fn == NULL)
        return LIBOSPF_ERR_INVALID;

    keyring->verify_fn = verify_fn;
    keyring->ctx = ctx;
    return LIBOSPF_OK;
}

libospf_err_t
libospf_auth_keyring_verify(const libospf_auth_keyring_t *keyring,
                            const libospf_auth_verify_request_t *req)
{
    if (keyring == NULL || req == NULL)
        return LIBOSPF_ERR_INVALID;

    if (req->version == LIBOSPF_VERSION_3 &&
        req->external_security_valid != 0)
        return LIBOSPF_OK;

    if (keyring->verify_fn == NULL)
        return LIBOSPF_ERR_AUTH;

    return keyring->verify_fn(keyring->ctx, req);
}

libospf_err_t libospf_auth_simple_verify(const uint8_t expected[8],
                                         const uint8_t actual[8])
{
    uint8_t diff = 0;

    if (expected == NULL || actual == NULL)
        return LIBOSPF_ERR_INVALID;

    for (size_t i = 0; i < 8u; i++)
        diff |= (uint8_t)(expected[i] ^ actual[i]);

    return diff == 0 ? LIBOSPF_OK : LIBOSPF_ERR_AUTH;
}
