#include <libospf/auth.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

void libospf_auth_keyring_init(libospf_auth_keyring_t *keyring)
{
    if (keyring == NULL)
        return;

    memset(keyring, 0, sizeof(*keyring));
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
libospf_auth_keyring_set_signer(libospf_auth_keyring_t *keyring,
                                libospf_auth_digest_fn sign_fn, void *ctx)
{
    if (keyring == NULL || sign_fn == NULL)
        return LIBOSPF_ERR_INVALID;

    keyring->sign_fn = sign_fn;
    keyring->sign_ctx = ctx;
    return LIBOSPF_OK;
}

static libospf_auth_key_t *lookup_key_mutable(libospf_auth_keyring_t *keyring,
                                              uint8_t key_id)
{
    size_t i;

    if (keyring == NULL)
        return NULL;

    for (i = 0; i < keyring->key_count; i++) {
        if (keyring->keys[i].key_id == key_id)
            return &keyring->keys[i];
    }

    return NULL;
}

const libospf_auth_key_t *
libospf_auth_keyring_lookup_key(const libospf_auth_keyring_t *keyring,
                                uint8_t key_id)
{
    size_t i;

    if (keyring == NULL)
        return NULL;

    for (i = 0; i < keyring->key_count; i++) {
        if (keyring->keys[i].key_id == key_id)
            return &keyring->keys[i];
    }

    return NULL;
}

const libospf_auth_key_t *
libospf_auth_keyring_lookup_algorithm(const libospf_auth_keyring_t *keyring,
                                      const char *algorithm)
{
    size_t i;

    if (keyring == NULL || algorithm == NULL)
        return NULL;

    for (i = 0; i < keyring->key_count; i++) {
        if (strcmp(keyring->keys[i].algorithm, algorithm) == 0)
            return &keyring->keys[i];
    }

    return NULL;
}

libospf_err_t libospf_auth_keyring_add_key(libospf_auth_keyring_t *keyring,
                                           uint8_t key_id,
                                           const char *algorithm,
                                           const uint8_t *secret,
                                           size_t secret_len,
                                           uint8_t digest_len)
{
    libospf_auth_key_t *key;
    size_t algorithm_len;

    if (keyring == NULL || algorithm == NULL || algorithm[0] == '\0' ||
        (secret == NULL && secret_len != 0) || digest_len == 0)
        return LIBOSPF_ERR_INVALID;
    if (keyring->key_count >= LIBOSPF_AUTH_KEYRING_MAX_KEYS)
        return LIBOSPF_ERR_BUFFER;
    if (libospf_auth_keyring_lookup_key(keyring, key_id) != NULL)
        return LIBOSPF_ERR_EXISTS;

    algorithm_len = strlen(algorithm);
    if (algorithm_len >= LIBOSPF_AUTH_ALGORITHM_NAME_MAX)
        return LIBOSPF_ERR_BAD_LEN;

    key = &keyring->keys[keyring->key_count++];
    memset(key, 0, sizeof(*key));
    key->key_id = key_id;
    memcpy(key->algorithm, algorithm, algorithm_len + 1u);
    key->secret = secret;
    key->secret_len = secret_len;
    key->digest_len = digest_len;
    return LIBOSPF_OK;
}

libospf_err_t
libospf_auth_keyring_verify(const libospf_auth_keyring_t *keyring,
                            const libospf_auth_verify_request_t *req)
{
    libospf_auth_keyring_t *mutable_keyring;
    libospf_auth_key_t *key;
    libospf_err_t rc;

    if (keyring == NULL || req == NULL)
        return LIBOSPF_ERR_INVALID;

    if (req->version == LIBOSPF_VERSION_3 &&
        req->external_security_valid != 0)
        return LIBOSPF_OK;

    if (keyring->verify_fn == NULL)
        return LIBOSPF_ERR_AUTH;

    mutable_keyring = (libospf_auth_keyring_t *)keyring;
    key = lookup_key_mutable(mutable_keyring, req->key_id);
    if (key != NULL) {
        if (req->digest_len != key->digest_len)
            return LIBOSPF_ERR_AUTH;
        if (key->sequence_valid != 0 && req->sequence <= key->last_sequence)
            return LIBOSPF_ERR_AUTH;
    }

    rc = keyring->verify_fn(keyring->ctx, req);
    if (rc != LIBOSPF_OK)
        return rc;

    if (key != NULL) {
        key->last_sequence = req->sequence;
        key->sequence_valid = 1;
    }

    return LIBOSPF_OK;
}

libospf_err_t libospf_auth_keyring_sign(libospf_auth_keyring_t *keyring,
                                        libospf_auth_digest_request_t *req)
{
    libospf_auth_key_t *key;
    libospf_err_t err;

    if (keyring == NULL || req == NULL || req->packet == NULL ||
        req->digest == NULL)
        return LIBOSPF_ERR_INVALID;
    if (keyring->sign_fn == NULL)
        return LIBOSPF_ERR_AUTH;

    key = lookup_key_mutable(keyring, req->key_id);
    if (key == NULL)
        return LIBOSPF_ERR_NOT_FOUND;
    if (req->digest_len != key->digest_len)
        return LIBOSPF_ERR_INVALID;
    if (key->sequence_valid != 0 && req->sequence <= key->last_sequence)
        return LIBOSPF_ERR_AUTH;

    req->key = key;
    err = keyring->sign_fn(keyring->sign_ctx, req);
    if (err != LIBOSPF_OK)
        return err;

    key->last_sequence = req->sequence;
    key->sequence_valid = 1;
    return LIBOSPF_OK;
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
