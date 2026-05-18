#ifndef LIBOSPF_AUTH_H
#define LIBOSPF_AUTH_H

#include <libospf/types.h>

#include <stddef.h>
#include <stdint.h>

/* Fixed maximum number of keys stored directly in a keyring. */
#define LIBOSPF_AUTH_KEYRING_MAX_KEYS 16u

/* Maximum algorithm name storage, including the terminating NUL. */
#define LIBOSPF_AUTH_ALGORITHM_NAME_MAX 16u

typedef struct libospf_auth_key {
    uint8_t key_id;
    char algorithm[LIBOSPF_AUTH_ALGORITHM_NAME_MAX];
    const uint8_t *secret;
    size_t secret_len;
    uint8_t digest_len;
    uint32_t last_sequence;
    int sequence_valid;
} libospf_auth_key_t;

typedef struct libospf_auth_verify_request {
    libospf_version_t version;
    const uint8_t *packet;
    size_t packet_len;
    uint8_t key_id;
    uint32_t sequence;
    const uint8_t *digest;
    size_t digest_len;
    int external_security_valid;
} libospf_auth_verify_request_t;

typedef libospf_err_t (*libospf_auth_verify_fn)(
    void *ctx, const libospf_auth_verify_request_t *req);

typedef struct libospf_auth_digest_request {
    libospf_version_t version;
    const uint8_t *packet;
    size_t packet_len;
    uint8_t key_id;
    uint32_t sequence;
    const libospf_auth_key_t *key;
    uint8_t *digest;
    size_t digest_len;
} libospf_auth_digest_request_t;

typedef libospf_err_t (*libospf_auth_digest_fn)(
    void *ctx, libospf_auth_digest_request_t *req);

typedef struct libospf_auth_keyring {
    libospf_auth_verify_fn verify_fn;
    void *ctx;
    libospf_auth_digest_fn sign_fn;
    void *sign_ctx;
    libospf_auth_key_t keys[LIBOSPF_AUTH_KEYRING_MAX_KEYS];
    size_t key_count;
} libospf_auth_keyring_t;

LIBOSPF_API void libospf_auth_keyring_init(libospf_auth_keyring_t *keyring);
LIBOSPF_API void libospf_auth_keyring_destroy(libospf_auth_keyring_t *keyring);
LIBOSPF_API libospf_err_t
libospf_auth_keyring_set_verifier(libospf_auth_keyring_t *keyring,
                                  libospf_auth_verify_fn verify_fn,
                                  void *ctx);
LIBOSPF_API libospf_err_t
libospf_auth_keyring_set_signer(libospf_auth_keyring_t *keyring,
                                libospf_auth_digest_fn sign_fn,
                                void *ctx);

/*
 * Stores a borrowed secret pointer; the caller must keep it alive until the
 * keyring is destroyed/reinitialized or until future key replacement.
 */
LIBOSPF_API libospf_err_t
libospf_auth_keyring_add_key(libospf_auth_keyring_t *keyring,
                             uint8_t key_id, const char *algorithm,
                             const uint8_t *secret, size_t secret_len,
                             uint8_t digest_len);

/*
 * Returned keys are owned by the keyring and must not be freed or mutated.
 * Pointers are invalid after init/destroy or mutating keyring operations.
 */
LIBOSPF_API const libospf_auth_key_t *
libospf_auth_keyring_lookup_key(const libospf_auth_keyring_t *keyring,
                                uint8_t key_id);

/*
 * Returned keys are owned by the keyring and must not be freed or mutated.
 * Pointers are invalid after init/destroy or mutating keyring operations.
 */
LIBOSPF_API const libospf_auth_key_t *
libospf_auth_keyring_lookup_algorithm(const libospf_auth_keyring_t *keyring,
                                      const char *algorithm);
LIBOSPF_API libospf_err_t
libospf_auth_keyring_verify(const libospf_auth_keyring_t *keyring,
                            const libospf_auth_verify_request_t *req);
LIBOSPF_API libospf_err_t
libospf_auth_keyring_sign(libospf_auth_keyring_t *keyring,
                          libospf_auth_digest_request_t *req);
LIBOSPF_API libospf_err_t
libospf_auth_simple_verify(const uint8_t expected[8],
                           const uint8_t actual[8]);

#endif
