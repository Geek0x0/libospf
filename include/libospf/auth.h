#ifndef LIBOSPF_AUTH_H
#define LIBOSPF_AUTH_H

#include <libospf/types.h>

#include <stddef.h>
#include <stdint.h>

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

typedef struct libospf_auth_keyring {
    libospf_auth_verify_fn verify_fn;
    void *ctx;
} libospf_auth_keyring_t;

LIBOSPF_API void libospf_auth_keyring_init(libospf_auth_keyring_t *keyring);
LIBOSPF_API void libospf_auth_keyring_destroy(libospf_auth_keyring_t *keyring);
LIBOSPF_API libospf_err_t
libospf_auth_keyring_set_verifier(libospf_auth_keyring_t *keyring,
                                  libospf_auth_verify_fn verify_fn,
                                  void *ctx);
LIBOSPF_API libospf_err_t
libospf_auth_keyring_verify(const libospf_auth_keyring_t *keyring,
                            const libospf_auth_verify_request_t *req);
LIBOSPF_API libospf_err_t
libospf_auth_simple_verify(const uint8_t expected[8],
                           const uint8_t actual[8]);

#endif
