#ifndef LIBOSPF_LSA_H
#define LIBOSPF_LSA_H

#include <libospf/types.h>

#include <stddef.h>
#include <stdint.h>

typedef enum libospf_lsa_type {
    LIBOSPF_LSA_UNKNOWN = 0,
    LIBOSPF_LSA_ROUTER = 1,
    LIBOSPF_LSA_NETWORK = 2,
    LIBOSPF_LSA_SUMMARY = 3,
    LIBOSPF_LSA_V3_INTER_AREA_PREFIX = 3,
    LIBOSPF_LSA_ASBR_SUMMARY = 4,
    LIBOSPF_LSA_V3_INTER_AREA_ROUTER = 4,
    LIBOSPF_LSA_AS_EXTERNAL = 5,
    LIBOSPF_LSA_V3_AS_EXTERNAL = 5,
    LIBOSPF_LSA_NSSA = 7,
    LIBOSPF_LSA_V3_NSSA = 7,
    LIBOSPF_LSA_V3_LINK = 8,
    LIBOSPF_LSA_V3_INTRA_AREA_PREFIX = 9,
    LIBOSPF_LSA_OPAQUE_LINK = 9,
    LIBOSPF_LSA_OPAQUE_AREA = 10,
    LIBOSPF_LSA_OPAQUE_AS = 11,
    LIBOSPF_LSA_V3_GRACE = 11
} libospf_lsa_type_t;

typedef enum libospf_lsa_scope {
    LIBOSPF_LSA_SCOPE_LINK,
    LIBOSPF_LSA_SCOPE_AREA,
    LIBOSPF_LSA_SCOPE_AS
} libospf_lsa_scope_t;

typedef enum libospf_lsa_validate_flags {
    LIBOSPF_LSA_VALIDATE_LENGTH = 1u << 0,
    LIBOSPF_LSA_VALIDATE_CHECKSUM = 1u << 1,
    LIBOSPF_LSA_VALIDATE_SCOPE = 1u << 2
} libospf_lsa_validate_flags_t;

typedef enum libospf_lsa_freshness {
    LIBOSPF_LSA_OLDER = -1,
    LIBOSPF_LSA_SAME = 0,
    LIBOSPF_LSA_NEWER = 1
} libospf_lsa_freshness_t;

typedef struct libospf_lsa {
    libospf_version_t version;
    libospf_lsa_type_t type;
    libospf_lsa_scope_t scope;
    uint16_t age;
    uint8_t options;
    uint32_t id;
    uint32_t adv_router;
    uint32_t sequence;
    uint16_t checksum;
    uint16_t length;
    uint8_t *body;
    size_t body_len;
    uint16_t raw_type;
} libospf_lsa_t;

LIBOSPF_API void libospf_lsa_init(libospf_lsa_t *lsa);
LIBOSPF_API void libospf_lsa_destroy(libospf_lsa_t *lsa);
LIBOSPF_API libospf_err_t
libospf_lsa_parse(libospf_lsa_t *lsa, libospf_version_t version,
                  libospf_lsa_scope_t scope_hint, const uint8_t *buf,
                  size_t len, size_t *consumed);
LIBOSPF_API libospf_err_t
libospf_lsa_write(const libospf_lsa_t *lsa, uint8_t *buf, size_t buf_len,
                  size_t *written);
LIBOSPF_API libospf_err_t libospf_lsa_validate(const libospf_lsa_t *lsa,
                                               unsigned int flags);
LIBOSPF_API libospf_err_t libospf_lsa_checksum(const libospf_lsa_t *lsa,
                                               uint16_t *checksum);
LIBOSPF_API libospf_err_t
libospf_lsa_compare_freshness(const libospf_lsa_t *candidate,
                              const libospf_lsa_t *current,
                              libospf_lsa_freshness_t *result);

#endif
