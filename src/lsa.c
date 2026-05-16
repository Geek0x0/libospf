#include <libospf/alloc.h>
#include <libospf/lsa.h>

#include <string.h>

#define OSPF_LSA_VALIDATE_KNOWN_FLAGS                                          \
    (LIBOSPF_LSA_VALIDATE_LENGTH | LIBOSPF_LSA_VALIDATE_CHECKSUM |             \
     LIBOSPF_LSA_VALIDATE_SCOPE)

libospf_err_t ospf_lsa_parse_v2(libospf_lsa_t *lsa,
                                libospf_lsa_scope_t scope_hint,
                                const uint8_t *buf, size_t len,
                                size_t *consumed);
libospf_err_t ospf_lsa_write_v2(const libospf_lsa_t *lsa, uint8_t *buf,
                                size_t buf_len, size_t *written);
libospf_err_t ospf_lsa_validate_v2(const libospf_lsa_t *lsa,
                                   unsigned int flags);
libospf_err_t ospf_lsa_checksum_v2(const libospf_lsa_t *lsa,
                                   uint16_t *checksum);
libospf_err_t ospf_lsa_parse_v3(libospf_lsa_t *lsa,
                                libospf_lsa_scope_t scope_hint,
                                const uint8_t *buf, size_t len,
                                size_t *consumed);
libospf_err_t ospf_lsa_write_v3(const libospf_lsa_t *lsa, uint8_t *buf,
                                size_t buf_len, size_t *written);
libospf_err_t ospf_lsa_validate_v3(const libospf_lsa_t *lsa,
                                   unsigned int flags);
libospf_err_t ospf_lsa_checksum_v3(const libospf_lsa_t *lsa,
                                   uint16_t *checksum);

void libospf_lsa_init(libospf_lsa_t *lsa)
{
    if (lsa == NULL)
        return;

    memset(lsa, 0, sizeof(*lsa));
    lsa->type = LIBOSPF_LSA_UNKNOWN;
}

void libospf_lsa_destroy(libospf_lsa_t *lsa)
{
    if (lsa == NULL)
        return;

    libospf_free(lsa->body);
    libospf_lsa_init(lsa);
}

libospf_err_t libospf_lsa_parse(libospf_lsa_t *lsa,
                                libospf_version_t version,
                                libospf_lsa_scope_t scope_hint,
                                const uint8_t *buf, size_t len,
                                size_t *consumed)
{
    if (lsa == NULL || buf == NULL || consumed == NULL)
        return LIBOSPF_ERR_INVALID;

    *consumed = 0;

    switch (version) {
    case LIBOSPF_VERSION_2:
        libospf_lsa_destroy(lsa);
        return ospf_lsa_parse_v2(lsa, scope_hint, buf, len, consumed);
    case LIBOSPF_VERSION_3:
        libospf_lsa_destroy(lsa);
        return ospf_lsa_parse_v3(lsa, scope_hint, buf, len, consumed);
    default:
        return LIBOSPF_ERR_BAD_TYPE;
    }
}

libospf_err_t libospf_lsa_write(const libospf_lsa_t *lsa, uint8_t *buf,
                                size_t buf_len, size_t *written)
{
    if (lsa == NULL || buf == NULL || written == NULL)
        return LIBOSPF_ERR_INVALID;

    *written = 0;

    switch (lsa->version) {
    case LIBOSPF_VERSION_2:
        return ospf_lsa_write_v2(lsa, buf, buf_len, written);
    case LIBOSPF_VERSION_3:
        return ospf_lsa_write_v3(lsa, buf, buf_len, written);
    default:
        return LIBOSPF_ERR_BAD_TYPE;
    }
}

libospf_err_t libospf_lsa_validate(const libospf_lsa_t *lsa,
                                   unsigned int flags)
{
    if (lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    if ((flags & ~OSPF_LSA_VALIDATE_KNOWN_FLAGS) != 0)
        return LIBOSPF_ERR_UNSUPPORTED;

    switch (lsa->version) {
    case LIBOSPF_VERSION_2:
        return ospf_lsa_validate_v2(lsa, flags);
    case LIBOSPF_VERSION_3:
        return ospf_lsa_validate_v3(lsa, flags);
    default:
        return LIBOSPF_ERR_BAD_TYPE;
    }
}

libospf_err_t libospf_lsa_checksum(const libospf_lsa_t *lsa,
                                   uint16_t *checksum)
{
    if (lsa == NULL || checksum == NULL)
        return LIBOSPF_ERR_INVALID;

    *checksum = 0;

    switch (lsa->version) {
    case LIBOSPF_VERSION_2:
        return ospf_lsa_checksum_v2(lsa, checksum);
    case LIBOSPF_VERSION_3:
        return ospf_lsa_checksum_v3(lsa, checksum);
    default:
        return LIBOSPF_ERR_BAD_TYPE;
    }
}
