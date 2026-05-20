#include <libospf/alloc.h>
#include <libospf/lsa.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

#define OSPF_V3_LSA_HEADER_LEN 20u
#define OSPF_V3_LSA_CHECKSUM_OFFSET 16u
#define OSPF_V3_LSA_FUNCTION_MASK 0x1fffU
#define OSPF_V3_LSA_SCOPE_MASK 0x6000U
#define OSPF_V3_LSA_SCOPE_SHIFT 13u
#define OSPF_V3_LSA_VALIDATE_KNOWN_FLAGS                                      \
    (LIBOSPF_LSA_VALIDATE_LENGTH | LIBOSPF_LSA_VALIDATE_CHECKSUM |             \
     LIBOSPF_LSA_VALIDATE_SCOPE)

libospf_err_t ospf_lsa_checksum_v3(const libospf_lsa_t *lsa,
                                   uint16_t *checksum);

static libospf_lsa_type_t lsa_type_from_function(uint16_t function)
{
    switch (function) {
    case LIBOSPF_LSA_ROUTER:
        return LIBOSPF_LSA_ROUTER;
    case LIBOSPF_LSA_NETWORK:
        return LIBOSPF_LSA_NETWORK;
    case LIBOSPF_LSA_V3_INTER_AREA_PREFIX:
        return LIBOSPF_LSA_V3_INTER_AREA_PREFIX;
    case LIBOSPF_LSA_V3_INTER_AREA_ROUTER:
        return LIBOSPF_LSA_V3_INTER_AREA_ROUTER;
    case LIBOSPF_LSA_V3_AS_EXTERNAL:
        return LIBOSPF_LSA_V3_AS_EXTERNAL;
    case LIBOSPF_LSA_V3_NSSA:
        return LIBOSPF_LSA_V3_NSSA;
    case LIBOSPF_LSA_V3_LINK:
        return LIBOSPF_LSA_V3_LINK;
    case LIBOSPF_LSA_V3_INTRA_AREA_PREFIX:
        return LIBOSPF_LSA_V3_INTRA_AREA_PREFIX;
    case LIBOSPF_LSA_V3_GRACE:
        return LIBOSPF_LSA_V3_GRACE;
    default:
        return LIBOSPF_LSA_UNKNOWN;
    }
}

static uint16_t lsa_function_from_type(libospf_lsa_type_t type)
{
    switch (type) {
    case LIBOSPF_LSA_ROUTER:
    case LIBOSPF_LSA_NETWORK:
    case LIBOSPF_LSA_V3_INTER_AREA_PREFIX:
    case LIBOSPF_LSA_V3_INTER_AREA_ROUTER:
    case LIBOSPF_LSA_V3_AS_EXTERNAL:
    case LIBOSPF_LSA_V3_NSSA:
    case LIBOSPF_LSA_V3_LINK:
    case LIBOSPF_LSA_V3_INTRA_AREA_PREFIX:
    case LIBOSPF_LSA_V3_GRACE:
        return (uint16_t)type;
    case LIBOSPF_LSA_UNKNOWN:
    default:
        return 0;
    }
}

static libospf_lsa_scope_t scope_from_raw_type(uint16_t raw_type)
{
    switch ((raw_type & OSPF_V3_LSA_SCOPE_MASK) >> OSPF_V3_LSA_SCOPE_SHIFT) {
    case 0:
        return LIBOSPF_LSA_SCOPE_LINK;
    case 1:
        return LIBOSPF_LSA_SCOPE_AREA;
    case 2:
    case 3:
    default:
        return LIBOSPF_LSA_SCOPE_AS;
    }
}

static uint16_t scope_bits(libospf_lsa_scope_t scope)
{
    switch (scope) {
    case LIBOSPF_LSA_SCOPE_LINK:
        return 0x0000U;
    case LIBOSPF_LSA_SCOPE_AREA:
        return 0x2000U;
    case LIBOSPF_LSA_SCOPE_AS:
    default:
        return 0x4000U;
    }
}

static uint16_t lsa_type_to_raw(const libospf_lsa_t *lsa)
{
    uint16_t function;

    if (lsa->type == LIBOSPF_LSA_UNKNOWN)
        return lsa->raw_type;

    function = lsa_function_from_type(lsa->type);
    if (function != 0 &&
        (lsa->raw_type & OSPF_V3_LSA_FUNCTION_MASK) == function)
        return lsa->raw_type;

    return (uint16_t)(scope_bits(lsa->scope) | function);
}

static int scope_valid(const libospf_lsa_t *lsa)
{
    if ((lsa->raw_type & OSPF_V3_LSA_SCOPE_MASK) == OSPF_V3_LSA_SCOPE_MASK)
        return 0;

    switch (lsa->type) {
    case LIBOSPF_LSA_V3_LINK:
    case LIBOSPF_LSA_V3_GRACE:
        return lsa->scope == LIBOSPF_LSA_SCOPE_LINK;
    case LIBOSPF_LSA_V3_AS_EXTERNAL:
        return lsa->scope == LIBOSPF_LSA_SCOPE_AS;
    case LIBOSPF_LSA_ROUTER:
    case LIBOSPF_LSA_NETWORK:
    case LIBOSPF_LSA_V3_INTER_AREA_PREFIX:
    case LIBOSPF_LSA_V3_INTER_AREA_ROUTER:
    case LIBOSPF_LSA_V3_NSSA:
    case LIBOSPF_LSA_V3_INTRA_AREA_PREFIX:
        return lsa->scope == LIBOSPF_LSA_SCOPE_AREA;
    case LIBOSPF_LSA_UNKNOWN:
    default:
        return 1;
    }
}

static libospf_err_t lsa_wire_len(const libospf_lsa_t *lsa, size_t *wire_len)
{
    if (lsa == NULL || wire_len == NULL)
        return LIBOSPF_ERR_INVALID;

    if (lsa->body_len > UINT16_MAX - OSPF_V3_LSA_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (lsa->body_len != 0 && lsa->body == NULL)
        return LIBOSPF_ERR_INVALID;

    *wire_len = OSPF_V3_LSA_HEADER_LEN + lsa->body_len;
    return LIBOSPF_OK;
}

static void write_v3_header(const libospf_lsa_t *lsa, uint8_t *buf,
                            size_t wire_len)
{
    ospf_put_u16(buf, lsa->age);
    ospf_put_u16(buf + 2, lsa_type_to_raw(lsa));
    ospf_put_u32(buf + 4, lsa->id);
    ospf_put_u32(buf + 8, lsa->adv_router);
    ospf_put_u32(buf + 12, lsa->sequence);
    ospf_put_u16(buf + 16, lsa->checksum);
    ospf_put_u16(buf + 18, (uint16_t)wire_len);
}

static libospf_err_t serialize_lsa(const libospf_lsa_t *lsa, uint8_t **out,
                                   size_t *out_len)
{
    uint8_t *buf;
    size_t wire_len;
    libospf_err_t err;

    if (out == NULL || out_len == NULL)
        return LIBOSPF_ERR_INVALID;

    err = lsa_wire_len(lsa, &wire_len);
    if (err != LIBOSPF_OK)
        return err;

    buf = libospf_malloc(wire_len);
    if (buf == NULL)
        return LIBOSPF_ERR_NOMEM;

    write_v3_header(lsa, buf, wire_len);
    if (lsa->body_len != 0)
        memcpy(buf + OSPF_V3_LSA_HEADER_LEN, lsa->body, lsa->body_len);

    *out = buf;
    *out_len = wire_len;
    return LIBOSPF_OK;
}

libospf_err_t ospf_lsa_parse_v3(libospf_lsa_t *lsa,
                                libospf_lsa_scope_t scope_hint,
                                const uint8_t *buf, size_t len,
                                size_t *consumed)
{
    uint16_t declared_len;
    uint16_t raw_type;
    libospf_lsa_t parsed;
    libospf_err_t err;

    (void)scope_hint;

    if (lsa == NULL || buf == NULL || consumed == NULL)
        return LIBOSPF_ERR_INVALID;

    if (len < OSPF_V3_LSA_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    declared_len = ospf_get_u16(buf + 18);
    if (declared_len < OSPF_V3_LSA_HEADER_LEN || declared_len > len)
        return LIBOSPF_ERR_BAD_LEN;

    raw_type = ospf_get_u16(buf + 2);

    libospf_lsa_init(&parsed);
    parsed.version = LIBOSPF_VERSION_3;
    parsed.age = ospf_get_u16(buf);
    parsed.options = 0;
    parsed.raw_type = raw_type;
    parsed.type = lsa_type_from_function(raw_type & OSPF_V3_LSA_FUNCTION_MASK);
    parsed.scope = scope_from_raw_type(raw_type);
    parsed.id = ospf_get_u32(buf + 4);
    parsed.adv_router = ospf_get_u32(buf + 8);
    parsed.sequence = ospf_get_u32(buf + 12);
    parsed.checksum = ospf_get_u16(buf + 16);
    parsed.length = declared_len;

    err = ospf_memdup(&parsed.body, &parsed.body_len,
                      buf + OSPF_V3_LSA_HEADER_LEN,
                      (size_t)declared_len - OSPF_V3_LSA_HEADER_LEN);
    if (err != LIBOSPF_OK)
        return err;

    *lsa = parsed;
    *consumed = declared_len;
    return LIBOSPF_OK;
}

libospf_err_t ospf_lsa_write_v3(const libospf_lsa_t *lsa, uint8_t *buf,
                                size_t buf_len, size_t *written)
{
    size_t wire_len;
    libospf_err_t err;

    if (lsa == NULL || buf == NULL || written == NULL)
        return LIBOSPF_ERR_INVALID;

    err = lsa_wire_len(lsa, &wire_len);
    if (err != LIBOSPF_OK)
        return err;

    if (buf_len < wire_len)
        return LIBOSPF_ERR_BUFFER;

    write_v3_header(lsa, buf, wire_len);
    if (lsa->body_len != 0)
        memcpy(buf + OSPF_V3_LSA_HEADER_LEN, lsa->body, lsa->body_len);

    *written = wire_len;
    return LIBOSPF_OK;
}

libospf_err_t ospf_lsa_validate_v3(const libospf_lsa_t *lsa,
                                   unsigned int flags)
{
    size_t wire_len;

    if (lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    if ((flags & ~OSPF_V3_LSA_VALIDATE_KNOWN_FLAGS) != 0)
        return LIBOSPF_ERR_UNSUPPORTED;

    if ((flags & LIBOSPF_LSA_VALIDATE_LENGTH) != 0) {
        if (lsa_wire_len(lsa, &wire_len) != LIBOSPF_OK)
            return LIBOSPF_ERR_BAD_LEN;

        if (lsa->length != wire_len)
            return LIBOSPF_ERR_BAD_LEN;
    }

    if ((flags & LIBOSPF_LSA_VALIDATE_SCOPE) != 0 && !scope_valid(lsa))
        return LIBOSPF_ERR_INVALID;

    if ((flags & LIBOSPF_LSA_VALIDATE_CHECKSUM) != 0) {
        uint16_t checksum;
        libospf_err_t err;

        err = ospf_lsa_checksum_v3(lsa, &checksum);
        if (err != LIBOSPF_OK)
            return err;
        if (lsa->checksum != checksum)
            return LIBOSPF_ERR_CHECKSUM;
    }

    return LIBOSPF_OK;
}

libospf_err_t ospf_lsa_checksum_v3(const libospf_lsa_t *lsa,
                                   uint16_t *checksum)
{
    uint8_t *buf;
    size_t len;
    libospf_err_t err;

    if (lsa == NULL || checksum == NULL)
        return LIBOSPF_ERR_INVALID;

    err = serialize_lsa(lsa, &buf, &len);
    if (err != LIBOSPF_OK)
        return err;

    {
        uint16_t fletcher;
        uint16_t c0;
        uint16_t c1;
        int32_t x;
        int32_t y;

        fletcher = ospf_fletcher16(buf, len, OSPF_V3_LSA_CHECKSUM_OFFSET);
        c0 = (uint16_t)(fletcher & 0xffU);
        c1 = (uint16_t)(fletcher >> 8);

        x = ((int32_t)(len - OSPF_V3_LSA_CHECKSUM_OFFSET - 1u) * c0 - c1) %
            255;
        if (x <= 0)
            x += 255;
        y = 510 - c0 - x;
        if (y > 255)
            y -= 255;

        *checksum = (uint16_t)((x << 8) | y);
    }
    libospf_free(buf);
    return LIBOSPF_OK;
}
