#include <libospf/alloc.h>
#include <libospf/lsa.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

#define OSPF_V2_LSA_HEADER_LEN 20u
#define OSPF_V2_LSA_CHECKSUM_OFFSET 16u
#define OSPF_V2_LSA_MAX_AGE 3600u
#define OSPF_V2_ROUTER_LSA_BASE_LEN 4u
#define OSPF_V2_ROUTER_LSA_LINK_LEN 12u
#define OSPF_V2_ROUTER_LSA_TOS_LEN 4u

libospf_err_t ospf_lsa_checksum_v2(const libospf_lsa_t *lsa,
                                   uint16_t *checksum);

static libospf_lsa_type_t lsa_type_from_raw(uint8_t type)
{
    switch (type) {
    case LIBOSPF_LSA_ROUTER:
        return LIBOSPF_LSA_ROUTER;
    case LIBOSPF_LSA_NETWORK:
        return LIBOSPF_LSA_NETWORK;
    case LIBOSPF_LSA_SUMMARY:
        return LIBOSPF_LSA_SUMMARY;
    case LIBOSPF_LSA_ASBR_SUMMARY:
        return LIBOSPF_LSA_ASBR_SUMMARY;
    case LIBOSPF_LSA_AS_EXTERNAL:
        return LIBOSPF_LSA_AS_EXTERNAL;
    case LIBOSPF_LSA_NSSA:
        return LIBOSPF_LSA_NSSA;
    case LIBOSPF_LSA_OPAQUE_LINK:
        return LIBOSPF_LSA_OPAQUE_LINK;
    case LIBOSPF_LSA_OPAQUE_AREA:
        return LIBOSPF_LSA_OPAQUE_AREA;
    case LIBOSPF_LSA_OPAQUE_AS:
        return LIBOSPF_LSA_OPAQUE_AS;
    default:
        return LIBOSPF_LSA_UNKNOWN;
    }
}

static uint8_t lsa_type_to_raw(const libospf_lsa_t *lsa)
{
    if (lsa->type == LIBOSPF_LSA_UNKNOWN)
        return lsa->raw_type;

    if (lsa->raw_type != 0 && lsa_type_from_raw(lsa->raw_type) == lsa->type)
        return lsa->raw_type;

    return (uint8_t)lsa->type;
}

static size_t lsa_min_len(libospf_lsa_type_t type)
{
    switch (type) {
    case LIBOSPF_LSA_ROUTER:
        return OSPF_V2_LSA_HEADER_LEN + 4u;
    case LIBOSPF_LSA_NETWORK:
        return OSPF_V2_LSA_HEADER_LEN + 8u;
    case LIBOSPF_LSA_SUMMARY:
    case LIBOSPF_LSA_ASBR_SUMMARY:
        return OSPF_V2_LSA_HEADER_LEN + 8u;
    case LIBOSPF_LSA_AS_EXTERNAL:
    case LIBOSPF_LSA_NSSA:
        return OSPF_V2_LSA_HEADER_LEN + 16u;
    case LIBOSPF_LSA_OPAQUE_LINK:
    case LIBOSPF_LSA_OPAQUE_AREA:
    case LIBOSPF_LSA_OPAQUE_AS:
    case LIBOSPF_LSA_UNKNOWN:
    default:
        return OSPF_V2_LSA_HEADER_LEN;
    }
}

static int lsa_v2_body_length_valid(const libospf_lsa_t *lsa)
{
    if (lsa->type == LIBOSPF_LSA_ROUTER) {
        uint16_t link_count;
        size_t offset = OSPF_V2_ROUTER_LSA_BASE_LEN;
        size_t i;

        if (lsa->body_len < OSPF_V2_ROUTER_LSA_BASE_LEN)
            return 0;
        link_count = ospf_get_u16(lsa->body + 2);
        for (i = 0; i < link_count; i++) {
            uint8_t tos_count;
            size_t link_len;

            if (offset > lsa->body_len ||
                lsa->body_len - offset < OSPF_V2_ROUTER_LSA_LINK_LEN)
                return 0;

            tos_count = lsa->body[offset + 9u];
            link_len = OSPF_V2_ROUTER_LSA_LINK_LEN +
                       ((size_t)tos_count * OSPF_V2_ROUTER_LSA_TOS_LEN);
            if (link_len > lsa->body_len - offset)
                return 0;

            offset += link_len;
        }

        return offset == lsa->body_len;
    }

    if (lsa->type == LIBOSPF_LSA_NETWORK)
        return lsa->body_len >= 8u && ((lsa->body_len - 4u) % 4u) == 0;

    if (lsa->type == LIBOSPF_LSA_SUMMARY ||
        lsa->type == LIBOSPF_LSA_ASBR_SUMMARY)
        return lsa->body_len >= 8u && ((lsa->body_len - 4u) % 4u) == 0;

    if (lsa->type == LIBOSPF_LSA_AS_EXTERNAL ||
        lsa->type == LIBOSPF_LSA_NSSA)
        return lsa->body_len >= 16u && ((lsa->body_len - 4u) % 12u) == 0;

    return 1;
}

static int scope_valid(const libospf_lsa_t *lsa)
{
    switch (lsa->type) {
    case LIBOSPF_LSA_AS_EXTERNAL:
    case LIBOSPF_LSA_OPAQUE_AS:
        return lsa->scope == LIBOSPF_LSA_SCOPE_AS;
    case LIBOSPF_LSA_OPAQUE_LINK:
        return lsa->scope == LIBOSPF_LSA_SCOPE_LINK;
    case LIBOSPF_LSA_ROUTER:
    case LIBOSPF_LSA_NETWORK:
    case LIBOSPF_LSA_SUMMARY:
    case LIBOSPF_LSA_ASBR_SUMMARY:
    case LIBOSPF_LSA_NSSA:
    case LIBOSPF_LSA_OPAQUE_AREA:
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

    if (lsa->body_len > UINT16_MAX - OSPF_V2_LSA_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (lsa->body_len != 0 && lsa->body == NULL)
        return LIBOSPF_ERR_INVALID;

    *wire_len = OSPF_V2_LSA_HEADER_LEN + lsa->body_len;
    return LIBOSPF_OK;
}

static void write_v2_header(const libospf_lsa_t *lsa, uint8_t *buf,
                            size_t wire_len)
{
    ospf_put_u16(buf, lsa->age);
    buf[2] = lsa->options;
    buf[3] = lsa_type_to_raw(lsa);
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

    write_v2_header(lsa, buf, wire_len);
    if (lsa->body_len != 0)
        memcpy(buf + OSPF_V2_LSA_HEADER_LEN, lsa->body, lsa->body_len);

    *out = buf;
    *out_len = wire_len;
    return LIBOSPF_OK;
}

libospf_err_t ospf_lsa_parse_v2(libospf_lsa_t *lsa,
                                libospf_lsa_scope_t scope_hint,
                                const uint8_t *buf, size_t len,
                                size_t *consumed)
{
    uint16_t declared_len;
    libospf_lsa_t parsed;
    libospf_err_t err;

    if (lsa == NULL || buf == NULL || consumed == NULL)
        return LIBOSPF_ERR_INVALID;

    if (len < OSPF_V2_LSA_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    declared_len = ospf_get_u16(buf + 18);
    if (declared_len < OSPF_V2_LSA_HEADER_LEN || declared_len > len)
        return LIBOSPF_ERR_BAD_LEN;

    libospf_lsa_init(&parsed);
    parsed.version = LIBOSPF_VERSION_2;
    parsed.age = ospf_get_u16(buf);
    parsed.options = buf[2];
    parsed.raw_type = buf[3];
    parsed.type = lsa_type_from_raw(parsed.raw_type);
    parsed.scope = scope_hint;
    parsed.id = ospf_get_u32(buf + 4);
    parsed.adv_router = ospf_get_u32(buf + 8);
    parsed.sequence = ospf_get_u32(buf + 12);
    parsed.checksum = ospf_get_u16(buf + 16);
    parsed.length = declared_len;

    err = ospf_memdup(&parsed.body, &parsed.body_len,
                      buf + OSPF_V2_LSA_HEADER_LEN,
                      (size_t)declared_len - OSPF_V2_LSA_HEADER_LEN);
    if (err != LIBOSPF_OK)
        return err;

    *lsa = parsed;
    *consumed = declared_len;
    return LIBOSPF_OK;
}

libospf_err_t ospf_lsa_write_v2(const libospf_lsa_t *lsa, uint8_t *buf,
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

    write_v2_header(lsa, buf, wire_len);
    if (lsa->body_len != 0)
        memcpy(buf + OSPF_V2_LSA_HEADER_LEN, lsa->body, lsa->body_len);

    *written = wire_len;
    return LIBOSPF_OK;
}

libospf_err_t ospf_lsa_validate_v2(const libospf_lsa_t *lsa,
                                   unsigned int flags)
{
    size_t wire_len;

    if (lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    if (lsa->age > OSPF_V2_LSA_MAX_AGE)
        return LIBOSPF_ERR_INVALID;

    if ((flags & LIBOSPF_LSA_VALIDATE_LENGTH) != 0) {
        if (lsa_wire_len(lsa, &wire_len) != LIBOSPF_OK)
            return LIBOSPF_ERR_BAD_LEN;

        if (lsa->length != wire_len || wire_len < lsa_min_len(lsa->type) ||
            !lsa_v2_body_length_valid(lsa))
            return LIBOSPF_ERR_BAD_LEN;
    }

    if ((flags & LIBOSPF_LSA_VALIDATE_SCOPE) != 0 && !scope_valid(lsa))
        return LIBOSPF_ERR_INVALID;

    if ((flags & LIBOSPF_LSA_VALIDATE_CHECKSUM) != 0) {
        uint16_t checksum;
        libospf_err_t err;

        err = ospf_lsa_checksum_v2(lsa, &checksum);
        if (err != LIBOSPF_OK)
            return err;
        if (lsa->checksum != checksum)
            return LIBOSPF_ERR_CHECKSUM;
    }

    return LIBOSPF_OK;
}

libospf_err_t ospf_lsa_checksum_v2(const libospf_lsa_t *lsa,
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

        fletcher = ospf_fletcher16(buf, len, OSPF_V2_LSA_CHECKSUM_OFFSET);
        c0 = (uint16_t)(fletcher & 0xffU);
        c1 = (uint16_t)(fletcher >> 8);

        x = ((int32_t)(len - OSPF_V2_LSA_CHECKSUM_OFFSET - 1u) * c0 - c1) %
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
