#include <libospf/alloc.h>
#include <libospf/lsa.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

#define OSPF_V3_LSA_HEADER_LEN 20u
#define OSPF_V3_LSA_CHECKSUM_OFFSET 16u
#define OSPF_V3_LSA_MAX_AGE 3600u
#define OSPF_V3_LSA_FUNCTION_MASK 0x1fffU
#define OSPF_V3_LSA_SCOPE_MASK 0x6000U
#define OSPF_V3_LSA_SCOPE_SHIFT 13u
#define OSPF_V3_LSA_VALIDATE_KNOWN_FLAGS                                      \
    (LIBOSPF_LSA_VALIDATE_LENGTH | LIBOSPF_LSA_VALIDATE_CHECKSUM |             \
     LIBOSPF_LSA_VALIDATE_SCOPE)
#define OSPF_V3_ROUTER_LSA_BASE_LEN 4u
#define OSPF_V3_ROUTER_LSA_LINK_LEN 16u
#define OSPF_V3_NETWORK_LSA_BASE_LEN 4u
#define OSPF_V3_LINK_LSA_BASE_LEN 24u
#define OSPF_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN 12u
#define OSPF_V3_INTER_AREA_PREFIX_LSA_MIN_BODY_LEN 8u
#define OSPF_V3_INTER_AREA_ROUTER_LSA_BODY_LEN 12u
#define OSPF_V3_EXTERNAL_LSA_MIN_BODY_LEN 8u
#define OSPF_V3_PREFIX_ENTRY_BASE_LEN 4u
#define OSPF_V3_EXTERNAL_FORWARDING_ADDR_FLAG 0x40u
#define OSPF_V3_EXTERNAL_TAG_FLAG 0x20u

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

static uint16_t v3_get_u16(const uint8_t *p)
{
    return ((uint16_t)p[0] << 8) | p[1];
}

static uint32_t v3_get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static libospf_err_t v3_prefix_bytes(uint8_t prefix_len, size_t *bytes)
{
    if (bytes == NULL)
        return LIBOSPF_ERR_INVALID;
    if (prefix_len > 128u)
        return LIBOSPF_ERR_BAD_LEN;
    *bytes = (((size_t)prefix_len + 31u) / 32u) * 4u;
    return LIBOSPF_OK;
}

static libospf_err_t v3_prefix_entry_next(const uint8_t *body,
                                          size_t body_len, size_t *offset)
{
    size_t prefix_bytes;
    libospf_err_t rc;

    if (body == NULL || offset == NULL)
        return LIBOSPF_ERR_INVALID;
    if (*offset > body_len ||
        body_len - *offset < OSPF_V3_PREFIX_ENTRY_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;
    rc = v3_prefix_bytes(body[*offset], &prefix_bytes);
    if (rc != LIBOSPF_OK)
        return rc;
    if (body_len - *offset < OSPF_V3_PREFIX_ENTRY_BASE_LEN + prefix_bytes)
        return LIBOSPF_ERR_BAD_LEN;
    *offset += OSPF_V3_PREFIX_ENTRY_BASE_LEN + prefix_bytes;
    return LIBOSPF_OK;
}

static libospf_err_t v3_lsa_body_validate(const libospf_lsa_t *lsa)
{
    size_t offset;
    uint16_t count16;
    uint32_t count32;

    if (lsa->body_len != 0u && lsa->body == NULL)
        return LIBOSPF_ERR_INVALID;

    switch (lsa->type) {
    case LIBOSPF_LSA_ROUTER:
        if (lsa->body_len < OSPF_V3_ROUTER_LSA_BASE_LEN)
            return LIBOSPF_ERR_BAD_LEN;
        return ((lsa->body_len - OSPF_V3_ROUTER_LSA_BASE_LEN) %
                OSPF_V3_ROUTER_LSA_LINK_LEN) == 0u
                   ? LIBOSPF_OK
                   : LIBOSPF_ERR_BAD_LEN;

    case LIBOSPF_LSA_NETWORK:
        if (lsa->body_len < OSPF_V3_NETWORK_LSA_BASE_LEN)
            return LIBOSPF_ERR_BAD_LEN;
        return ((lsa->body_len - OSPF_V3_NETWORK_LSA_BASE_LEN) % 4u) == 0u
                   ? LIBOSPF_OK
                   : LIBOSPF_ERR_BAD_LEN;

    case LIBOSPF_LSA_V3_LINK:
        if (lsa->body_len < OSPF_V3_LINK_LSA_BASE_LEN)
            return LIBOSPF_ERR_BAD_LEN;
        count32 = v3_get_u32(lsa->body + 20u);
        offset = OSPF_V3_LINK_LSA_BASE_LEN;
        for (uint32_t i = 0; i < count32; i++) {
            libospf_err_t rc = v3_prefix_entry_next(lsa->body, lsa->body_len,
                                                    &offset);
            if (rc != LIBOSPF_OK)
                return rc;
        }
        return offset == lsa->body_len ? LIBOSPF_OK : LIBOSPF_ERR_BAD_LEN;

    case LIBOSPF_LSA_V3_INTRA_AREA_PREFIX:
        if (lsa->body_len < OSPF_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN)
            return LIBOSPF_ERR_BAD_LEN;
        count16 = v3_get_u16(lsa->body);
        if (v3_get_u16(lsa->body + 2u) != 0x2001u &&
            v3_get_u16(lsa->body + 2u) != 0x2002u)
            return LIBOSPF_ERR_INVALID;
        offset = OSPF_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN;
        for (uint16_t i = 0; i < count16; i++) {
            libospf_err_t rc = v3_prefix_entry_next(lsa->body, lsa->body_len,
                                                    &offset);
            if (rc != LIBOSPF_OK)
                return rc;
        }
        return offset == lsa->body_len ? LIBOSPF_OK : LIBOSPF_ERR_BAD_LEN;

    case LIBOSPF_LSA_V3_INTER_AREA_PREFIX:
        if (lsa->body_len < OSPF_V3_INTER_AREA_PREFIX_LSA_MIN_BODY_LEN)
            return LIBOSPF_ERR_BAD_LEN;
        offset = 4u;
        return v3_prefix_entry_next(lsa->body, lsa->body_len, &offset) ==
                           LIBOSPF_OK &&
                       offset == lsa->body_len
                   ? LIBOSPF_OK
                   : LIBOSPF_ERR_BAD_LEN;

    case LIBOSPF_LSA_V3_INTER_AREA_ROUTER:
        return lsa->body_len == OSPF_V3_INTER_AREA_ROUTER_LSA_BODY_LEN
                   ? LIBOSPF_OK
                   : LIBOSPF_ERR_BAD_LEN;

    case LIBOSPF_LSA_V3_AS_EXTERNAL:
    case LIBOSPF_LSA_V3_NSSA: {
        uint8_t flags;
        size_t prefix_bytes;
        libospf_err_t rc;

        if (lsa->body_len < OSPF_V3_EXTERNAL_LSA_MIN_BODY_LEN)
            return LIBOSPF_ERR_BAD_LEN;
        flags = lsa->body[0];
        rc = v3_prefix_bytes(lsa->body[4], &prefix_bytes);
        if (rc != LIBOSPF_OK)
            return rc;
        offset = OSPF_V3_EXTERNAL_LSA_MIN_BODY_LEN + prefix_bytes;
        if (v3_get_u16(lsa->body + 6u) != 0u)
            offset += 4u;
        if ((flags & OSPF_V3_EXTERNAL_FORWARDING_ADDR_FLAG) != 0u)
            offset += 16u;
        if ((flags & OSPF_V3_EXTERNAL_TAG_FLAG) != 0u)
            offset += 4u;
        if (offset > lsa->body_len)
            return LIBOSPF_ERR_BAD_LEN;
        return offset == lsa->body_len ? LIBOSPF_OK : LIBOSPF_ERR_BAD_LEN;
    }

    case LIBOSPF_LSA_UNKNOWN:
    default:
        return LIBOSPF_OK;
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

    if (lsa->age > OSPF_V3_LSA_MAX_AGE)
        return LIBOSPF_ERR_INVALID;

    if ((flags & ~OSPF_V3_LSA_VALIDATE_KNOWN_FLAGS) != 0)
        return LIBOSPF_ERR_UNSUPPORTED;

    if ((flags & LIBOSPF_LSA_VALIDATE_LENGTH) != 0) {
        if (lsa_wire_len(lsa, &wire_len) != LIBOSPF_OK)
            return LIBOSPF_ERR_BAD_LEN;

        if (lsa->length != wire_len)
            return LIBOSPF_ERR_BAD_LEN;

        {
            libospf_err_t body_rc = v3_lsa_body_validate(lsa);
            if (body_rc != LIBOSPF_OK)
                return body_rc;
        }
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

#ifdef LIBOSPF_ENABLE_TEST_API
unsigned int ospf_lsa_v3_test_static_branch_coverage(void)
/* GCOVR_EXCL_START */
{
    unsigned int hits = 0u;
    libospf_lsa_t lsa;
    uint8_t body[64] = {0};
    uint8_t wire[96] = {0};
    size_t offset = 0u;
    size_t wire_len = 0u;
    uint8_t *serialized = NULL;
    uint16_t functions[] = {
        LIBOSPF_LSA_ROUTER,
        LIBOSPF_LSA_NETWORK,
        LIBOSPF_LSA_V3_INTER_AREA_PREFIX,
        LIBOSPF_LSA_V3_INTER_AREA_ROUTER,
        LIBOSPF_LSA_V3_AS_EXTERNAL,
        LIBOSPF_LSA_V3_NSSA,
        LIBOSPF_LSA_V3_LINK,
        LIBOSPF_LSA_V3_INTRA_AREA_PREFIX,
        LIBOSPF_LSA_V3_GRACE,
        0x1234u,
    };

    for (size_t i = 0; i < sizeof(functions) / sizeof(functions[0]); i++) {
        if (lsa_type_from_function(functions[i]) != LIBOSPF_LSA_UNKNOWN ||
            functions[i] == 0x1234u)
            hits++;
    }
    if (lsa_function_from_type(LIBOSPF_LSA_ROUTER) == LIBOSPF_LSA_ROUTER &&
        lsa_function_from_type(LIBOSPF_LSA_V3_GRACE) ==
            LIBOSPF_LSA_V3_GRACE &&
        lsa_function_from_type(LIBOSPF_LSA_UNKNOWN) == 0u)
        hits++;
    if (scope_from_raw_type(0x0001u) == LIBOSPF_LSA_SCOPE_LINK &&
        scope_from_raw_type(0x2001u) == LIBOSPF_LSA_SCOPE_AREA &&
        scope_from_raw_type(0x4001u) == LIBOSPF_LSA_SCOPE_AS &&
        scope_from_raw_type(0x6001u) == LIBOSPF_LSA_SCOPE_AS)
        hits++;
    if (scope_bits(LIBOSPF_LSA_SCOPE_LINK) == 0x0000u &&
        scope_bits(LIBOSPF_LSA_SCOPE_AREA) == 0x2000u &&
        scope_bits(LIBOSPF_LSA_SCOPE_AS) == 0x4000u)
        hits++;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_UNKNOWN;
    lsa.raw_type = 0x2123u;
    if (lsa_type_to_raw(&lsa) == 0x2123u)
        hits++;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.raw_type = 0x2001u;
    if (lsa_type_to_raw(&lsa) == 0x2001u)
        hits++;
    lsa.raw_type = 0u;
    if (lsa_type_to_raw(&lsa) == 0x2001u)
        hits++;

    lsa.raw_type = 0x6001u;
    if (!scope_valid(&lsa))
        hits++;
    lsa.raw_type = 0x2001u;
    if (scope_valid(&lsa))
        hits++;
    lsa.type = LIBOSPF_LSA_V3_LINK;
    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    lsa.raw_type = 0x0008u;
    if (scope_valid(&lsa))
        hits++;
    lsa.type = LIBOSPF_LSA_V3_AS_EXTERNAL;
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    lsa.raw_type = 0x4005u;
    if (scope_valid(&lsa))
        hits++;

    if (v3_get_u16((const uint8_t *)"\x12\x34") == 0x1234u &&
        v3_get_u32((const uint8_t *)"\x12\x34\x56\x78") == 0x12345678u)
        hits++;
    if (v3_prefix_bytes(0u, &wire_len) == LIBOSPF_OK && wire_len == 0u &&
        v3_prefix_bytes(128u, &wire_len) == LIBOSPF_OK && wire_len == 16u &&
        v3_prefix_bytes(129u, &wire_len) == LIBOSPF_ERR_BAD_LEN &&
        v3_prefix_bytes(0u, NULL) == LIBOSPF_ERR_INVALID)
        hits++;
    body[0] = 9u;
    offset = 0u;
    if (v3_prefix_entry_next(body, 8u, &offset) == LIBOSPF_OK &&
        offset == 8u)
        hits++;
    offset = 9u;
    if (v3_prefix_entry_next(body, 8u, &offset) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    if (v3_prefix_entry_next(NULL, 8u, &offset) == LIBOSPF_ERR_INVALID)
        hits++;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.raw_type = 0x2001u;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.body = body;
    lsa.body_len = 20u;
    lsa.length = 40u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_OK)
        hits++;
    lsa.body_len = 5u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    lsa.type = LIBOSPF_LSA_NETWORK;
    lsa.body_len = 8u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_OK)
        hits++;
    lsa.body_len = 7u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    lsa.type = LIBOSPF_LSA_V3_LINK;
    lsa.body_len = 32u;
    memset(body, 0, sizeof(body));
    body[23] = 1u;
    body[24] = 9u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_OK)
        hits++;
    body[23] = 0u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    lsa.type = LIBOSPF_LSA_V3_INTRA_AREA_PREFIX;
    lsa.body_len = 20u;
    memset(body, 0, sizeof(body));
    body[1] = 1u;
    body[2] = 0x20u;
    body[3] = 0x01u;
    body[12] = 9u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_OK)
        hits++;
    body[3] = 0x03u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_ERR_INVALID)
        hits++;
    lsa.type = LIBOSPF_LSA_V3_INTER_AREA_PREFIX;
    lsa.body_len = 12u;
    memset(body, 0, sizeof(body));
    body[4] = 9u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_OK)
        hits++;
    lsa.type = LIBOSPF_LSA_V3_INTER_AREA_ROUTER;
    lsa.body_len = 12u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_OK)
        hits++;
    lsa.body_len = 11u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    lsa.type = LIBOSPF_LSA_V3_AS_EXTERNAL;
    lsa.body_len = 32u;
    memset(body, 0, sizeof(body));
    body[0] = OSPF_V3_EXTERNAL_FORWARDING_ADDR_FLAG |
              OSPF_V3_EXTERNAL_TAG_FLAG;
    body[4] = 9u;
    body[7] = 1u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_OK)
        hits++;
    lsa.body_len = 31u;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    lsa.type = LIBOSPF_LSA_UNKNOWN;
    lsa.body_len = 0u;
    lsa.body = NULL;
    if (v3_lsa_body_validate(&lsa) == LIBOSPF_OK)
        hits++;

    lsa.body = body;
    lsa.body_len = sizeof(body);
    if (lsa_wire_len(NULL, &wire_len) == LIBOSPF_ERR_INVALID &&
        lsa_wire_len(&lsa, NULL) == LIBOSPF_ERR_INVALID &&
        lsa_wire_len(&lsa, &wire_len) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    lsa.body_len = 0u;
    lsa.body = NULL;
    if (lsa_wire_len(&lsa, &wire_len) == LIBOSPF_OK && wire_len == 20u)
        hits++;

    lsa.age = 1u;
    lsa.id = 2u;
    lsa.adv_router = 3u;
    lsa.sequence = 0x80000001u;
    lsa.checksum = 4u;
    write_v3_header(&lsa, wire, sizeof(wire));
    if (wire[1] == 1u && wire[7] == 2u && wire[11] == 3u)
        hits++;
    if (serialize_lsa(NULL, &serialized, &wire_len) == LIBOSPF_ERR_INVALID &&
        serialize_lsa(&lsa, NULL, &wire_len) == LIBOSPF_ERR_INVALID &&
        serialize_lsa(&lsa, &serialized, NULL) == LIBOSPF_ERR_INVALID &&
        serialize_lsa(&lsa, &serialized, &wire_len) == LIBOSPF_OK)
        hits++;
    libospf_free(serialized);

    return hits;
}
/* GCOVR_EXCL_STOP */
#endif
