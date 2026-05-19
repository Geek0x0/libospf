#include <libospf/alloc.h>
#include <libospf/te.h>

#include "internal.h"

#include <limits.h>
#include <string.h>

#define OSPF_V2_LSA_HEADER_LEN 20u
#define TE_TLV_HEADER_LEN 4u

static libospf_err_t te_pad4(size_t len, size_t *padded_len)
{
    if (padded_len == NULL)
        return LIBOSPF_ERR_INVALID;
    if (len > SIZE_MAX - 3u)
        return LIBOSPF_ERR_BAD_LEN;

    *padded_len = (len + 3u) & ~(size_t)3u;
    return LIBOSPF_OK;
}

static libospf_err_t te_write_tlv(uint16_t type, const uint8_t *value,
                                  size_t value_len, uint8_t *buf,
                                  size_t buf_len, size_t *written)
{
    size_t padded_len;
    size_t wire_len;
    libospf_err_t rc;

    if (buf == NULL || written == NULL)
        return LIBOSPF_ERR_INVALID;
    if (value_len != 0 && value == NULL)
        return LIBOSPF_ERR_INVALID;
    if (value_len > UINT16_MAX)
        return LIBOSPF_ERR_BAD_LEN;

    *written = 0;
    rc = te_pad4(value_len, &padded_len);
    if (rc != LIBOSPF_OK)
        return rc;
    if (padded_len > SIZE_MAX - TE_TLV_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    wire_len = TE_TLV_HEADER_LEN + padded_len;
    if (buf_len < wire_len)
        return LIBOSPF_ERR_BUFFER;

    ospf_put_u16(buf, type);
    ospf_put_u16(buf + 2, (uint16_t)value_len);
    if (value_len != 0)
        memcpy(buf + TE_TLV_HEADER_LEN, value, value_len);
    if (padded_len > value_len) {
        memset(buf + TE_TLV_HEADER_LEN + value_len, 0,
               padded_len - value_len);
    }

    *written = wire_len;
    return LIBOSPF_OK;
}

static libospf_err_t te_write_u32_tlv(uint16_t type, uint32_t value,
                                      uint8_t *buf, size_t buf_len,
                                      size_t *written)
{
    uint8_t body[4];

    ospf_put_u32(body, value);
    return te_write_tlv(type, body, sizeof(body), buf, buf_len, written);
}

libospf_err_t libospf_te_tlv_parse(const uint8_t *buf, size_t len,
                                   size_t *offset, libospf_te_tlv_t *tlv)
{
    size_t value_len;
    size_t padded_len;
    size_t start;
    size_t i;
    libospf_err_t rc;

    if (buf == NULL || offset == NULL || tlv == NULL)
        return LIBOSPF_ERR_INVALID;
    if (*offset > len)
        return LIBOSPF_ERR_BAD_LEN;
    if (*offset == len)
        return LIBOSPF_ERR_NOT_FOUND;
    if (len - *offset < TE_TLV_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    start = *offset;
    value_len = ospf_get_u16(buf + start + 2u);
    rc = te_pad4(value_len, &padded_len);
    if (rc != LIBOSPF_OK)
        return rc;
    if (padded_len > SIZE_MAX - TE_TLV_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;
    if (TE_TLV_HEADER_LEN + padded_len > len - start)
        return LIBOSPF_ERR_BAD_LEN;

    for (i = value_len; i < padded_len; i++) {
        if (buf[start + TE_TLV_HEADER_LEN + i] != 0)
            return LIBOSPF_ERR_PARSE;
    }

    tlv->type = ospf_get_u16(buf + start);
    tlv->length = (uint16_t)value_len;
    tlv->value = buf + start + TE_TLV_HEADER_LEN;
    tlv->wire_len = TE_TLV_HEADER_LEN + padded_len;
    *offset = start + tlv->wire_len;
    return LIBOSPF_OK;
}

libospf_err_t libospf_te_tlv_router_address(uint32_t ipv4_addr, uint8_t *buf,
                                            size_t buf_len, size_t *written)
{
    return te_write_u32_tlv(LIBOSPF_TE_TLV_ROUTER_ADDRESS, ipv4_addr, buf,
                            buf_len, written);
}

libospf_err_t libospf_te_tlv_link(const uint8_t *subtlvs, size_t subtlvs_len,
                                  uint8_t *buf, size_t buf_len,
                                  size_t *written)
{
    return te_write_tlv(LIBOSPF_TE_TLV_LINK, subtlvs, subtlvs_len, buf,
                        buf_len, written);
}

libospf_err_t libospf_te_subtlv_metric(uint32_t metric, uint8_t *buf,
                                       size_t buf_len, size_t *written)
{
    return te_write_u32_tlv(LIBOSPF_TE_SUBTLV_TE_METRIC, metric, buf, buf_len,
                            written);
}

libospf_err_t libospf_te_subtlv_bandwidth(uint32_t ieee754_bits, uint8_t *buf,
                                          size_t buf_len, size_t *written)
{
    return te_write_u32_tlv(LIBOSPF_TE_SUBTLV_MAX_BANDWIDTH, ieee754_bits, buf,
                            buf_len, written);
}

libospf_err_t libospf_te_subtlv_admin_group(uint32_t admin_group, uint8_t *buf,
                                            size_t buf_len, size_t *written)
{
    return te_write_u32_tlv(LIBOSPF_TE_SUBTLV_ADMIN_GROUP, admin_group, buf,
                            buf_len, written);
}

libospf_err_t libospf_te_lsa_set_payload(libospf_lsa_t *lsa,
                                         const uint8_t *payload,
                                         size_t payload_len)
{
    uint8_t *body = NULL;

    if (lsa == NULL)
        return LIBOSPF_ERR_INVALID;
    if (payload_len != 0 && payload == NULL)
        return LIBOSPF_ERR_INVALID;
    if (payload_len > UINT16_MAX - OSPF_V2_LSA_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (payload_len != 0) {
        body = libospf_malloc(payload_len);
        if (body == NULL)
            return LIBOSPF_ERR_NOMEM;
        memcpy(body, payload, payload_len);
    }

    libospf_free(lsa->body);
    lsa->body = body;
    lsa->body_len = payload_len;
    lsa->length = (uint16_t)(OSPF_V2_LSA_HEADER_LEN + payload_len);
    return LIBOSPF_OK;
}

libospf_err_t libospf_te_opaque_originate(
    const libospf_opaque_registry_t *registry, libospf_lsa_scope_t scope,
    uint32_t instance, uint32_t sequence, uint16_t age, uint8_t options,
    libospf_lsa_t *lsa)
{
    libospf_err_t rc;
    uint16_t checksum;

    if (lsa == NULL)
        return LIBOSPF_ERR_INVALID;
    if (scope != LIBOSPF_LSA_SCOPE_AREA && scope != LIBOSPF_LSA_SCOPE_LINK)
        return LIBOSPF_ERR_INVALID;
    if (instance > 0x00ffffffu)
        return LIBOSPF_ERR_INVALID;

    rc = libospf_opaque_originate(registry, scope, LIBOSPF_TE_OPAQUE_TYPE,
                                  lsa);
    if (rc != LIBOSPF_OK)
        return rc;

    lsa->id = LIBOSPF_OPAQUE_LSA_ID(LIBOSPF_TE_OPAQUE_TYPE, instance);
    lsa->sequence = sequence;
    lsa->age = age;
    lsa->options = options;
    lsa->length = (uint16_t)(OSPF_V2_LSA_HEADER_LEN + lsa->body_len);
    lsa->checksum = 0;

    rc = libospf_lsa_checksum(lsa, &checksum);
    if (rc != LIBOSPF_OK)
        return rc;

    lsa->checksum = checksum;
    return LIBOSPF_OK;
}
