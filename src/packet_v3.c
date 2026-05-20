#include <libospf/packet.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

#define OSPF_V3_HELLO_MIN_LEN 36u
#define OSPF_V3_HELLO_BODY_LEN 20u
#define OSPF_V3_DB_DESC_BODY_LEN 12u
#define OSPF_V3_LSA_HEADER_LEN 20u
#define OSPF_LS_REQ_ENTRY_LEN 12u
#define OSPF_LS_UPDATE_COUNT_LEN 4u
#define OSPF_V3_CHECKSUM_OFFSET 12u
#define OSPF_V3_LSA_FUNCTION_MASK 0x1fffU
#define OSPF_V3_LSA_SCOPE_MASK 0x6000U
#define OSPF_V3_LSA_SCOPE_SHIFT 13u

libospf_err_t
ospf_packet_parse_v3_with_context(libospf_packet_t *pkt,
                                  const libospf_packet_io_context_t *ctx,
                                  const uint8_t *buf, size_t len,
                                  size_t *consumed);
libospf_err_t
ospf_packet_write_v3_with_context(const libospf_packet_t *pkt,
                                  const libospf_packet_io_context_t *ctx,
                                  uint8_t *buf, size_t buf_len,
                                  size_t *written);

static libospf_packet_type_t packet_type_from_raw(uint8_t type)
{
    switch (type) {
    case LIBOSPF_PACKET_HELLO:
        return LIBOSPF_PACKET_HELLO;
    case LIBOSPF_PACKET_DB_DESC:
        return LIBOSPF_PACKET_DB_DESC;
    case LIBOSPF_PACKET_LS_REQ:
        return LIBOSPF_PACKET_LS_REQ;
    case LIBOSPF_PACKET_LS_UPDATE:
        return LIBOSPF_PACKET_LS_UPDATE;
    case LIBOSPF_PACKET_LS_ACK:
        return LIBOSPF_PACKET_LS_ACK;
    default:
        return LIBOSPF_PACKET_UNKNOWN;
    }
}

static uint8_t packet_type_to_raw(libospf_packet_type_t type)
{
    switch (type) {
    case LIBOSPF_PACKET_HELLO:
        return 1;
    case LIBOSPF_PACKET_DB_DESC:
        return 2;
    case LIBOSPF_PACKET_LS_REQ:
        return 3;
    case LIBOSPF_PACKET_LS_UPDATE:
        return 4;
    case LIBOSPF_PACKET_LS_ACK:
        return 5;
    case LIBOSPF_PACKET_UNKNOWN:
    default:
        return 255;
    }
}

static void parse_v3_header(libospf_packet_t *pkt, const uint8_t *buf,
                            uint16_t declared_len)
{
    pkt->version = LIBOSPF_VERSION_3;
    pkt->type = packet_type_from_raw(buf[1]);
    pkt->raw_type = buf[1];
    pkt->header.version = LIBOSPF_VERSION_3;
    pkt->header.type = pkt->type;
    pkt->header.length = declared_len;
    pkt->header.router_id = ospf_get_u32(buf + 4);
    pkt->header.area_id = ospf_get_u32(buf + 8);
    pkt->header.checksum = ospf_get_u16(buf + 12);
    pkt->header.auth_type = LIBOSPF_AUTH_NONE;
    memset(pkt->header.auth_data, 0, sizeof(pkt->header.auth_data));
    pkt->header.instance_id = buf[14];
    pkt->header.reserved = buf[15];
}

static int v3_context_valid(const libospf_packet_io_context_t *ctx)
{
    return ctx != NULL && ctx->src.family == LIBOSPF_ADDR_FAMILY_IPV6 &&
           ctx->dst.family == LIBOSPF_ADDR_FAMILY_IPV6;
}

static uint32_t checksum_add_word(uint32_t sum, uint16_t word)
{
    sum += word;
    while ((sum >> 16) != 0)
        sum = (sum & 0xffffU) + (sum >> 16);
    return sum;
}

static uint16_t v3_checksum_with_context(const libospf_packet_io_context_t *ctx,
                                         const uint8_t *buf, size_t len)
{
    uint32_t sum;
    size_t i;

    if (!v3_context_valid(ctx) || buf == NULL)
        return 0;

    sum = 0;
    for (i = 0; i < 16u; i += 2) {
        sum = checksum_add_word(
            sum, (uint16_t)(((uint16_t)ctx->src.bytes.ipv6[i] << 8) |
                            ctx->src.bytes.ipv6[i + 1u]));
    }
    for (i = 0; i < 16u; i += 2) {
        sum = checksum_add_word(
            sum, (uint16_t)(((uint16_t)ctx->dst.bytes.ipv6[i] << 8) |
                            ctx->dst.bytes.ipv6[i + 1u]));
    }

    sum = checksum_add_word(sum, (uint16_t)(len >> 16));
    sum = checksum_add_word(sum, (uint16_t)len);
    sum = checksum_add_word(sum, 89u);

    for (i = 0; i < len; i += 2) {
        uint8_t high;
        uint8_t low;
        uint16_t word;

        high = (i == OSPF_V3_CHECKSUM_OFFSET ||
                i == OSPF_V3_CHECKSUM_OFFSET + 1u)
                   ? 0
                   : buf[i];
        low = 0;
        if (i + 1u < len) {
            low = (i + 1u == OSPF_V3_CHECKSUM_OFFSET ||
                   i + 1u == OSPF_V3_CHECKSUM_OFFSET + 1u)
                      ? 0
                      : buf[i + 1u];
        }

        word = (uint16_t)(((uint16_t)high << 8) | low);
        sum = checksum_add_word(sum, word);
    }

    return (uint16_t)(~sum & 0xffffU);
}

static int v3_checksum_valid(const libospf_packet_io_context_t *ctx,
                             const uint8_t *buf, size_t len)
{
    if (v3_context_valid(ctx))
        return ospf_get_u16(buf + OSPF_V3_CHECKSUM_OFFSET) ==
               v3_checksum_with_context(ctx, buf, len);

    return ospf_checksum_valid(buf, len, OSPF_V3_CHECKSUM_OFFSET);
}

static libospf_err_t parse_v3_neighbors(libospf_hello_body_t *hello,
                                        const uint8_t *neighbors,
                                        size_t neighbor_len)
{
    size_t neighbor_count;
    size_t i;

    if (neighbor_len % 4u != 0)
        return LIBOSPF_ERR_BAD_LEN;

    neighbor_count = neighbor_len / 4u;
    hello->neighbor_count = (uint32_t)neighbor_count;
    if (neighbor_count == 0)
        return LIBOSPF_OK;

    hello->neighbors = libospf_calloc(neighbor_count, sizeof(*hello->neighbors));
    if (hello->neighbors == NULL)
        return LIBOSPF_ERR_NOMEM;

    for (i = 0; i < neighbor_count; i++)
        hello->neighbors[i] = ospf_get_u32(neighbors + (i * 4u));

    return LIBOSPF_OK;
}

static libospf_err_t parse_v3_hello(libospf_packet_t *pkt, const uint8_t *buf,
                                    uint16_t declared_len)
{
    libospf_hello_body_t *hello;
    const uint8_t *body;
    size_t body_len;

    if (declared_len < OSPF_V3_HELLO_MIN_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    hello = &pkt->body.hello;
    body = buf + LIBOSPF_OSPFV3_HEADER_LEN;
    body_len = (size_t)declared_len - LIBOSPF_OSPFV3_HEADER_LEN;

    hello->interface_id = ospf_get_u32(body);
    hello->priority = body[4];
    hello->options = ((uint32_t)body[5] << 16) | ((uint32_t)body[6] << 8) |
                     body[7];
    hello->hello_interval = ospf_get_u16(body + 8);
    hello->dead_interval = ospf_get_u16(body + 10);
    hello->designated_router = ospf_get_u32(body + 12);
    hello->backup_designated_router = ospf_get_u32(body + 16);

    return parse_v3_neighbors(hello, body + OSPF_V3_HELLO_BODY_LEN,
                              body_len - OSPF_V3_HELLO_BODY_LEN);
}

static libospf_err_t parse_v3_db_desc(libospf_packet_t *pkt,
                                      const uint8_t *buf,
                                      uint16_t declared_len)
{
    const uint8_t *body;
    size_t body_len;
    size_t extra_len;

    body = buf + LIBOSPF_OSPFV3_HEADER_LEN;
    body_len = (size_t)declared_len - LIBOSPF_OSPFV3_HEADER_LEN;
    if (body_len < OSPF_V3_DB_DESC_BODY_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    pkt->body.db_desc.options = ((uint32_t)body[1] << 16) |
                                ((uint32_t)body[2] << 8) | body[3];
    pkt->body.db_desc.interface_mtu = ospf_get_u16(body + 4);
    pkt->body.db_desc.flags = body[7];
    pkt->body.db_desc.sequence = ospf_get_u32(body + 8);

    extra_len = body_len - OSPF_V3_DB_DESC_BODY_LEN;
    if (extra_len == 0)
        return LIBOSPF_OK;
    if (extra_len % OSPF_V3_LSA_HEADER_LEN != 0)
        return LIBOSPF_ERR_BAD_LEN;

    return ospf_memdup(&pkt->raw_body, &pkt->raw_body_len,
                       body + OSPF_V3_DB_DESC_BODY_LEN, extra_len);
}

static libospf_lsa_type_t v3_lsa_type_from_function(uint16_t function)
{
    switch (function) {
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
    case LIBOSPF_LSA_V3_LINK:
        return LIBOSPF_LSA_V3_LINK;
    case LIBOSPF_LSA_V3_INTRA_AREA_PREFIX:
        return LIBOSPF_LSA_V3_INTRA_AREA_PREFIX;
    default:
        return LIBOSPF_LSA_UNKNOWN;
    }
}

static int v3_lsa_scope_reserved(uint16_t raw_type)
{
    return ((raw_type & OSPF_V3_LSA_SCOPE_MASK) >> OSPF_V3_LSA_SCOPE_SHIFT) == 3u;
}

static libospf_lsa_scope_t v3_scope_from_raw_type(uint16_t raw_type)
{
    switch ((raw_type & OSPF_V3_LSA_SCOPE_MASK) >> OSPF_V3_LSA_SCOPE_SHIFT) {
    case 0:
        return LIBOSPF_LSA_SCOPE_LINK;
    case 1:
        return LIBOSPF_LSA_SCOPE_AREA;
    case 2:
    default:
        return LIBOSPF_LSA_SCOPE_AS;
    }
}

static uint16_t v3_lsa_type_to_raw(const libospf_lsa_t *lsa)
{
    if (lsa->raw_type != 0)
        return lsa->raw_type;

    switch (lsa->scope) {
    case LIBOSPF_LSA_SCOPE_LINK:
        return (uint16_t)lsa->type;
    case LIBOSPF_LSA_SCOPE_AREA:
        return (uint16_t)(0x2000U | (uint16_t)lsa->type);
    case LIBOSPF_LSA_SCOPE_AS:
    default:
        return (uint16_t)(0x4000U | (uint16_t)lsa->type);
    }
}

static void parse_v3_lsa_header(libospf_lsa_t *lsa, const uint8_t *buf)
{
    uint16_t raw_type;

    raw_type = ospf_get_u16(buf + 2);
    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->age = ospf_get_u16(buf);
    lsa->raw_type = raw_type;
    lsa->type = v3_lsa_type_from_function(raw_type & OSPF_V3_LSA_FUNCTION_MASK);
    lsa->scope = v3_scope_from_raw_type(raw_type);
    lsa->id = ospf_get_u32(buf + 4);
    lsa->adv_router = ospf_get_u32(buf + 8);
    lsa->sequence = ospf_get_u32(buf + 12);
    lsa->checksum = ospf_get_u16(buf + 16);
    lsa->length = ospf_get_u16(buf + 18);
}

static void write_v3_lsa_header_only(const libospf_lsa_t *lsa, uint8_t *buf)
{
    uint16_t length;

    length = lsa->length != 0 ? lsa->length
                              : (uint16_t)(OSPF_V3_LSA_HEADER_LEN +
                                           lsa->body_len);
    ospf_put_u16(buf, lsa->age);
    ospf_put_u16(buf + 2, v3_lsa_type_to_raw(lsa));
    ospf_put_u32(buf + 4, lsa->id);
    ospf_put_u32(buf + 8, lsa->adv_router);
    ospf_put_u32(buf + 12, lsa->sequence);
    ospf_put_u16(buf + 16, lsa->checksum);
    ospf_put_u16(buf + 18, length);
}

static void destroy_lsa_array(libospf_lsa_t *lsas, size_t count)
{
    size_t i;

    if (lsas == NULL)
        return;
    for (i = 0; i < count; i++)
        libospf_lsa_destroy(&lsas[i]);
    libospf_free(lsas);
}

static libospf_err_t parse_v3_ls_req(libospf_packet_t *pkt,
                                     const uint8_t *buf,
                                     uint16_t declared_len)
{
    const uint8_t *body;
    size_t body_len;
    size_t count;
    size_t i;

    body = buf + LIBOSPF_OSPFV3_HEADER_LEN;
    body_len = (size_t)declared_len - LIBOSPF_OSPFV3_HEADER_LEN;
    if (body_len % OSPF_LS_REQ_ENTRY_LEN != 0)
        return LIBOSPF_ERR_BAD_LEN;

    count = body_len / OSPF_LS_REQ_ENTRY_LEN;
    pkt->body.ls_req.request_count = count;
    if (count == 0)
        return LIBOSPF_OK;

    pkt->body.ls_req.requests =
        libospf_calloc(count, sizeof(*pkt->body.ls_req.requests));
    if (pkt->body.ls_req.requests == NULL)
        return LIBOSPF_ERR_NOMEM;

    for (i = 0; i < count; i++) {
        const uint8_t *entry = body + (i * OSPF_LS_REQ_ENTRY_LEN);

        pkt->body.ls_req.requests[i].type = ospf_get_u32(entry);
        pkt->body.ls_req.requests[i].id = ospf_get_u32(entry + 4);
        pkt->body.ls_req.requests[i].adv_router = ospf_get_u32(entry + 8);
    }
    return LIBOSPF_OK;
}

static libospf_err_t parse_v3_ls_update(libospf_packet_t *pkt,
                                        const uint8_t *buf,
                                        uint16_t declared_len)
{
    const uint8_t *body;
    size_t body_len;
    size_t offset;
    size_t count;
    size_t i;
    libospf_lsa_t *lsas;

    body = buf + LIBOSPF_OSPFV3_HEADER_LEN;
    body_len = (size_t)declared_len - LIBOSPF_OSPFV3_HEADER_LEN;
    if (body_len < OSPF_LS_UPDATE_COUNT_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    count = ospf_get_u32(body);
    if (count > (body_len - OSPF_LS_UPDATE_COUNT_LEN) / OSPF_V3_LSA_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (count == 0) {
        if (body_len != OSPF_LS_UPDATE_COUNT_LEN)
            return LIBOSPF_ERR_BAD_LEN;
        pkt->body.ls_update.lsa_count = 0;
        pkt->body.ls_update.lsas = NULL;
        return LIBOSPF_OK;
    }

    lsas = libospf_calloc(count, sizeof(*lsas));
    if (lsas == NULL)
        return LIBOSPF_ERR_NOMEM;

    offset = OSPF_LS_UPDATE_COUNT_LEN;
    for (i = 0; i < count; i++) {
        const uint8_t *lsa_buf;
        size_t consumed = 0;
        libospf_err_t err;

        if (offset > body_len || body_len - offset < OSPF_V3_LSA_HEADER_LEN) {
            destroy_lsa_array(lsas, count);
            pkt->body.ls_update.lsa_count = 0;
            pkt->body.ls_update.lsas = NULL;
            return LIBOSPF_ERR_BAD_LEN;
        }
        lsa_buf = body + offset;
        if (v3_lsa_scope_reserved(ospf_get_u16(lsa_buf + 2))) {
            destroy_lsa_array(lsas, count);
            pkt->body.ls_update.lsa_count = 0;
            pkt->body.ls_update.lsas = NULL;
            return LIBOSPF_ERR_BAD_TYPE;
        }
        libospf_lsa_init(&lsas[i]);
        err = libospf_lsa_parse(&lsas[i], LIBOSPF_VERSION_3,
                                LIBOSPF_LSA_SCOPE_AREA, lsa_buf,
                                body_len - offset, &consumed);
        if (err != LIBOSPF_OK) {
            destroy_lsa_array(lsas, count);
            pkt->body.ls_update.lsa_count = 0;
            pkt->body.ls_update.lsas = NULL;
            return err;
        }
        offset += consumed;
    }

    if (offset != body_len) {
        destroy_lsa_array(lsas, count);
        pkt->body.ls_update.lsa_count = 0;
        pkt->body.ls_update.lsas = NULL;
        return LIBOSPF_ERR_BAD_LEN;
    }

    pkt->body.ls_update.lsas = lsas;
    pkt->body.ls_update.lsa_count = count;
    return LIBOSPF_OK;
}

static libospf_err_t parse_v3_ls_ack(libospf_packet_t *pkt,
                                     const uint8_t *buf,
                                     uint16_t declared_len)
{
    const uint8_t *body;
    size_t body_len;
    size_t count;
    size_t i;

    body = buf + LIBOSPF_OSPFV3_HEADER_LEN;
    body_len = (size_t)declared_len - LIBOSPF_OSPFV3_HEADER_LEN;
    if (body_len % OSPF_V3_LSA_HEADER_LEN != 0)
        return LIBOSPF_ERR_BAD_LEN;

    count = body_len / OSPF_V3_LSA_HEADER_LEN;
    if (count == 0) {
        pkt->body.ls_ack.lsa_count = 0;
        pkt->body.ls_ack.headers = NULL;
        return LIBOSPF_OK;
    }

    pkt->body.ls_ack.headers =
        libospf_calloc(count, sizeof(*pkt->body.ls_ack.headers));
    if (pkt->body.ls_ack.headers == NULL) {
        pkt->body.ls_ack.lsa_count = 0;
        return LIBOSPF_ERR_NOMEM;
    }

    for (i = 0; i < count; i++) {
        const uint8_t *lsa_header = body + (i * OSPF_V3_LSA_HEADER_LEN);

        if (v3_lsa_scope_reserved(ospf_get_u16(lsa_header + 2))) {
            libospf_free(pkt->body.ls_ack.headers);
            pkt->body.ls_ack.headers = NULL;
            pkt->body.ls_ack.lsa_count = 0;
            return LIBOSPF_ERR_BAD_TYPE;
        }
        parse_v3_lsa_header(&pkt->body.ls_ack.headers[i], lsa_header);
    }

    pkt->body.ls_ack.lsa_count = count;
    return LIBOSPF_OK;
}

libospf_err_t ospf_packet_parse_v3(libospf_packet_t *pkt, const uint8_t *buf,
                                   size_t len, size_t *consumed)
{
    return ospf_packet_parse_v3_with_context(pkt, NULL, buf, len, consumed);
}

libospf_err_t
ospf_packet_parse_v3_with_context(libospf_packet_t *pkt,
                                  const libospf_packet_io_context_t *ctx,
                                  const uint8_t *buf, size_t len,
                                  size_t *consumed)
{
    uint16_t declared_len;
    libospf_err_t err;

    if (pkt == NULL || buf == NULL || consumed == NULL)
        return LIBOSPF_ERR_INVALID;

    *consumed = 0;
    if (!v3_context_valid(ctx))
        return LIBOSPF_ERR_INVALID;

    if (len < LIBOSPF_OSPFV3_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (buf[0] != LIBOSPF_VERSION_3)
        return LIBOSPF_ERR_BAD_TYPE;

    declared_len = ospf_get_u16(buf + 2);
    if (declared_len < LIBOSPF_OSPFV3_HEADER_LEN || declared_len > len)
        return LIBOSPF_ERR_BAD_LEN;

    if (!v3_checksum_valid(ctx, buf, declared_len))
        return LIBOSPF_ERR_CHECKSUM;

    parse_v3_header(pkt, buf, declared_len);

    if (pkt->type == LIBOSPF_PACKET_HELLO) {
        err = parse_v3_hello(pkt, buf, declared_len);
        if (err != LIBOSPF_OK) {
            libospf_free(pkt->body.hello.neighbors);
            pkt->body.hello.neighbors = NULL;
            pkt->body.hello.neighbor_count = 0;
            return err;
        }
    } else if (pkt->type == LIBOSPF_PACKET_DB_DESC) {
        err = parse_v3_db_desc(pkt, buf, declared_len);
        if (err != LIBOSPF_OK)
            return err;
    } else if (pkt->type == LIBOSPF_PACKET_LS_REQ) {
        err = parse_v3_ls_req(pkt, buf, declared_len);
        if (err != LIBOSPF_OK)
            return err;
    } else if (pkt->type == LIBOSPF_PACKET_LS_UPDATE) {
        err = parse_v3_ls_update(pkt, buf, declared_len);
        if (err != LIBOSPF_OK)
            return err;
    } else if (pkt->type == LIBOSPF_PACKET_LS_ACK) {
        err = parse_v3_ls_ack(pkt, buf, declared_len);
        if (err != LIBOSPF_OK)
            return err;
    } else {
        err = ospf_memdup(&pkt->raw_body, &pkt->raw_body_len,
                          buf + LIBOSPF_OSPFV3_HEADER_LEN,
                          (size_t)declared_len - LIBOSPF_OSPFV3_HEADER_LEN);
        if (err != LIBOSPF_OK)
            return err;
    }

    *consumed = declared_len;
    return LIBOSPF_OK;
}

static libospf_err_t v3_packet_len(const libospf_packet_t *pkt,
                                   size_t *packet_len)
{
    size_t body_len;
    size_t i;

    if (pkt->type == LIBOSPF_PACKET_HELLO) {
        if (pkt->body.hello.neighbor_count >
            (UINT16_MAX - LIBOSPF_OSPFV3_HEADER_LEN -
             OSPF_V3_HELLO_BODY_LEN) /
                4u)
            return LIBOSPF_ERR_BAD_LEN;

        body_len = OSPF_V3_HELLO_BODY_LEN +
                   ((size_t)pkt->body.hello.neighbor_count * 4u);
    } else if (pkt->type == LIBOSPF_PACKET_DB_DESC) {
        if (pkt->raw_body_len >
            UINT16_MAX - LIBOSPF_OSPFV3_HEADER_LEN -
                OSPF_V3_DB_DESC_BODY_LEN)
            return LIBOSPF_ERR_BAD_LEN;

        body_len = OSPF_V3_DB_DESC_BODY_LEN + pkt->raw_body_len;
    } else if (pkt->type == LIBOSPF_PACKET_LS_REQ) {
        if (pkt->raw_body_len != 0) {
            if (pkt->raw_body_len > UINT16_MAX - LIBOSPF_OSPFV3_HEADER_LEN)
                return LIBOSPF_ERR_BAD_LEN;
            body_len = pkt->raw_body_len;
        } else {
            if (pkt->body.ls_req.request_count >
                (UINT16_MAX - LIBOSPF_OSPFV3_HEADER_LEN) /
                    OSPF_LS_REQ_ENTRY_LEN)
                return LIBOSPF_ERR_BAD_LEN;
            body_len = pkt->body.ls_req.request_count * OSPF_LS_REQ_ENTRY_LEN;
        }
    } else if (pkt->type == LIBOSPF_PACKET_LS_UPDATE) {
        if (pkt->raw_body_len != 0) {
            if (pkt->raw_body_len > UINT16_MAX - LIBOSPF_OSPFV3_HEADER_LEN)
                return LIBOSPF_ERR_BAD_LEN;
            body_len = pkt->raw_body_len;
        } else {
            body_len = OSPF_LS_UPDATE_COUNT_LEN;
            for (i = 0; i < pkt->body.ls_update.lsa_count; i++) {
                const libospf_lsa_t *lsa = &pkt->body.ls_update.lsas[i];

                if (lsa->body_len > UINT16_MAX - OSPF_V3_LSA_HEADER_LEN ||
                    body_len >
                        UINT16_MAX - LIBOSPF_OSPFV3_HEADER_LEN -
                            OSPF_V3_LSA_HEADER_LEN - lsa->body_len)
                    return LIBOSPF_ERR_BAD_LEN;
                body_len += OSPF_V3_LSA_HEADER_LEN + lsa->body_len;
            }
        }
    } else if (pkt->type == LIBOSPF_PACKET_LS_ACK) {
        if (pkt->raw_body_len != 0) {
            if (pkt->raw_body_len > UINT16_MAX - LIBOSPF_OSPFV3_HEADER_LEN)
                return LIBOSPF_ERR_BAD_LEN;
            body_len = pkt->raw_body_len;
        } else {
            if (pkt->body.ls_ack.lsa_count >
                (UINT16_MAX - LIBOSPF_OSPFV3_HEADER_LEN) /
                    OSPF_V3_LSA_HEADER_LEN)
                return LIBOSPF_ERR_BAD_LEN;
            body_len = pkt->body.ls_ack.lsa_count * OSPF_V3_LSA_HEADER_LEN;
        }
    } else {
        if (pkt->raw_body_len > UINT16_MAX - LIBOSPF_OSPFV3_HEADER_LEN)
            return LIBOSPF_ERR_BAD_LEN;

        body_len = pkt->raw_body_len;
    }

    *packet_len = LIBOSPF_OSPFV3_HEADER_LEN + body_len;
    return LIBOSPF_OK;
}

static void write_v3_header(const libospf_packet_t *pkt, uint8_t *buf,
                            size_t packet_len)
{
    uint8_t raw_type;

    raw_type = pkt->type == LIBOSPF_PACKET_UNKNOWN ? pkt->raw_type
                                                   : packet_type_to_raw(pkt->type);
    if (raw_type == 0 && pkt->type != LIBOSPF_PACKET_UNKNOWN)
        raw_type = packet_type_to_raw(pkt->type);

    buf[0] = LIBOSPF_VERSION_3;
    buf[1] = raw_type;
    ospf_put_u16(buf + 2, (uint16_t)packet_len);
    ospf_put_u32(buf + 4, pkt->header.router_id);
    ospf_put_u32(buf + 8, pkt->header.area_id);
    ospf_put_u16(buf + 12, 0);
    buf[14] = pkt->header.instance_id;
    buf[15] = pkt->header.reserved;
}

static void write_v3_hello(const libospf_hello_body_t *hello, uint8_t *buf,
                           size_t body_len)
{
    size_t fixed_len;
    size_t i;

    (void)body_len;
    fixed_len = OSPF_V3_HELLO_BODY_LEN;
    ospf_put_u32(buf + 16, hello->interface_id);
    buf[20] = hello->priority;
    buf[21] = (uint8_t)(hello->options >> 16);
    buf[22] = (uint8_t)(hello->options >> 8);
    buf[23] = (uint8_t)hello->options;
    ospf_put_u16(buf + 24, hello->hello_interval);
    ospf_put_u16(buf + 26, (uint16_t)hello->dead_interval);
    ospf_put_u32(buf + 28, hello->designated_router);
    ospf_put_u32(buf + 32, hello->backup_designated_router);

    for (i = 0; i < hello->neighbor_count; i++)
        ospf_put_u32(buf + LIBOSPF_OSPFV3_HEADER_LEN + fixed_len + (i * 4u),
                     hello->neighbors[i]);
}

static void write_v3_db_desc(const libospf_db_desc_body_t *db_desc,
                             uint8_t *buf)
{
    uint8_t *body;

    body = buf + LIBOSPF_OSPFV3_HEADER_LEN;
    body[0] = 0;
    body[1] = (uint8_t)(db_desc->options >> 16);
    body[2] = (uint8_t)(db_desc->options >> 8);
    body[3] = (uint8_t)db_desc->options;
    ospf_put_u16(body + 4, db_desc->interface_mtu);
    body[6] = 0;
    body[7] = db_desc->flags;
    ospf_put_u32(body + 8, db_desc->sequence);
}

static void write_v3_ls_req(const libospf_packet_t *pkt, uint8_t *buf)
{
    uint8_t *body;
    size_t i;

    body = buf + LIBOSPF_OSPFV3_HEADER_LEN;
    for (i = 0; i < pkt->body.ls_req.request_count; i++) {
        ospf_put_u32(body + (i * OSPF_LS_REQ_ENTRY_LEN),
                     pkt->body.ls_req.requests[i].type);
        ospf_put_u32(body + (i * OSPF_LS_REQ_ENTRY_LEN) + 4,
                     pkt->body.ls_req.requests[i].id);
        ospf_put_u32(body + (i * OSPF_LS_REQ_ENTRY_LEN) + 8,
                     pkt->body.ls_req.requests[i].adv_router);
    }
}

static libospf_err_t write_v3_ls_update(const libospf_packet_t *pkt,
                                        uint8_t *buf)
{
    uint8_t *body;
    size_t offset;
    size_t i;

    body = buf + LIBOSPF_OSPFV3_HEADER_LEN;
    ospf_put_u32(body, (uint32_t)pkt->body.ls_update.lsa_count);
    offset = OSPF_LS_UPDATE_COUNT_LEN;
    for (i = 0; i < pkt->body.ls_update.lsa_count; i++) {
        size_t written = 0;
        libospf_err_t err;

        err = libospf_lsa_write(&pkt->body.ls_update.lsas[i], body + offset,
                                UINT16_MAX - offset, &written);
        if (err != LIBOSPF_OK)
            return err;
        offset += written;
    }
    return LIBOSPF_OK;
}

static void write_v3_ls_ack(const libospf_packet_t *pkt, uint8_t *buf)
{
    uint8_t *body;
    size_t i;

    body = buf + LIBOSPF_OSPFV3_HEADER_LEN;
    for (i = 0; i < pkt->body.ls_ack.lsa_count; i++)
        write_v3_lsa_header_only(&pkt->body.ls_ack.headers[i],
                                 body + (i * OSPF_V3_LSA_HEADER_LEN));
}

libospf_err_t ospf_packet_write_v3(const libospf_packet_t *pkt, uint8_t *buf,
                                   size_t buf_len, size_t *written)
{
    return ospf_packet_write_v3_with_context(pkt, NULL, buf, buf_len, written);
}

libospf_err_t
ospf_packet_write_v3_with_context(const libospf_packet_t *pkt,
                                  const libospf_packet_io_context_t *ctx,
                                  uint8_t *buf, size_t buf_len,
                                  size_t *written)
{
    size_t packet_len;
    uint16_t checksum;
    libospf_err_t err;

    if (pkt == NULL || buf == NULL || written == NULL)
        return LIBOSPF_ERR_INVALID;

    *written = 0;
    if (!v3_context_valid(ctx))
        return LIBOSPF_ERR_INVALID;

    if (pkt->type == LIBOSPF_PACKET_HELLO) {
        if (pkt->body.hello.options > 0xffffffu)
            return LIBOSPF_ERR_INVALID;
        if (pkt->body.hello.neighbor_count != 0 &&
            pkt->body.hello.neighbors == NULL)
            return LIBOSPF_ERR_INVALID;
    } else if (pkt->type == LIBOSPF_PACKET_DB_DESC) {
        if (pkt->body.db_desc.options > 0xffffffu)
            return LIBOSPF_ERR_INVALID;
        if (pkt->raw_body_len != 0 && pkt->raw_body == NULL)
            return LIBOSPF_ERR_INVALID;
        if (pkt->raw_body_len % OSPF_V3_LSA_HEADER_LEN != 0)
            return LIBOSPF_ERR_BAD_LEN;
    } else if (pkt->type == LIBOSPF_PACKET_LS_REQ) {
        if (pkt->raw_body_len != 0 && pkt->raw_body == NULL)
            return LIBOSPF_ERR_INVALID;
        if (pkt->raw_body_len == 0 && pkt->body.ls_req.request_count != 0 &&
            pkt->body.ls_req.requests == NULL)
            return LIBOSPF_ERR_INVALID;
    } else if (pkt->type == LIBOSPF_PACKET_LS_UPDATE) {
        if (pkt->raw_body_len != 0 && pkt->raw_body == NULL)
            return LIBOSPF_ERR_INVALID;
        if (pkt->raw_body_len == 0 &&
            (pkt->body.ls_update.lsa_count > UINT32_MAX ||
             (pkt->body.ls_update.lsa_count != 0 &&
              pkt->body.ls_update.lsas == NULL)))
            return LIBOSPF_ERR_INVALID;
    } else if (pkt->type == LIBOSPF_PACKET_LS_ACK) {
        if (pkt->raw_body_len != 0 && pkt->raw_body == NULL)
            return LIBOSPF_ERR_INVALID;
        if (pkt->raw_body_len == 0 && pkt->body.ls_ack.lsa_count != 0 &&
            pkt->body.ls_ack.headers == NULL)
            return LIBOSPF_ERR_INVALID;
    } else if (pkt->raw_body_len != 0 && pkt->raw_body == NULL) {
        return LIBOSPF_ERR_INVALID;
    }

    err = v3_packet_len(pkt, &packet_len);
    if (err != LIBOSPF_OK)
        return err;

    if (buf_len < packet_len)
        return LIBOSPF_ERR_BUFFER;

    memset(buf, 0, packet_len);
    write_v3_header(pkt, buf, packet_len);
    if (pkt->type == LIBOSPF_PACKET_HELLO)
        write_v3_hello(&pkt->body.hello, buf,
                       packet_len - LIBOSPF_OSPFV3_HEADER_LEN);
    else if (pkt->type == LIBOSPF_PACKET_DB_DESC) {
        write_v3_db_desc(&pkt->body.db_desc, buf);
        if (pkt->raw_body_len != 0)
            memcpy(buf + LIBOSPF_OSPFV3_HEADER_LEN + OSPF_V3_DB_DESC_BODY_LEN,
                   pkt->raw_body, pkt->raw_body_len);
    } else if (pkt->type == LIBOSPF_PACKET_LS_REQ) {
        if (pkt->raw_body_len != 0)
            memcpy(buf + LIBOSPF_OSPFV3_HEADER_LEN, pkt->raw_body,
                   pkt->raw_body_len);
        else
            write_v3_ls_req(pkt, buf);
    } else if (pkt->type == LIBOSPF_PACKET_LS_UPDATE) {
        if (pkt->raw_body_len != 0)
            memcpy(buf + LIBOSPF_OSPFV3_HEADER_LEN, pkt->raw_body,
                   pkt->raw_body_len);
        else {
            err = write_v3_ls_update(pkt, buf);
            if (err != LIBOSPF_OK)
                return err;
        }
    } else if (pkt->type == LIBOSPF_PACKET_LS_ACK) {
        if (pkt->raw_body_len != 0)
            memcpy(buf + LIBOSPF_OSPFV3_HEADER_LEN, pkt->raw_body,
                   pkt->raw_body_len);
        else
            write_v3_ls_ack(pkt, buf);
    } else if (pkt->raw_body_len != 0) {
        memcpy(buf + LIBOSPF_OSPFV3_HEADER_LEN, pkt->raw_body,
               pkt->raw_body_len);
    }

    checksum = v3_context_valid(ctx)
                   ? v3_checksum_with_context(ctx, buf, packet_len)
                   : ospf_inet_checksum(buf, packet_len,
                                        OSPF_V3_CHECKSUM_OFFSET);
    ospf_put_u16(buf + OSPF_V3_CHECKSUM_OFFSET, checksum);

    *written = packet_len;
    return LIBOSPF_OK;
}
