#include <libospf/auth.h>
#include <libospf/packet.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

#define OSPF_V2_HELLO_MIN_LEN 44u
#define OSPF_V2_HELLO_BODY_LEN 20u
#define OSPF_V2_DB_DESC_BODY_LEN 8u
#define OSPF_V2_LSA_HEADER_LEN 20u
#define OSPF_LS_REQ_ENTRY_LEN 12u
#define OSPF_LS_UPDATE_COUNT_LEN 4u
#define OSPF_V2_CHECKSUM_OFFSET 12u
#define OSPF_V2_AUTH_DATA_OFFSET 16u
#define OSPF_V2_AUTH_DATA_LEN 8u

static int v2_zeroed_checksum_byte(size_t offset)
{
    return offset == OSPF_V2_CHECKSUM_OFFSET ||
           offset == OSPF_V2_CHECKSUM_OFFSET + 1u ||
           (offset >= OSPF_V2_AUTH_DATA_OFFSET &&
            offset - OSPF_V2_AUTH_DATA_OFFSET < OSPF_V2_AUTH_DATA_LEN);
}

static uint16_t v2_checksum(const uint8_t *buf, size_t len)
{
    uint32_t sum;
    size_t i;

    if (buf == NULL || len < LIBOSPF_OSPFV2_HEADER_LEN)
        return 0;

    sum = 0;
    for (i = 0; i < len; i += 2) {
        uint8_t high;
        uint8_t low;
        uint16_t word;

        high = v2_zeroed_checksum_byte(i) ? 0 : buf[i];
        low = 0;
        if (i + 1u < len)
            low = v2_zeroed_checksum_byte(i + 1u) ? 0 : buf[i + 1u];

        word = (uint16_t)(((uint16_t)high << 8) | low);
        sum += word;
        while ((sum >> 16) != 0)
            sum = (sum & 0xffffU) + (sum >> 16);
    }

    return (uint16_t)(~sum & 0xffffU);
}

static int v2_checksum_valid(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len < LIBOSPF_OSPFV2_HEADER_LEN)
        return 0;

    return ospf_get_u16(buf + OSPF_V2_CHECKSUM_OFFSET) == v2_checksum(buf, len);
}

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

static void parse_v2_header(libospf_packet_t *pkt, const uint8_t *buf,
                            uint16_t declared_len)
{
    pkt->version = LIBOSPF_VERSION_2;
    pkt->type = packet_type_from_raw(buf[1]);
    pkt->raw_type = buf[1];
    pkt->header.version = LIBOSPF_VERSION_2;
    pkt->header.type = pkt->type;
    pkt->header.length = declared_len;
    pkt->header.router_id = ospf_get_u32(buf + 4);
    pkt->header.area_id = ospf_get_u32(buf + 8);
    pkt->header.checksum = ospf_get_u16(buf + 12);
    pkt->header.auth_type = ospf_get_u16(buf + 14);
    memcpy(pkt->header.auth_data, buf + 16, sizeof(pkt->header.auth_data));
    if (pkt->header.auth_type == LIBOSPF_AUTH_CRYPTO) {
        pkt->header.crypto_key_id = buf[18];
        pkt->header.crypto_auth_data_len = buf[19];
        pkt->header.crypto_sequence = ospf_get_u32(buf + 20);
    }
    pkt->header.instance_id = 0;
    pkt->header.reserved = 0;
}

static libospf_err_t parse_v2_hello(libospf_packet_t *pkt, const uint8_t *buf,
                                    uint16_t declared_len)
{
    libospf_hello_body_t *hello;
    size_t neighbor_count;
    size_t i;

    if (declared_len < OSPF_V2_HELLO_MIN_LEN ||
        ((size_t)declared_len - OSPF_V2_HELLO_MIN_LEN) % 4u != 0)
        return LIBOSPF_ERR_BAD_LEN;

    hello = &pkt->body.hello;
    hello->network_mask = ospf_get_u32(buf + 24);
    hello->hello_interval = ospf_get_u16(buf + 28);
    hello->options = buf[30];
    hello->priority = buf[31];
    hello->dead_interval = ospf_get_u32(buf + 32);
    hello->designated_router = ospf_get_u32(buf + 36);
    hello->backup_designated_router = ospf_get_u32(buf + 40);
    hello->interface_id = 0;
    neighbor_count = ((size_t)declared_len - OSPF_V2_HELLO_MIN_LEN) / 4u;
    hello->neighbor_count = (uint32_t)neighbor_count;

    if (neighbor_count == 0)
        return LIBOSPF_OK;

    hello->neighbors = libospf_calloc(neighbor_count, sizeof(*hello->neighbors));
    if (hello->neighbors == NULL)
        return LIBOSPF_ERR_NOMEM;

    for (i = 0; i < neighbor_count; i++)
        hello->neighbors[i] =
            ospf_get_u32(buf + OSPF_V2_HELLO_MIN_LEN + (i * 4u));

    return LIBOSPF_OK;
}

static libospf_err_t parse_v2_db_desc(libospf_packet_t *pkt,
                                      const uint8_t *buf,
                                      uint16_t declared_len)
{
    const uint8_t *body;
    size_t body_len;
    size_t extra_len;

    body = buf + LIBOSPF_OSPFV2_HEADER_LEN;
    body_len = (size_t)declared_len - LIBOSPF_OSPFV2_HEADER_LEN;
    if (body_len < OSPF_V2_DB_DESC_BODY_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    pkt->body.db_desc.interface_mtu = ospf_get_u16(body);
    pkt->body.db_desc.options = body[2];
    pkt->body.db_desc.flags = body[3];
    pkt->body.db_desc.sequence = ospf_get_u32(body + 4);

    extra_len = body_len - OSPF_V2_DB_DESC_BODY_LEN;
    if (extra_len == 0)
        return LIBOSPF_OK;
    if (extra_len % OSPF_V2_LSA_HEADER_LEN != 0)
        return LIBOSPF_ERR_BAD_LEN;

    return ospf_memdup(&pkt->raw_body, &pkt->raw_body_len,
                       body + OSPF_V2_DB_DESC_BODY_LEN, extra_len);
}

static libospf_lsa_type_t v2_lsa_type_from_raw(uint8_t raw_type)
{
    switch (raw_type) {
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

static uint8_t v2_lsa_type_to_raw(const libospf_lsa_t *lsa)
{
    if (lsa->type == LIBOSPF_LSA_UNKNOWN)
        return (uint8_t)lsa->raw_type;
    return (uint8_t)lsa->type;
}

static libospf_lsa_scope_t v2_lsa_scope_from_raw(uint8_t raw_type);

static void parse_v2_lsa_header(libospf_lsa_t *lsa, const uint8_t *buf)
{
    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->age = ospf_get_u16(buf);
    lsa->options = buf[2];
    lsa->raw_type = buf[3];
    lsa->type = v2_lsa_type_from_raw(buf[3]);
    lsa->scope = v2_lsa_scope_from_raw(buf[3]);
    lsa->id = ospf_get_u32(buf + 4);
    lsa->adv_router = ospf_get_u32(buf + 8);
    lsa->sequence = ospf_get_u32(buf + 12);
    lsa->checksum = ospf_get_u16(buf + 16);
    lsa->length = ospf_get_u16(buf + 18);
}

static libospf_lsa_scope_t v2_lsa_scope_from_raw(uint8_t raw_type)
{
    switch (raw_type) {
    case LIBOSPF_LSA_AS_EXTERNAL:
    case LIBOSPF_LSA_OPAQUE_AS:
        return LIBOSPF_LSA_SCOPE_AS;
    case LIBOSPF_LSA_OPAQUE_LINK:
        return LIBOSPF_LSA_SCOPE_LINK;
    case LIBOSPF_LSA_ROUTER:
    case LIBOSPF_LSA_NETWORK:
    case LIBOSPF_LSA_SUMMARY:
    case LIBOSPF_LSA_ASBR_SUMMARY:
    case LIBOSPF_LSA_NSSA:
    case LIBOSPF_LSA_OPAQUE_AREA:
    default:
        return LIBOSPF_LSA_SCOPE_AREA;
    }
}

static void write_v2_lsa_header_only(const libospf_lsa_t *lsa, uint8_t *buf)
{
    uint16_t length;

    length = lsa->length != 0 ? lsa->length
                              : (uint16_t)(OSPF_V2_LSA_HEADER_LEN +
                                           lsa->body_len);
    ospf_put_u16(buf, lsa->age);
    buf[2] = lsa->options;
    buf[3] = v2_lsa_type_to_raw(lsa);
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

static libospf_err_t parse_v2_ls_req(libospf_packet_t *pkt,
                                     const uint8_t *buf,
                                     uint16_t declared_len)
{
    const uint8_t *body;
    size_t body_len;
    size_t count;
    size_t i;

    body = buf + LIBOSPF_OSPFV2_HEADER_LEN;
    body_len = (size_t)declared_len - LIBOSPF_OSPFV2_HEADER_LEN;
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

static libospf_err_t parse_v2_ls_update(libospf_packet_t *pkt,
                                        const uint8_t *buf,
                                        uint16_t declared_len)
{
    const uint8_t *body;
    size_t body_len;
    size_t offset;
    size_t count;
    size_t i;
    libospf_lsa_t *lsas;

    body = buf + LIBOSPF_OSPFV2_HEADER_LEN;
    body_len = (size_t)declared_len - LIBOSPF_OSPFV2_HEADER_LEN;
    if (body_len < OSPF_LS_UPDATE_COUNT_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    count = ospf_get_u32(body);
    if (count > (body_len - OSPF_LS_UPDATE_COUNT_LEN) / OSPF_V2_LSA_HEADER_LEN)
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
        size_t consumed = 0;
        libospf_err_t err;

        libospf_lsa_init(&lsas[i]);
        err = libospf_lsa_parse(&lsas[i], LIBOSPF_VERSION_2,
                                v2_lsa_scope_from_raw(body[offset + 3u]),
                                body + offset, body_len - offset, &consumed);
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

static libospf_err_t parse_v2_ls_ack(libospf_packet_t *pkt,
                                     const uint8_t *buf,
                                     uint16_t declared_len)
{
    const uint8_t *body;
    size_t body_len;
    size_t count;
    size_t i;

    body = buf + LIBOSPF_OSPFV2_HEADER_LEN;
    body_len = (size_t)declared_len - LIBOSPF_OSPFV2_HEADER_LEN;
    if (body_len % OSPF_V2_LSA_HEADER_LEN != 0)
        return LIBOSPF_ERR_BAD_LEN;

    count = body_len / OSPF_V2_LSA_HEADER_LEN;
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

    for (i = 0; i < count; i++)
        parse_v2_lsa_header(&pkt->body.ls_ack.headers[i],
                            body + (i * OSPF_V2_LSA_HEADER_LEN));

    pkt->body.ls_ack.lsa_count = count;
    return LIBOSPF_OK;
}

libospf_err_t ospf_packet_parse_v2(libospf_packet_t *pkt, const uint8_t *buf,
                                   size_t len, size_t *consumed)
{
    uint16_t declared_len;
    uint16_t auth_type;
    size_t total_len;
    libospf_err_t err;

    if (pkt == NULL || buf == NULL || consumed == NULL)
        return LIBOSPF_ERR_INVALID;

    if (len < LIBOSPF_OSPFV2_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (buf[0] != LIBOSPF_VERSION_2)
        return LIBOSPF_ERR_BAD_TYPE;

    declared_len = ospf_get_u16(buf + 2);
    if (declared_len < LIBOSPF_OSPFV2_HEADER_LEN || declared_len > len)
        return LIBOSPF_ERR_BAD_LEN;

    auth_type = ospf_get_u16(buf + 14);
    if (auth_type != LIBOSPF_AUTH_NONE &&
        auth_type != LIBOSPF_AUTH_SIMPLE &&
        auth_type != LIBOSPF_AUTH_CRYPTO)
        return LIBOSPF_ERR_INVALID;

    total_len = declared_len;
    if (auth_type == LIBOSPF_AUTH_CRYPTO) {
        size_t digest_len = buf[19];

        if (buf[16] != 0 || buf[17] != 0)
            return LIBOSPF_ERR_INVALID;
        if (digest_len > len - total_len)
            return LIBOSPF_ERR_BAD_LEN;
        total_len += digest_len;
    }
    if ((auth_type == LIBOSPF_AUTH_NONE || auth_type == LIBOSPF_AUTH_SIMPLE) &&
        !v2_checksum_valid(buf, declared_len))
        return LIBOSPF_ERR_CHECKSUM;

    parse_v2_header(pkt, buf, declared_len);
    if (auth_type == LIBOSPF_AUTH_CRYPTO &&
        pkt->header.crypto_auth_data_len != 0) {
        memcpy(pkt->header.crypto_digest, buf + declared_len,
               pkt->header.crypto_auth_data_len);
    }

    if (pkt->type == LIBOSPF_PACKET_HELLO) {
        err = parse_v2_hello(pkt, buf, declared_len);
        if (err != LIBOSPF_OK)
            return err;
    } else if (pkt->type == LIBOSPF_PACKET_DB_DESC) {
        err = parse_v2_db_desc(pkt, buf, declared_len);
        if (err != LIBOSPF_OK)
            return err;
    } else if (pkt->type == LIBOSPF_PACKET_LS_REQ) {
        err = parse_v2_ls_req(pkt, buf, declared_len);
        if (err != LIBOSPF_OK)
            return err;
    } else if (pkt->type == LIBOSPF_PACKET_LS_UPDATE) {
        err = parse_v2_ls_update(pkt, buf, declared_len);
        if (err != LIBOSPF_OK)
            return err;
    } else if (pkt->type == LIBOSPF_PACKET_LS_ACK) {
        err = parse_v2_ls_ack(pkt, buf, declared_len);
        if (err != LIBOSPF_OK)
            return err;
    } else {
        err = ospf_memdup(&pkt->raw_body, &pkt->raw_body_len,
                          buf + LIBOSPF_OSPFV2_HEADER_LEN,
                          (size_t)declared_len - LIBOSPF_OSPFV2_HEADER_LEN);
        if (err != LIBOSPF_OK)
            return err;
    }

    *consumed = total_len;
    return LIBOSPF_OK;
}

static libospf_err_t v2_packet_len(const libospf_packet_t *pkt,
                                   size_t *packet_len)
{
    size_t body_len;
    size_t i;

    if (pkt->type == LIBOSPF_PACKET_HELLO) {
        if (pkt->body.hello.neighbor_count >
            (UINT16_MAX - OSPF_V2_HELLO_MIN_LEN) / 4u)
            return LIBOSPF_ERR_BAD_LEN;

        body_len = OSPF_V2_HELLO_BODY_LEN +
                   ((size_t)pkt->body.hello.neighbor_count * 4u);
    } else if (pkt->type == LIBOSPF_PACKET_DB_DESC) {
        if (pkt->raw_body_len >
            UINT16_MAX - LIBOSPF_OSPFV2_HEADER_LEN -
                OSPF_V2_DB_DESC_BODY_LEN)
            return LIBOSPF_ERR_BAD_LEN;

        body_len = OSPF_V2_DB_DESC_BODY_LEN + pkt->raw_body_len;
    } else if (pkt->type == LIBOSPF_PACKET_LS_REQ) {
        if (pkt->raw_body_len != 0) {
            if (pkt->raw_body_len > UINT16_MAX - LIBOSPF_OSPFV2_HEADER_LEN)
                return LIBOSPF_ERR_BAD_LEN;
            body_len = pkt->raw_body_len;
        } else {
            if (pkt->body.ls_req.request_count >
                (UINT16_MAX - LIBOSPF_OSPFV2_HEADER_LEN) /
                    OSPF_LS_REQ_ENTRY_LEN)
                return LIBOSPF_ERR_BAD_LEN;
            body_len =
                pkt->body.ls_req.request_count * OSPF_LS_REQ_ENTRY_LEN;
        }
    } else if (pkt->type == LIBOSPF_PACKET_LS_UPDATE) {
        if (pkt->raw_body_len != 0) {
            if (pkt->raw_body_len > UINT16_MAX - LIBOSPF_OSPFV2_HEADER_LEN)
                return LIBOSPF_ERR_BAD_LEN;
            body_len = pkt->raw_body_len;
        } else {
            body_len = OSPF_LS_UPDATE_COUNT_LEN;
            for (i = 0; i < pkt->body.ls_update.lsa_count; i++) {
                const libospf_lsa_t *lsa = &pkt->body.ls_update.lsas[i];

                if (lsa->body_len > UINT16_MAX - OSPF_V2_LSA_HEADER_LEN ||
                    body_len >
                        UINT16_MAX - LIBOSPF_OSPFV2_HEADER_LEN -
                            OSPF_V2_LSA_HEADER_LEN - lsa->body_len)
                    return LIBOSPF_ERR_BAD_LEN;
                body_len += OSPF_V2_LSA_HEADER_LEN + lsa->body_len;
            }
        }
    } else if (pkt->type == LIBOSPF_PACKET_LS_ACK) {
        if (pkt->raw_body_len != 0) {
            if (pkt->raw_body_len > UINT16_MAX - LIBOSPF_OSPFV2_HEADER_LEN)
                return LIBOSPF_ERR_BAD_LEN;
            body_len = pkt->raw_body_len;
        } else {
            if (pkt->body.ls_ack.lsa_count >
                (UINT16_MAX - LIBOSPF_OSPFV2_HEADER_LEN) /
                    OSPF_V2_LSA_HEADER_LEN)
                return LIBOSPF_ERR_BAD_LEN;
            body_len = pkt->body.ls_ack.lsa_count * OSPF_V2_LSA_HEADER_LEN;
        }
    } else {
        if (pkt->raw_body_len > UINT16_MAX - LIBOSPF_OSPFV2_HEADER_LEN)
            return LIBOSPF_ERR_BAD_LEN;

        body_len = pkt->raw_body_len;
    }

    *packet_len = LIBOSPF_OSPFV2_HEADER_LEN + body_len;
    return LIBOSPF_OK;
}

static void write_v2_header(const libospf_packet_t *pkt, uint8_t *buf,
                            size_t packet_len)
{
    uint8_t raw_type;

    raw_type = pkt->type == LIBOSPF_PACKET_UNKNOWN ? pkt->raw_type
                                                   : packet_type_to_raw(pkt->type);
    if (raw_type == 0 && pkt->type != LIBOSPF_PACKET_UNKNOWN)
        raw_type = packet_type_to_raw(pkt->type);

    buf[0] = LIBOSPF_VERSION_2;
    buf[1] = raw_type;
    ospf_put_u16(buf + 2, (uint16_t)packet_len);
    ospf_put_u32(buf + 4, pkt->header.router_id);
    ospf_put_u32(buf + 8, pkt->header.area_id);
    ospf_put_u16(buf + 12, 0);
    ospf_put_u16(buf + 14, pkt->header.auth_type);
    if (pkt->header.auth_type == LIBOSPF_AUTH_CRYPTO) {
        buf[16] = 0;
        buf[17] = 0;
        buf[18] = pkt->header.crypto_key_id;
        buf[19] = pkt->header.crypto_auth_data_len;
        ospf_put_u32(buf + 20, pkt->header.crypto_sequence);
    } else {
        memcpy(buf + 16, pkt->header.auth_data, sizeof(pkt->header.auth_data));
    }
}

static void write_v2_hello(const libospf_hello_body_t *hello, uint8_t *buf)
{
    size_t i;

    ospf_put_u32(buf + 24, hello->network_mask);
    ospf_put_u16(buf + 28, hello->hello_interval);
    buf[30] = hello->options;
    buf[31] = hello->priority;
    ospf_put_u32(buf + 32, hello->dead_interval);
    ospf_put_u32(buf + 36, hello->designated_router);
    ospf_put_u32(buf + 40, hello->backup_designated_router);

    for (i = 0; i < hello->neighbor_count; i++)
        ospf_put_u32(buf + OSPF_V2_HELLO_MIN_LEN + (i * 4u),
                     hello->neighbors[i]);
}

static void write_v2_db_desc(const libospf_db_desc_body_t *db_desc,
                             uint8_t *buf)
{
    uint8_t *body;

    body = buf + LIBOSPF_OSPFV2_HEADER_LEN;
    ospf_put_u16(body, db_desc->interface_mtu);
    body[2] = (uint8_t)db_desc->options;
    body[3] = db_desc->flags;
    ospf_put_u32(body + 4, db_desc->sequence);
}

static void write_v2_ls_req(const libospf_packet_t *pkt, uint8_t *buf)
{
    uint8_t *body;
    size_t i;

    body = buf + LIBOSPF_OSPFV2_HEADER_LEN;
    for (i = 0; i < pkt->body.ls_req.request_count; i++) {
        ospf_put_u32(body + (i * OSPF_LS_REQ_ENTRY_LEN),
                     pkt->body.ls_req.requests[i].type);
        ospf_put_u32(body + (i * OSPF_LS_REQ_ENTRY_LEN) + 4,
                     pkt->body.ls_req.requests[i].id);
        ospf_put_u32(body + (i * OSPF_LS_REQ_ENTRY_LEN) + 8,
                     pkt->body.ls_req.requests[i].adv_router);
    }
}

static libospf_err_t write_v2_ls_update(const libospf_packet_t *pkt,
                                        uint8_t *buf)
{
    uint8_t *body;
    size_t offset;
    size_t i;

    body = buf + LIBOSPF_OSPFV2_HEADER_LEN;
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

static void write_v2_ls_ack(const libospf_packet_t *pkt, uint8_t *buf)
{
    uint8_t *body;
    size_t i;

    body = buf + LIBOSPF_OSPFV2_HEADER_LEN;
    for (i = 0; i < pkt->body.ls_ack.lsa_count; i++)
        write_v2_lsa_header_only(&pkt->body.ls_ack.headers[i],
                                 body + (i * OSPF_V2_LSA_HEADER_LEN));
}

libospf_err_t
ospf_packet_write_v2(const libospf_packet_t *pkt,
                     const libospf_packet_io_context_t *ctx, uint8_t *buf,
                     size_t buf_len, size_t *written)
{
    size_t packet_len;
    size_t total_len;
    uint16_t checksum;
    libospf_err_t err;

    if (pkt == NULL || buf == NULL || written == NULL)
        return LIBOSPF_ERR_INVALID;

    if (pkt->type == LIBOSPF_PACKET_HELLO) {
        if (pkt->body.hello.neighbor_count != 0 &&
            pkt->body.hello.neighbors == NULL)
            return LIBOSPF_ERR_INVALID;
    } else if (pkt->type == LIBOSPF_PACKET_DB_DESC) {
        if (pkt->body.db_desc.options > 0xffu)
            return LIBOSPF_ERR_INVALID;
        if (pkt->raw_body_len != 0 && pkt->raw_body == NULL)
            return LIBOSPF_ERR_INVALID;
        if (pkt->raw_body_len % OSPF_V2_LSA_HEADER_LEN != 0)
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

    err = v2_packet_len(pkt, &packet_len);
    if (err != LIBOSPF_OK)
        return err;

    total_len = packet_len;
    if (pkt->header.auth_type == LIBOSPF_AUTH_CRYPTO) {
        if (pkt->header.crypto_auth_data_len > SIZE_MAX - total_len)
            return LIBOSPF_ERR_BAD_LEN;
        total_len += pkt->header.crypto_auth_data_len;
    }

    if (buf_len < total_len)
        return LIBOSPF_ERR_BUFFER;

    write_v2_header(pkt, buf, packet_len);
    if (pkt->type == LIBOSPF_PACKET_HELLO)
        write_v2_hello(&pkt->body.hello, buf);
    else if (pkt->type == LIBOSPF_PACKET_DB_DESC) {
        write_v2_db_desc(&pkt->body.db_desc, buf);
        if (pkt->raw_body_len != 0)
            memcpy(buf + LIBOSPF_OSPFV2_HEADER_LEN + OSPF_V2_DB_DESC_BODY_LEN,
                   pkt->raw_body, pkt->raw_body_len);
    } else if (pkt->type == LIBOSPF_PACKET_LS_REQ) {
        if (pkt->raw_body_len != 0)
            memcpy(buf + LIBOSPF_OSPFV2_HEADER_LEN, pkt->raw_body,
                   pkt->raw_body_len);
        else
            write_v2_ls_req(pkt, buf);
    } else if (pkt->type == LIBOSPF_PACKET_LS_UPDATE) {
        if (pkt->raw_body_len != 0)
            memcpy(buf + LIBOSPF_OSPFV2_HEADER_LEN, pkt->raw_body,
                   pkt->raw_body_len);
        else {
            err = write_v2_ls_update(pkt, buf);
            if (err != LIBOSPF_OK)
                return err;
        }
    } else if (pkt->type == LIBOSPF_PACKET_LS_ACK) {
        if (pkt->raw_body_len != 0)
            memcpy(buf + LIBOSPF_OSPFV2_HEADER_LEN, pkt->raw_body,
                   pkt->raw_body_len);
        else
            write_v2_ls_ack(pkt, buf);
    } else if (pkt->raw_body_len != 0) {
        memcpy(buf + LIBOSPF_OSPFV2_HEADER_LEN, pkt->raw_body,
               pkt->raw_body_len);
    }

    if (pkt->header.auth_type == LIBOSPF_AUTH_CRYPTO) {
        ospf_put_u16(buf + OSPF_V2_CHECKSUM_OFFSET, 0);
        if (pkt->header.crypto_auth_data_len != 0) {
            if (ctx != NULL && ctx->auth_keyring != NULL) {
                libospf_auth_digest_request_t req;

                memset(&req, 0, sizeof(req));
                req.version = LIBOSPF_VERSION_2;
                req.packet = buf;
                req.packet_len = packet_len;
                req.key_id = pkt->header.crypto_key_id;
                req.sequence = pkt->header.crypto_sequence;
                req.digest = buf + packet_len;
                req.digest_len = pkt->header.crypto_auth_data_len;

                err = libospf_auth_keyring_sign(ctx->auth_keyring, &req);
                if (err != LIBOSPF_OK)
                    return err;
            } else {
                memcpy(buf + packet_len, pkt->header.crypto_digest,
                       pkt->header.crypto_auth_data_len);
            }
        }
    } else {
        checksum = v2_checksum(buf, packet_len);
        ospf_put_u16(buf + OSPF_V2_CHECKSUM_OFFSET, checksum);
    }

    *written = total_len;
    return LIBOSPF_OK;
}
