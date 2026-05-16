#include <libospf/packet.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

#define OSPF_V2_HELLO_MIN_LEN 44u
#define OSPF_V2_HELLO_BODY_LEN 20u
#define OSPF_V2_DB_DESC_BODY_LEN 8u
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

    return ospf_memdup(&pkt->raw_body, &pkt->raw_body_len,
                       body + OSPF_V2_DB_DESC_BODY_LEN, extra_len);
}

libospf_err_t ospf_packet_parse_v2(libospf_packet_t *pkt, const uint8_t *buf,
                                   size_t len, size_t *consumed)
{
    uint16_t declared_len;
    uint16_t auth_type;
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
    if ((auth_type == LIBOSPF_AUTH_NONE || auth_type == LIBOSPF_AUTH_SIMPLE) &&
        !v2_checksum_valid(buf, declared_len))
        return LIBOSPF_ERR_CHECKSUM;

    parse_v2_header(pkt, buf, declared_len);

    if (pkt->type == LIBOSPF_PACKET_HELLO) {
        err = parse_v2_hello(pkt, buf, declared_len);
        if (err != LIBOSPF_OK)
            return err;
    } else if (pkt->type == LIBOSPF_PACKET_DB_DESC) {
        err = parse_v2_db_desc(pkt, buf, declared_len);
        if (err != LIBOSPF_OK)
            return err;
    } else {
        err = ospf_memdup(&pkt->raw_body, &pkt->raw_body_len,
                          buf + LIBOSPF_OSPFV2_HEADER_LEN,
                          (size_t)declared_len - LIBOSPF_OSPFV2_HEADER_LEN);
        if (err != LIBOSPF_OK)
            return err;
    }

    *consumed = declared_len;
    return LIBOSPF_OK;
}

static libospf_err_t v2_packet_len(const libospf_packet_t *pkt,
                                   size_t *packet_len)
{
    size_t body_len;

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
    memcpy(buf + 16, pkt->header.auth_data, sizeof(pkt->header.auth_data));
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

libospf_err_t ospf_packet_write_v2(const libospf_packet_t *pkt, uint8_t *buf,
                                   size_t buf_len, size_t *written)
{
    size_t packet_len;
    uint16_t checksum;
    libospf_err_t err;

    if (pkt == NULL || buf == NULL || written == NULL)
        return LIBOSPF_ERR_INVALID;

    err = v2_packet_len(pkt, &packet_len);
    if (err != LIBOSPF_OK)
        return err;

    if (pkt->type == LIBOSPF_PACKET_HELLO) {
        if (pkt->body.hello.neighbor_count != 0 &&
            pkt->body.hello.neighbors == NULL)
            return LIBOSPF_ERR_INVALID;
    } else if (pkt->type == LIBOSPF_PACKET_DB_DESC) {
        if (pkt->body.db_desc.options > 0xffu)
            return LIBOSPF_ERR_INVALID;
        if (pkt->raw_body_len != 0 && pkt->raw_body == NULL)
            return LIBOSPF_ERR_INVALID;
    } else if (pkt->raw_body_len != 0 && pkt->raw_body == NULL) {
        return LIBOSPF_ERR_INVALID;
    }

    if (buf_len < packet_len)
        return LIBOSPF_ERR_BUFFER;

    write_v2_header(pkt, buf, packet_len);
    if (pkt->type == LIBOSPF_PACKET_HELLO)
        write_v2_hello(&pkt->body.hello, buf);
    else if (pkt->type == LIBOSPF_PACKET_DB_DESC) {
        write_v2_db_desc(&pkt->body.db_desc, buf);
        if (pkt->raw_body_len != 0)
            memcpy(buf + LIBOSPF_OSPFV2_HEADER_LEN + OSPF_V2_DB_DESC_BODY_LEN,
                   pkt->raw_body, pkt->raw_body_len);
    }
    else if (pkt->raw_body_len != 0)
        memcpy(buf + LIBOSPF_OSPFV2_HEADER_LEN, pkt->raw_body,
               pkt->raw_body_len);

    if (pkt->header.auth_type == LIBOSPF_AUTH_CRYPTO) {
        /* Crypto authentication digest support is handled later. */
        ospf_put_u16(buf + OSPF_V2_CHECKSUM_OFFSET, 0);
    } else {
        checksum = v2_checksum(buf, packet_len);
        ospf_put_u16(buf + OSPF_V2_CHECKSUM_OFFSET, checksum);
    }

    *written = packet_len;
    return LIBOSPF_OK;
}
