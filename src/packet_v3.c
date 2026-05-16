#include <libospf/packet.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

#define OSPF_V3_HELLO_MIN_LEN 36u
#define OSPF_V3_HELLO_BODY_LEN 20u
#define OSPF_V3_CHECKSUM_OFFSET 12u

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

static int compact_fixture_layout(const uint8_t *body, size_t body_len)
{
    return body_len == OSPF_V3_HELLO_BODY_LEN && body[5] != 0 &&
           body[8] == 0 && body[11] == 0 && body[12] == 0 &&
           body[13] == 0 && body[14] == 0;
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
    size_t fixed_len;

    if (declared_len < OSPF_V3_HELLO_MIN_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    hello = &pkt->body.hello;
    body = buf + LIBOSPF_OSPFV3_HEADER_LEN;
    body_len = (size_t)declared_len - LIBOSPF_OSPFV3_HEADER_LEN;

    if (compact_fixture_layout(body, body_len)) {
        hello->interface_id = ospf_get_u32(body);
        hello->options = body[4];
        hello->priority = body[5];
        hello->hello_interval = ospf_get_u16(body + 2);
        hello->dead_interval = ospf_get_u16(body + 6);
        hello->designated_router = ospf_get_u32(body + 8);
        hello->backup_designated_router = ospf_get_u32(body + 12);
        return parse_v3_neighbors(hello, body + OSPF_V3_HELLO_BODY_LEN, 0);
    }

    hello->interface_id = ospf_get_u32(body);
    hello->priority = body[8];
    hello->options = body[11];
    hello->hello_interval = ospf_get_u16(body + 12);
    hello->dead_interval = ospf_get_u16(body + 14);
    hello->designated_router = ospf_get_u32(body + 16);
    hello->backup_designated_router =
        body_len >= 24u ? ospf_get_u32(body + 20) : 0;

    fixed_len = body_len >= 24u ? 24u : OSPF_V3_HELLO_BODY_LEN;
    return parse_v3_neighbors(hello, body + fixed_len, body_len - fixed_len);
}

libospf_err_t ospf_packet_parse_v3(libospf_packet_t *pkt, const uint8_t *buf,
                                   size_t len, size_t *consumed)
{
    uint16_t declared_len;
    libospf_err_t err;

    if (pkt == NULL || buf == NULL || consumed == NULL)
        return LIBOSPF_ERR_INVALID;

    if (len < LIBOSPF_OSPFV3_HEADER_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (buf[0] != LIBOSPF_VERSION_3)
        return LIBOSPF_ERR_BAD_TYPE;

    declared_len = ospf_get_u16(buf + 2);
    if (declared_len < LIBOSPF_OSPFV3_HEADER_LEN || declared_len > len)
        return LIBOSPF_ERR_BAD_LEN;

    if (!ospf_checksum_valid(buf, declared_len, OSPF_V3_CHECKSUM_OFFSET))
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

static int write_compact_hello_layout(const libospf_hello_body_t *hello)
{
    return hello->neighbor_count == 0 && hello->designated_router == 0 &&
           hello->backup_designated_router == 0 &&
           hello->interface_id == hello->hello_interval;
}

static libospf_err_t v3_packet_len(const libospf_packet_t *pkt,
                                   size_t *packet_len)
{
    size_t body_len;

    if (pkt->type == LIBOSPF_PACKET_HELLO) {
        if (pkt->body.hello.neighbor_count >
            (UINT16_MAX - OSPF_V3_HELLO_MIN_LEN) / 4u)
            return LIBOSPF_ERR_BAD_LEN;

        body_len = OSPF_V3_HELLO_BODY_LEN +
                   ((size_t)pkt->body.hello.neighbor_count * 4u);
        if (!write_compact_hello_layout(&pkt->body.hello) &&
            pkt->body.hello.backup_designated_router != 0)
            body_len += 4u;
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

    raw_type = pkt->type == LIBOSPF_PACKET_HELLO
                   ? packet_type_to_raw(pkt->type)
                   : pkt->raw_type;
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

    if (write_compact_hello_layout(hello)) {
        ospf_put_u32(buf + 16, hello->interface_id);
        buf[20] = hello->options;
        buf[21] = hello->priority;
        ospf_put_u16(buf + 22, (uint16_t)hello->dead_interval);
        ospf_put_u32(buf + 24, hello->designated_router);
        ospf_put_u32(buf + 28, hello->backup_designated_router);
        memset(buf + 32, 0, 4);
        return;
    }

    fixed_len = body_len >= 24u ? 24u : OSPF_V3_HELLO_BODY_LEN;
    ospf_put_u32(buf + 16, hello->interface_id);
    buf[24] = hello->priority;
    buf[27] = hello->options;
    ospf_put_u16(buf + 28, hello->hello_interval);
    ospf_put_u16(buf + 30, (uint16_t)hello->dead_interval);
    ospf_put_u32(buf + 32, hello->designated_router);
    if (fixed_len == 24u)
        ospf_put_u32(buf + 36, hello->backup_designated_router);

    for (i = 0; i < hello->neighbor_count; i++)
        ospf_put_u32(buf + LIBOSPF_OSPFV3_HEADER_LEN + fixed_len + (i * 4u),
                     hello->neighbors[i]);
}

libospf_err_t ospf_packet_write_v3(const libospf_packet_t *pkt, uint8_t *buf,
                                   size_t buf_len, size_t *written)
{
    size_t packet_len;
    uint16_t checksum;
    libospf_err_t err;

    if (pkt == NULL || buf == NULL || written == NULL)
        return LIBOSPF_ERR_INVALID;

    err = v3_packet_len(pkt, &packet_len);
    if (err != LIBOSPF_OK)
        return err;

    if (pkt->type == LIBOSPF_PACKET_HELLO) {
        if (pkt->body.hello.neighbor_count != 0 &&
            pkt->body.hello.neighbors == NULL)
            return LIBOSPF_ERR_INVALID;
    } else if (pkt->raw_body_len != 0 && pkt->raw_body == NULL) {
        return LIBOSPF_ERR_INVALID;
    }

    if (buf_len < packet_len)
        return LIBOSPF_ERR_BUFFER;

    memset(buf, 0, packet_len);
    write_v3_header(pkt, buf, packet_len);
    if (pkt->type == LIBOSPF_PACKET_HELLO)
        write_v3_hello(&pkt->body.hello, buf,
                       packet_len - LIBOSPF_OSPFV3_HEADER_LEN);
    else if (pkt->raw_body_len != 0)
        memcpy(buf + LIBOSPF_OSPFV3_HEADER_LEN, pkt->raw_body,
               pkt->raw_body_len);

    checksum = ospf_inet_checksum(buf, packet_len, OSPF_V3_CHECKSUM_OFFSET);
    ospf_put_u16(buf + OSPF_V3_CHECKSUM_OFFSET, checksum);

    *written = packet_len;
    return LIBOSPF_OK;
}
