#include <libospf/area.h>
#include <libospf/alloc.h>
#include <libospf/engine.h>
#include <libospf/lsa.h>
#include <libospf/packet.h>

#include "internal.h"
#include "test_main.h"

#include <string.h>

static void init_meta(libospf_rx_meta_t *meta)
{
    memset(meta, 0, sizeof(*meta));
    meta->src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta->src.bytes.ipv4[0] = 192;
    meta->src.bytes.ipv4[1] = 0;
    meta->src.bytes.ipv4[2] = 2;
    meta->src.bytes.ipv4[3] = 1;
    meta->ttl = 1;
}

static void init_meta_v3(libospf_rx_meta_t *meta)
{
    memset(meta, 0, sizeof(*meta));
    meta->src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    meta->src.bytes.ipv6[0] = 0xfe;
    meta->src.bytes.ipv6[1] = 0x80;
    meta->src.bytes.ipv6[15] = 1;
    meta->dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
    meta->dst.bytes.ipv6[0] = 0xff;
    meta->dst.bytes.ipv6[1] = 0x02;
    meta->dst.bytes.ipv6[15] = 5;
    meta->ttl = 1;
}

static void set_link_local_tx_src(libospf_addr_t *addr, uint8_t suffix)
{
    memset(addr, 0, sizeof(*addr));
    addr->family = LIBOSPF_ADDR_FAMILY_IPV6;
    addr->bytes.ipv6[0] = 0xfe;
    addr->bytes.ipv6[1] = 0x80;
    addr->bytes.ipv6[15] = suffix;
}

static void build_router_lsa_with_id(libospf_lsa_t *lsa, uint32_t id)
{
    static uint8_t body[] = {0, 0, 0, 0};
    uint16_t checksum = 0;

    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 1;
    lsa->options = 0x02u;
    lsa->id = id;
    lsa->adv_router = 0x01010101u;
    lsa->sequence = 0x80000001u;
    lsa->length = 24;
    lsa->body = body;
    lsa->body_len = sizeof(body);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void build_router_lsa(libospf_lsa_t *lsa)
{
    build_router_lsa_with_id(lsa, 0x01010101u);
}

static void build_external_lsa(libospf_lsa_t *lsa, uint8_t *body,
                               size_t body_len)
{
    uint16_t checksum = 0;

    TEST_ASSERT(body_len >= 16u);
    libospf_lsa_init(lsa);
    memset(body, 0, body_len);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa->raw_type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa->scope = LIBOSPF_LSA_SCOPE_AS;
    lsa->age = 1;
    lsa->options = 0x02u;
    lsa->id = 0xcb007100u;
    lsa->adv_router = 0x01010101u;
    lsa->sequence = 0x80000001u;
    lsa->length = 36u;
    lsa->body = body;
    lsa->body_len = 16u;
    ospf_put_u32(body, 0xffffff00u);
    body[4] = 0;
    body[7] = 20u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void build_default_summary_lsa(libospf_lsa_t *lsa, uint8_t *body,
                                      size_t body_len)
{
    uint16_t checksum = 0;

    TEST_ASSERT(body_len >= 8u);
    libospf_lsa_init(lsa);
    memset(body, 0, body_len);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_SUMMARY;
    lsa->raw_type = LIBOSPF_LSA_SUMMARY;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 1;
    lsa->options = 0x02u;
    lsa->id = 0;
    lsa->adv_router = 0x01010101u;
    lsa->sequence = 0x80000001u;
    lsa->length = 28u;
    lsa->body = body;
    lsa->body_len = 8u;
    body[7] = 1u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void set_lsa_adv_router(libospf_lsa_t *lsa, uint32_t adv_router)
{
    uint16_t checksum = 0;

    lsa->adv_router = adv_router;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void set_lsa_sequence(libospf_lsa_t *lsa, uint32_t sequence)
{
    uint16_t checksum = 0;

    lsa->sequence = sequence;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void build_v3_router_lsa(libospf_lsa_t *lsa)
{
    uint16_t checksum = 0;
    uint8_t *body;

    libospf_lsa_init(lsa);
    body = libospf_calloc(1u, 4u);
    TEST_ASSERT(body != NULL);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->raw_type = 0x2001u;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 1;
    lsa->id = 0;
    lsa->adv_router = 0x01010101u;
    lsa->sequence = 0x80000001u;
    lsa->length = 24;
    lsa->body = body;
    lsa->body_len = 4u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void build_v3_external_lsa(libospf_lsa_t *lsa)
{
    uint16_t checksum = 0;
    uint8_t *body;

    libospf_lsa_init(lsa);
    body = libospf_calloc(1u, 8u);
    TEST_ASSERT(body != NULL);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa->raw_type = 0x4005u;
    lsa->scope = LIBOSPF_LSA_SCOPE_AS;
    lsa->age = 1;
    lsa->id = 0xcb007100u;
    lsa->adv_router = 0x01010101u;
    lsa->sequence = 0x80000001u;
    lsa->length = 28;
    lsa->body = body;
    lsa->body_len = 8u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void build_ls_update(uint8_t *buf, size_t buf_len, size_t *written,
                            const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    uint8_t raw_body[4u + 24u];
    size_t lsa_len = 0;

    memset(raw_body, 0, sizeof(raw_body));
    raw_body[3] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(lsa, raw_body + 4,
                                         sizeof(raw_body) - 4u, &lsa_len));
    TEST_ASSERT_EQ_SIZE(24, lsa_len);

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void build_empty_ls_update(uint8_t *buf, size_t buf_len, size_t *written)
{
    libospf_packet_t pkt;
    uint8_t raw_body[4u] = {0};

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void build_ls_update_from_router(uint8_t *buf, size_t buf_len,
                                        size_t *written,
                                        const libospf_lsa_t *lsa,
                                        uint32_t router_id)
{
    libospf_packet_t pkt;
    uint8_t raw_body[4u + 24u];
    size_t lsa_len = 0;

    memset(raw_body, 0, sizeof(raw_body));
    raw_body[3] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(lsa, raw_body + 4,
                                         sizeof(raw_body) - 4u, &lsa_len));
    TEST_ASSERT_EQ_SIZE(24, lsa_len);

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = router_id;
    pkt.header.area_id = 0;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void build_ls_update_pair(uint8_t *buf, size_t buf_len, size_t *written,
                                 const libospf_lsa_t *first,
                                 const libospf_lsa_t *second)
{
    libospf_packet_t pkt;
    uint8_t raw_body[4u + 24u + 24u];
    size_t lsa_len = 0;
    size_t offset = 4u;

    memset(raw_body, 0, sizeof(raw_body));
    raw_body[3] = 2;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(first, raw_body + offset,
                                         sizeof(raw_body) - offset,
                                         &lsa_len));
    TEST_ASSERT_EQ_SIZE(24, lsa_len);
    offset += lsa_len;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(second, raw_body + offset,
                                         sizeof(raw_body) - offset,
                                         &lsa_len));
    TEST_ASSERT_EQ_SIZE(24, lsa_len);

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void build_ls_update_variable(uint8_t *buf, size_t buf_len,
                                     size_t *written,
                                     const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    uint8_t raw_body[4u + 36u];
    size_t lsa_len = 0;

    memset(raw_body, 0, sizeof(raw_body));
    raw_body[3] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(lsa, raw_body + 4,
                                         sizeof(raw_body) - 4u, &lsa_len));
    TEST_ASSERT_EQ_SIZE(lsa->length, lsa_len);

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = 4u + lsa_len;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void build_ls_request(uint8_t *buf, size_t buf_len, size_t *written,
                             uint32_t type, uint32_t id,
                             uint32_t adv_router)
{
    libospf_packet_t pkt;
    libospf_ls_request_entry_t request;

    memset(&request, 0, sizeof(request));
    request.type = type;
    request.id = id;
    request.adv_router = adv_router;

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_REQ;
    pkt.raw_type = LIBOSPF_PACKET_LS_REQ;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.body.ls_req.request_count = 1;
    pkt.body.ls_req.requests = &request;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.body.ls_req.request_count = 0;
    pkt.body.ls_req.requests = NULL;
    libospf_packet_destroy(&pkt);
}

static void build_ls_ack(uint8_t *buf, size_t buf_len, size_t *written,
                         const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    libospf_lsa_t header;

    libospf_lsa_init(&header);
    header = *lsa;
    header.body = NULL;
    header.body_len = 0;

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_ACK;
    pkt.raw_type = LIBOSPF_PACKET_LS_ACK;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.body.ls_ack.lsa_count = 1;
    pkt.body.ls_ack.headers = &header;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.body.ls_ack.lsa_count = 0;
    pkt.body.ls_ack.headers = NULL;
    libospf_packet_destroy(&pkt);
}

static void build_db_desc(uint8_t *buf, size_t buf_len, size_t *written,
                          uint32_t router_id, uint16_t mtu, uint8_t flags,
                          uint32_t sequence)
{
    libospf_packet_t pkt;

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_type = LIBOSPF_PACKET_DB_DESC;
    pkt.header.router_id = router_id;
    pkt.header.area_id = 0;
    pkt.body.db_desc.interface_mtu = mtu;
    pkt.body.db_desc.options = 0x02u;
    pkt.body.db_desc.flags = flags;
    pkt.body.db_desc.sequence = sequence;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    libospf_packet_destroy(&pkt);
}

static void build_db_desc_with_lsa_header(uint8_t *buf, size_t buf_len,
                                          size_t *written, uint32_t router_id,
                                          uint16_t mtu, uint8_t flags,
                                          uint32_t sequence,
                                          const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    uint8_t header[20];

    memset(header, 0, sizeof(header));
    header[0] = (uint8_t)(lsa->age >> 8);
    header[1] = (uint8_t)lsa->age;
    header[2] = lsa->options;
    header[3] = (uint8_t)(lsa->raw_type != 0 ? lsa->raw_type : lsa->type);
    header[4] = (uint8_t)(lsa->id >> 24);
    header[5] = (uint8_t)(lsa->id >> 16);
    header[6] = (uint8_t)(lsa->id >> 8);
    header[7] = (uint8_t)lsa->id;
    header[8] = (uint8_t)(lsa->adv_router >> 24);
    header[9] = (uint8_t)(lsa->adv_router >> 16);
    header[10] = (uint8_t)(lsa->adv_router >> 8);
    header[11] = (uint8_t)lsa->adv_router;
    header[12] = (uint8_t)(lsa->sequence >> 24);
    header[13] = (uint8_t)(lsa->sequence >> 16);
    header[14] = (uint8_t)(lsa->sequence >> 8);
    header[15] = (uint8_t)lsa->sequence;
    header[16] = (uint8_t)(lsa->checksum >> 8);
    header[17] = (uint8_t)lsa->checksum;
    header[18] = (uint8_t)(lsa->length >> 8);
    header[19] = (uint8_t)lsa->length;

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_type = LIBOSPF_PACKET_DB_DESC;
    pkt.header.router_id = router_id;
    pkt.header.area_id = 0;
    pkt.body.db_desc.interface_mtu = mtu;
    pkt.body.db_desc.options = 0x02u;
    pkt.body.db_desc.flags = flags;
    pkt.body.db_desc.sequence = sequence;
    pkt.raw_body = header;
    pkt.raw_body_len = sizeof(header);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void write_lsa_header_fixture(uint8_t header[20],
                                     const libospf_lsa_t *lsa)
{
    memset(header, 0, 20u);
    header[0] = (uint8_t)(lsa->age >> 8);
    header[1] = (uint8_t)lsa->age;
    header[2] = lsa->options;
    header[3] = (uint8_t)(lsa->raw_type != 0 ? lsa->raw_type : lsa->type);
    header[4] = (uint8_t)(lsa->id >> 24);
    header[5] = (uint8_t)(lsa->id >> 16);
    header[6] = (uint8_t)(lsa->id >> 8);
    header[7] = (uint8_t)lsa->id;
    header[8] = (uint8_t)(lsa->adv_router >> 24);
    header[9] = (uint8_t)(lsa->adv_router >> 16);
    header[10] = (uint8_t)(lsa->adv_router >> 8);
    header[11] = (uint8_t)lsa->adv_router;
    header[12] = (uint8_t)(lsa->sequence >> 24);
    header[13] = (uint8_t)(lsa->sequence >> 16);
    header[14] = (uint8_t)(lsa->sequence >> 8);
    header[15] = (uint8_t)lsa->sequence;
    header[16] = (uint8_t)(lsa->checksum >> 8);
    header[17] = (uint8_t)lsa->checksum;
    header[18] = (uint8_t)(lsa->length >> 8);
    header[19] = (uint8_t)lsa->length;
}

static void build_db_desc_with_two_lsa_headers(
    uint8_t *buf, size_t buf_len, size_t *written, uint32_t router_id,
    uint16_t mtu, uint8_t flags, uint32_t sequence,
    const libospf_lsa_t *first, const libospf_lsa_t *second)
{
    libospf_packet_t pkt;
    uint8_t headers[40];

    write_lsa_header_fixture(headers, first);
    write_lsa_header_fixture(headers + 20u, second);

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_type = LIBOSPF_PACKET_DB_DESC;
    pkt.header.router_id = router_id;
    pkt.header.area_id = 0;
    pkt.body.db_desc.interface_mtu = mtu;
    pkt.body.db_desc.options = 0x02u;
    pkt.body.db_desc.flags = flags;
    pkt.body.db_desc.sequence = sequence;
    pkt.raw_body = headers;
    pkt.raw_body_len = sizeof(headers);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void build_v3_ls_update(uint8_t *buf, size_t buf_len, size_t *written,
                               const libospf_rx_meta_t *meta,
                               const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    libospf_packet_io_context_t ctx;
    uint8_t raw_body[256];
    size_t lsa_len = 0;

    memset(raw_body, 0, sizeof(raw_body));
    raw_body[3] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(lsa, raw_body + 4,
                                         sizeof(raw_body) - 4u, &lsa_len));
    TEST_ASSERT_EQ_SIZE(lsa->length, lsa_len);

    memset(&ctx, 0, sizeof(ctx));
    ctx.src = meta->src;
    ctx.dst = meta->dst;
    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = 4u + lsa_len;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, buf,
                                                         buf_len, written));

    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void build_v3_default_inter_area_prefix_lsa(libospf_lsa_t *lsa,
                                                   uint8_t *body,
                                                   size_t body_len, uint32_t id)
{
    uint16_t checksum = 0;

    TEST_ASSERT(body_len >= 8u);
    libospf_lsa_init(lsa);
    memset(body, 0, body_len);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = LIBOSPF_LSA_V3_INTER_AREA_PREFIX;
    lsa->raw_type = 0x2003u;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 1;
    lsa->id = id;
    lsa->adv_router = 0x01010101u;
    lsa->sequence = 0x80000001u;
    lsa->length = 28u;
    lsa->body = body;
    lsa->body_len = 8u;
    body[3] = 5u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void build_v3_db_desc(uint8_t *buf, size_t buf_len, size_t *written,
                             const libospf_rx_meta_t *meta,
                             uint32_t router_id, uint16_t mtu, uint8_t flags,
                             uint32_t sequence)
{
    libospf_packet_t pkt;
    libospf_packet_io_context_t ctx;

    memset(&ctx, 0, sizeof(ctx));
    ctx.src = meta->src;
    ctx.dst = meta->dst;
    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_type = LIBOSPF_PACKET_DB_DESC;
    pkt.header.router_id = router_id;
    pkt.header.area_id = 0;
    pkt.body.db_desc.interface_mtu = mtu;
    pkt.body.db_desc.options = 0x13u;
    pkt.body.db_desc.flags = flags;
    pkt.body.db_desc.sequence = sequence;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, buf,
                                                         buf_len, written));
    libospf_packet_destroy(&pkt);
}

static void build_v3_ls_request_for_area(uint8_t *buf, size_t buf_len,
                                         size_t *written,
                                         const libospf_rx_meta_t *meta,
                                         uint32_t area_id, uint32_t type,
                                         uint32_t id, uint32_t adv_router)
{
    libospf_packet_t pkt;
    libospf_packet_io_context_t ctx;
    libospf_ls_request_entry_t request;

    memset(&request, 0, sizeof(request));
    request.type = type;
    request.id = id;
    request.adv_router = adv_router;

    memset(&ctx, 0, sizeof(ctx));
    ctx.src = meta->src;
    ctx.dst = meta->dst;
    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_REQ;
    pkt.raw_type = LIBOSPF_PACKET_LS_REQ;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = area_id;
    pkt.body.ls_req.request_count = 1;
    pkt.body.ls_req.requests = &request;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, buf,
                                                         buf_len, written));

    pkt.body.ls_req.request_count = 0;
    pkt.body.ls_req.requests = NULL;
    libospf_packet_destroy(&pkt);
}

static void build_v3_ls_request(uint8_t *buf, size_t buf_len, size_t *written,
                                const libospf_rx_meta_t *meta, uint32_t type,
                                uint32_t id, uint32_t adv_router)
{
    build_v3_ls_request_for_area(buf, buf_len, written, meta, 0u, type, id,
                                 adv_router);
}

static void advance_test_neighbor_full(libospf_engine_t *engine,
                                       libospf_if_id_t if_id)
{
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
}

static void advance_test_neighbor(libospf_engine_t *engine,
                                  libospf_if_id_t if_id, uint32_t router_id,
                                  libospf_neighbor_state_t state)
{
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(engine, if_id,
                                                            router_id, state));
}

static libospf_interface_config_t make_v2_p2p_ifcfg(void)
{
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    return if_cfg;
}

static libospf_interface_config_t make_v2_broadcast_ifcfg(uint32_t ipv4_addr,
                                                          uint8_t priority)
{
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = ipv4_addr;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.mtu = 1500;
    if_cfg.priority = priority;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    return if_cfg;
}

static libospf_interface_config_t make_v2_nbma_ifcfg(uint32_t ipv4_addr,
                                                      uint8_t priority)
{
    libospf_interface_config_t if_cfg =
        make_v2_broadcast_ifcfg(ipv4_addr, priority);

    if_cfg.type = LIBOSPF_IF_NBMA;
    return if_cfg;
}

static libospf_rx_meta_t make_v2_meta(uint32_t src, uint32_t dst)
{
    libospf_rx_meta_t meta;

    memset(&meta, 0, sizeof(meta));
    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.src.bytes.ipv4[0] = (uint8_t)(src >> 24);
    meta.src.bytes.ipv4[1] = (uint8_t)(src >> 16);
    meta.src.bytes.ipv4[2] = (uint8_t)(src >> 8);
    meta.src.bytes.ipv4[3] = (uint8_t)src;
    meta.dst.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.dst.bytes.ipv4[0] = (uint8_t)(dst >> 24);
    meta.dst.bytes.ipv4[1] = (uint8_t)(dst >> 16);
    meta.dst.bytes.ipv4[2] = (uint8_t)(dst >> 8);
    meta.dst.bytes.ipv4[3] = (uint8_t)dst;
    meta.ttl = 1;
    return meta;
}

static libospf_neighbor_state_t current_sync_neighbor_state(
    const libospf_engine_t *engine, libospf_if_id_t if_id, uint32_t router_id)
{
    const ospf_engine_impl_t *impl =
        (const ospf_engine_impl_t *)engine->impl;
    size_t i;

    for (i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id == if_id && neighbor->router_id == router_id)
            return neighbor->state;
    }

    return LIBOSPF_NEIGHBOR_DOWN;
}

static void test_ospfv3_interface_rejects_unusable_tx_src(void)
{
    static const uint8_t multicast[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0,
                                          0,    0,    0, 0, 0, 0, 0, 1};
    static const uint8_t global[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                       0,    0,    0,    0,    0, 0, 0, 1};
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_DUAL,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    if_cfg.tx_src.bytes.ipv4[0] = 192;
    if_cfg.tx_src.bytes.ipv4[1] = 0;
    if_cfg.tx_src.bytes.ipv4[2] = 2;
    if_cfg.tx_src.bytes.ipv4[3] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    memset(&if_cfg.tx_src, 0, sizeof(if_cfg.tx_src));
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(if_cfg.tx_src.bytes.ipv6, multicast, sizeof(multicast));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    memset(&if_cfg.tx_src, 0, sizeof(if_cfg.tx_src));
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(if_cfg.tx_src.bytes.ipv6, global, sizeof(global));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    set_link_local_tx_src(&if_cfg.tx_src, 1);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_interface_allows_non_ipv6_tx_src(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_DUAL,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t if_cfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;

    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    if_cfg.tx_src.bytes.ipv4[0] = 192;
    if_cfg.tx_src.bytes.ipv4[1] = 0;
    if_cfg.tx_src.bytes.ipv4[2] = 2;
    if_cfg.tx_src.bytes.ipv4[3] = 1;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    libospf_engine_destroy(&engine);
}

static void build_v2_hello(uint8_t *buf, size_t buf_len, size_t *written,
                           uint32_t router_id, uint32_t neighbor_id)
{
    libospf_packet_t pkt;
    uint32_t neighbors[1];

    neighbors[0] = neighbor_id;
    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = router_id;
    pkt.header.area_id = 0;
    pkt.body.hello.hello_interval = 10;
    pkt.body.hello.dead_interval = 40;
    pkt.body.hello.options = 0x02u;
    pkt.body.hello.neighbor_count = 1;
    pkt.body.hello.neighbors = neighbors;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    pkt.body.hello.neighbor_count = 0;
    pkt.body.hello.neighbors = NULL;
    libospf_packet_destroy(&pkt);
}

static void build_v2_broadcast_hello(uint8_t *buf, size_t buf_len,
                                     size_t *written, uint32_t router_id,
                                     uint32_t neighbor_id, uint8_t priority,
                                     uint32_t dr, uint32_t bdr)
{
    libospf_packet_t pkt;
    uint32_t neighbors[1];

    neighbors[0] = neighbor_id;
    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = router_id;
    pkt.header.area_id = 0;
    pkt.body.hello.network_mask = 0xffffff00u;
    pkt.body.hello.hello_interval = 10;
    pkt.body.hello.dead_interval = 40;
    pkt.body.hello.options = 0x02u;
    pkt.body.hello.priority = priority;
    pkt.body.hello.designated_router = dr;
    pkt.body.hello.backup_designated_router = bdr;
    pkt.body.hello.neighbor_count = 1;
    pkt.body.hello.neighbors = neighbors;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    pkt.body.hello.neighbor_count = 0;
    pkt.body.hello.neighbors = NULL;
    libospf_packet_destroy(&pkt);
}

static void drain_events(libospf_engine_t *engine)
{
    libospf_event_t event;

    libospf_event_init(&event);
    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);
}

static size_t drain_initial_db_descs(libospf_engine_t *engine)
{
    libospf_outgoing_t out;
    size_t count = 0;

    while (libospf_engine_pop_outgoing(engine, &out) == LIBOSPF_OK) {
        libospf_packet_t pkt;
        size_t consumed = 0;
        libospf_err_t rc;

        libospf_packet_init(&pkt);
        rc = libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data, out.len,
                                  &consumed);
        if (rc != LIBOSPF_OK) {
            libospf_packet_destroy(&pkt);
            libospf_outgoing_destroy(&out);
            return SIZE_MAX;
        }
        if (pkt.type == LIBOSPF_PACKET_DB_DESC &&
            (pkt.body.db_desc.flags & 0x07u) == 0x07u)
            count++;
        libospf_packet_destroy(&pkt);
        libospf_outgoing_destroy(&out);
    }

    return count;
}

static void test_engine_exports_lsdb_snapshot(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_lsdb_snapshot_t snapshot = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_lsdb_snapshot(&engine, &snapshot));
    TEST_ASSERT_EQ_SIZE(0, snapshot.count);

    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_engine_destroy(&engine);
}

static void test_engine_lsdb_snapshot_rejects_null_inputs(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_lsdb_snapshot_t snapshot = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_lsdb_snapshot(NULL, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_lsdb_snapshot(&engine, NULL));

    libospf_engine_destroy(&engine);
}

static void test_engine_keeps_same_router_lsa_key_in_different_areas(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t if0 = {0};
    libospf_interface_config_t if1 = {0};
    libospf_if_id_t if_id0;
    libospf_if_id_t if_id1;
    libospf_lsa_t lsa0;
    libospf_lsa_t lsa1;
    libospf_lsdb_filter_t filter;
    libospf_lsdb_snapshot_t snapshot;
    const uint8_t body0[] = {0x00};
    const uint8_t body1[] = {0x01};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0, LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1, LIBOSPF_AREA_NORMAL));

    if0.version = LIBOSPF_VERSION_2;
    if0.type = LIBOSPF_IF_POINT_TO_POINT;
    if0.area_id = 0;
    if0.hello_interval_ms = 1000;
    if0.dead_interval_ms = 4000;
    if0.rxmt_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if0, &if_id0));

    if1 = if0;
    if1.area_id = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if1, &if_id1));

    libospf_lsa_init(&lsa0);
    lsa0.version = LIBOSPF_VERSION_2;
    lsa0.type = LIBOSPF_LSA_ROUTER;
    lsa0.raw_type = LIBOSPF_LSA_ROUTER;
    lsa0.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa0.id = 0x02020202u;
    lsa0.adv_router = 0x02020202u;
    lsa0.sequence = 0x80000001u;
    lsa0.checksum = 0x1111;
    lsa0.length = 21;
    lsa0.body = (uint8_t *)body0;
    lsa0.body_len = sizeof(body0);

    lsa1 = lsa0;
    lsa1.checksum = 0x2222;
    lsa1.body = (uint8_t *)body1;
    lsa1.body_len = sizeof(body1);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_install_lsa(&engine, if_id0,
                                                       &lsa0));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_install_lsa(&engine, if_id1,
                                                       &lsa1));

    memset(&filter, 0, sizeof(filter));
    filter.match_scope = 1;
    filter.scope = LIBOSPF_LSA_SCOPE_AREA;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_lsdb_snapshot_filtered(&engine, &filter,
                                                             &snapshot));
    TEST_ASSERT_EQ_SIZE(2, snapshot.count);

    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_engine_destroy(&engine);
}

static libospf_neighbor_state_t drain_neighbor_state(
    libospf_engine_t *engine, libospf_if_id_t if_id, uint32_t router_id,
    libospf_neighbor_state_t fallback)
{
    libospf_event_t event;
    libospf_neighbor_state_t state = fallback;

    libospf_event_init(&event);
    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == router_id)
            state = event.data.neighbor_state.new_state;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);
    return state;
}

static void test_broadcast_dr_starts_adjacency_with_all_eligible_neighbors(
    void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x04040404u};
    libospf_interface_config_t ifcfg =
        make_v2_broadcast_ifcfg(0xc0000204u, 100);
    libospf_if_id_t if_id = 0;
    uint8_t first_hello[128];
    uint8_t second_hello[128];
    size_t first_len = 0;
    size_t second_len = 0;
    libospf_rx_meta_t first_meta =
        make_v2_meta(0xc0000202u, 0xe0000005u);
    libospf_rx_meta_t second_meta =
        make_v2_meta(0xc0000203u, 0xe0000005u);

    build_v2_broadcast_hello(first_hello, sizeof(first_hello), &first_len,
                             0x02020202u, cfg.router_id, 1, 0, 0);
    build_v2_broadcast_hello(second_hello, sizeof(second_hello), &second_len,
                             0x03030303u, cfg.router_id, 1, 0, 0);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 10000));
    (void)drain_initial_db_descs(&engine);
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id,
                                                   &first_meta, first_hello,
                                                   first_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id,
                                                   &second_meta, second_hello,
                                                   second_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_TWO_WAY,
                       current_sync_neighbor_state(&engine, if_id,
                                                   0x02020202u));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_TWO_WAY,
                       current_sync_neighbor_state(&engine, if_id,
                                                   0x03030303u));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART,
                       current_sync_neighbor_state(&engine, if_id,
                                                   0x02020202u));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART,
                       current_sync_neighbor_state(&engine, if_id,
                                                   0x03030303u));
    TEST_ASSERT_EQ_SIZE(2, drain_initial_db_descs(&engine));

    libospf_engine_destroy(&engine);
}

static void test_nbma_backup_seen_hello_recalculates_dr_adjacency(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x01010101u};
    libospf_interface_config_t ifcfg =
        make_v2_nbma_ifcfg(0xc0000201u, 1);
    libospf_if_id_t if_id = 0;
    uint8_t bdr_hello[128];
    size_t bdr_len = 0;
    libospf_rx_meta_t bdr_meta = make_v2_meta(0xc0000204u, 0xe0000005u);

    build_v2_broadcast_hello(bdr_hello, sizeof(bdr_hello), &bdr_len,
                             0x04040404u, cfg.router_id, 90, 0, 0x04040404u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &bdr_meta,
                                                   bdr_hello, bdr_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART,
                       current_sync_neighbor_state(&engine, if_id,
                                                   0x04040404u));
    TEST_ASSERT_EQ_SIZE(1, drain_initial_db_descs(&engine));

    libospf_engine_destroy(&engine);
}

static void test_broadcast_drother_starts_only_with_dr_and_bdr(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x01010101u};
    libospf_interface_config_t ifcfg =
        make_v2_broadcast_ifcfg(0xc0000201u, 0);
    libospf_if_id_t if_id = 0;
    uint8_t dr_hello[128];
    uint8_t bdr_hello[128];
    uint8_t drother_hello[128];
    size_t dr_len = 0;
    size_t bdr_len = 0;
    size_t drother_len = 0;
    libospf_rx_meta_t dr_meta = make_v2_meta(0xc0000205u, 0xe0000005u);
    libospf_rx_meta_t bdr_meta = make_v2_meta(0xc0000204u, 0xe0000005u);
    libospf_rx_meta_t drother_meta =
        make_v2_meta(0xc0000202u, 0xe0000005u);

    build_v2_broadcast_hello(dr_hello, sizeof(dr_hello), &dr_len,
                             0x05050505u, cfg.router_id, 100, 0x05050505u,
                             0);
    build_v2_broadcast_hello(bdr_hello, sizeof(bdr_hello), &bdr_len,
                             0x04040404u, cfg.router_id, 90, 0, 0x04040404u);
    build_v2_broadcast_hello(drother_hello, sizeof(drother_hello),
                             &drother_len, 0x02020202u, cfg.router_id, 1, 0,
                             0);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &dr_meta,
                                                   dr_hello, dr_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &bdr_meta,
                                                   bdr_hello, bdr_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART,
                       current_sync_neighbor_state(&engine, if_id,
                                                   0x05050505u));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART,
                       current_sync_neighbor_state(&engine, if_id,
                                                   0x04040404u));
    TEST_ASSERT_EQ_SIZE(2, drain_initial_db_descs(&engine));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &drother_meta, drother_hello,
                           drother_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_TWO_WAY,
                       current_sync_neighbor_state(&engine, if_id,
                                                   0x02020202u));
    TEST_ASSERT_EQ_SIZE(0, drain_initial_db_descs(&engine));

    libospf_engine_destroy(&engine);
}

static void test_broadcast_neighbor_demotes_when_adjacency_no_longer_eligible(
    void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x01010101u};
    libospf_interface_config_t ifcfg =
        make_v2_broadcast_ifcfg(0xc0000201u, 0);
    libospf_if_id_t if_id = 0;
    uint8_t drother_hello[128];
    uint8_t no_longer_dr_hello[128];
    size_t drother_len = 0;
    size_t no_longer_dr_len = 0;
    libospf_rx_meta_t drother_meta =
        make_v2_meta(0xc0000202u, 0xe0000005u);

    build_v2_broadcast_hello(drother_hello, sizeof(drother_hello),
                             &drother_len, 0x02020202u, cfg.router_id, 1,
                             0x02020202u, 0);
    build_v2_broadcast_hello(no_longer_dr_hello, sizeof(no_longer_dr_hello),
                             &no_longer_dr_len, 0x02020202u, cfg.router_id, 1,
                             0, 0);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    drain_events(&engine);
    (void)drain_initial_db_descs(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &drother_meta, drother_hello,
                           drother_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART,
                       current_sync_neighbor_state(&engine, if_id,
                                                   0x02020202u));
    TEST_ASSERT_EQ_SIZE(1, drain_initial_db_descs(&engine));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &drother_meta, no_longer_dr_hello,
                           no_longer_dr_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_TWO_WAY,
                       current_sync_neighbor_state(&engine, if_id,
                                                   0x02020202u));

    libospf_engine_destroy(&engine);
}

static void test_p2p_two_way_queues_initial_db_desc(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    uint8_t hello_buf[128];
    size_t hello_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    size_t consumed = 0;

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x01010101u,
                   0x02020202u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, pkt.type);
    TEST_ASSERT((pkt.body.db_desc.flags & 0x07u) == 0x07u);
    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_dbdesc_initial_contains_local_lsa_headers(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    libospf_lsa_t lsa;
    uint8_t hello_buf[128];
    size_t hello_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    size_t consumed = 0;

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x01010101u,
                   0x02020202u);
    build_router_lsa(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_install_lsa(&engine, if_id, &lsa));
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, pkt.type);
    TEST_ASSERT((pkt.body.db_desc.flags & 0x07u) == 0x07u);
    TEST_ASSERT_EQ_SIZE(20u, pkt.raw_body_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, pkt.raw_body[3]);
    TEST_ASSERT_EQ_INT(0x01010101u, ospf_get_u32(pkt.raw_body + 4));
    TEST_ASSERT_EQ_INT(0x01010101u, ospf_get_u32(pkt.raw_body + 8));

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_p2p_repeated_two_way_hello_does_not_queue_second_initial_db_desc(
    void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    uint8_t hello_buf[128];
    size_t hello_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x01010101u,
                   0x02020202u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_p2p_db_desc_local_slave_empty_exchange_reaches_full(
    void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    uint8_t hello_buf[128];
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t hello_len = 0;
    size_t db_desc_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;
    libospf_neighbor_state_t state = LIBOSPF_NEIGHBOR_DOWN;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x03030303u,
                   cfg.router_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXCHANGE, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, 0x12345679u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_FULL, state);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_p2p_db_desc_local_slave_rejects_initial_dd_without_master_bit(
    void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    uint8_t hello_buf[128];
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t hello_len = 0;
    size_t db_desc_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;
    libospf_neighbor_state_t state = LIBOSPF_NEIGHBOR_DOWN;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x03030303u,
                   cfg.router_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x01u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_p2p_db_desc_local_slave_rejects_init_bit_in_exchange(
    void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    uint8_t hello_buf[128];
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t hello_len = 0;
    size_t db_desc_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;
    libospf_neighbor_state_t state = LIBOSPF_NEIGHBOR_DOWN;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x03030303u,
                   cfg.router_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXCHANGE, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x05u, 0x12345679u);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_p2p_db_desc_local_slave_sequence_jump_restarts_exchange(
    void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    uint8_t hello_buf[128];
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t hello_len = 0;
    size_t db_desc_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;
    libospf_neighbor_state_t state = LIBOSPF_NEIGHBOR_DOWN;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x03030303u,
                   cfg.router_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXCHANGE, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, 0x1234567au);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_p2p_db_desc_local_master_empty_exchange_reaches_full(
    void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x04040404u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    uint8_t hello_buf[128];
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t hello_len = 0;
    size_t db_desc_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    uint32_t sequence = 0;
    libospf_neighbor_state_t state = LIBOSPF_NEIGHBOR_DOWN;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x03030303u,
                   cfg.router_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    TEST_ASSERT_EQ_INT(0x07u, packet.body.db_desc.flags & 0x07u);
    sequence = packet.body.db_desc.sequence;
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, sequence);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXCHANGE, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    TEST_ASSERT_EQ_INT(0, packet.body.db_desc.flags);
    TEST_ASSERT_EQ_INT(sequence + 1u, packet.body.db_desc.sequence);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, sequence + 1u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_FULL, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_p2p_db_desc_local_master_rejects_slave_init_bit_in_exchange(
    void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x04040404u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    uint8_t hello_buf[128];
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t hello_len = 0;
    size_t db_desc_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    uint32_t sequence = 0;
    libospf_neighbor_state_t state = LIBOSPF_NEIGHBOR_DOWN;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x03030303u,
                   cfg.router_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    sequence = packet.body.db_desc.sequence;
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, sequence);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXCHANGE, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x04u, sequence + 1u);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXCHANGE, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_p2p_db_desc_local_master_rejects_wrong_slave_sequence(
    void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x04040404u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    uint8_t hello_buf[128];
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t hello_len = 0;
    size_t db_desc_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    uint32_t sequence = 0;
    libospf_neighbor_state_t state = LIBOSPF_NEIGHBOR_DOWN;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x03030303u,
                   cfg.router_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    sequence = packet.body.db_desc.sequence;
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, sequence + 1u);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_p2p_db_desc_local_master_non_empty_drives_next_dd(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x04040404u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    uint8_t hello_buf[128];
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u + 20u];
    size_t hello_len = 0;
    size_t db_desc_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;
    libospf_packet_t packet;
    libospf_lsa_t lsa;
    size_t consumed = 0;
    uint32_t sequence = 0;
    libospf_neighbor_state_t state = LIBOSPF_NEIGHBOR_DOWN;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x03030303u,
                   cfg.router_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    sequence = packet.body.db_desc.sequence;
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, sequence);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXCHANGE, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    TEST_ASSERT_EQ_INT(sequence + 1u, packet.body.db_desc.sequence);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    build_router_lsa(&lsa);
    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len,
                                  0x03030303u, 1500, 0x00u, sequence + 1u,
                                  &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_LOADING, state);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_REQ, packet.type);
    TEST_ASSERT_EQ_SIZE(1, packet.body.ls_req.request_count);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    TEST_ASSERT_EQ_INT(0, packet.body.db_desc.flags);
    TEST_ASSERT_EQ_INT(sequence + 2u, packet.body.db_desc.sequence);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void
test_ospfv2_p2p_db_desc_local_master_ignores_duplicate_non_empty_slave_dd(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x04040404u};
    libospf_interface_config_t ifcfg = make_v2_p2p_ifcfg();
    libospf_if_id_t if_id = 0;
    uint8_t hello_buf[128];
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u + 20u];
    size_t hello_len = 0;
    size_t db_desc_len = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_outgoing_t out;
    libospf_packet_t packet;
    libospf_lsa_t lsa;
    size_t consumed = 0;
    uint32_t sequence = 0;
    libospf_neighbor_state_t state = LIBOSPF_NEIGHBOR_DOWN;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    drain_events(&engine);

    build_v2_hello(hello_buf, sizeof(hello_buf), &hello_len, 0x03030303u,
                   cfg.router_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello_buf, hello_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXSTART, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    sequence = packet.body.db_desc.sequence;
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, sequence);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXCHANGE, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_router_lsa(&lsa);
    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len,
                                  0x03030303u, 1500, 0x02u, sequence + 1u,
                                  &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXCHANGE, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    TEST_ASSERT_EQ_INT(sequence + 2u, packet.body.db_desc.sequence);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    state = drain_neighbor_state(&engine, if_id, 0x03030303u, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_EXCHANGE, state);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_update_installs_lsa_and_queues_ack(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t ack;
    size_t consumed = 0;
    int saw_installed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_router_lsa(&lsa);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_LSA_INSTALLED &&
            event.if_id == if_id &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_ROUTER &&
            event.data.lsa.lsa_id == lsa.id &&
            event.data.lsa.advertising_router == lsa.adv_router)
            saw_installed = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_installed);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    TEST_ASSERT(out.data != NULL);
    TEST_ASSERT(out.len >= LIBOSPF_OSPFV2_HEADER_LEN + 20u);

    libospf_packet_init(&ack);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&ack, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_ACK, ack.type);
    TEST_ASSERT_EQ_SIZE(1, ack.body.ls_ack.lsa_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, ack.body.ls_ack.headers[0].type);
    TEST_ASSERT_EQ_INT(lsa.id, ack.body.ls_ack.headers[0].id);
    TEST_ASSERT_EQ_INT(lsa.adv_router, ack.body.ls_ack.headers[0].adv_router);
    TEST_ASSERT_EQ_INT(lsa.sequence, ack.body.ls_ack.headers[0].sequence);
    TEST_ASSERT_EQ_INT(lsa.checksum, ack.body.ls_ack.headers[0].checksum);
    TEST_ASSERT_EQ_INT(lsa.length, ack.body.ls_ack.headers[0].length);

    libospf_packet_destroy(&ack);
    libospf_outgoing_destroy(&out);
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_empty_ls_update_does_not_queue_empty_ack(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u];
    size_t update_len = 0;
    libospf_event_t event;
    int saw_installed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_empty_ls_update(update, sizeof(update), &update_len);
    init_meta(&meta);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_LSA_INSTALLED)
            saw_installed = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);
    TEST_ASSERT(!saw_installed);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine,
                                                   &(libospf_outgoing_t){0}));
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_update_floods_new_lsa_to_other_area_interface(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t rx_if_id = 0;
    libospf_if_id_t flood_if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t first_out;
    libospf_outgoing_t second_out;
    libospf_outgoing_t extra_out;
    libospf_packet_t first_pkt;
    libospf_packet_t second_pkt;
    libospf_packet_t flood;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &rx_if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &flood_if_id));
    advance_test_neighbor(&engine, rx_if_id, 0x01010101u,
                          LIBOSPF_NEIGHBOR_FULL);
    advance_test_neighbor(&engine, flood_if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_FULL);

    build_router_lsa(&lsa);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, rx_if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &first_out));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &second_out));

    libospf_packet_init(&first_pkt);
    libospf_packet_init(&second_pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&first_pkt, LIBOSPF_VERSION_2,
                                            first_out.data, first_out.len,
                                            &consumed));
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&second_pkt, LIBOSPF_VERSION_2,
                                            second_out.data, second_out.len,
                                            &consumed));
    if (first_pkt.type == LIBOSPF_PACKET_LS_UPDATE) {
        flood = first_pkt;
        memset(&first_pkt, 0, sizeof(first_pkt));
        TEST_ASSERT_EQ_INT(flood_if_id, first_out.if_id);
        TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_ACK, second_pkt.type);
        TEST_ASSERT_EQ_INT(rx_if_id, second_out.if_id);
    } else {
        flood = second_pkt;
        memset(&second_pkt, 0, sizeof(second_pkt));
        TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_ACK, first_pkt.type);
        TEST_ASSERT_EQ_INT(rx_if_id, first_out.if_id);
        TEST_ASSERT_EQ_INT(flood_if_id, second_out.if_id);
    }

    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, flood.type);
    TEST_ASSERT_EQ_SIZE(1, flood.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(lsa.id, flood.body.ls_update.lsas[0].id);
    TEST_ASSERT_EQ_INT(lsa.adv_router, flood.body.ls_update.lsas[0].adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &extra_out));

    libospf_packet_destroy(&flood);
    libospf_packet_destroy(&first_pkt);
    libospf_packet_destroy(&second_pkt);
    libospf_outgoing_destroy(&first_out);
    libospf_outgoing_destroy(&second_out);
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv3_ls_update_floods_new_lsa_to_other_area_interface(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t rx_if_id = 0;
    libospf_if_id_t flood_if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 28u];
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t first_out;
    libospf_outgoing_t second_out;
    libospf_outgoing_t extra_out;
    libospf_outgoing_t flood_out;
    libospf_packet_t flood;
    libospf_packet_io_context_t ctx;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.tx_src.bytes.ipv6[0] = 0xfe;
    if_cfg.tx_src.bytes.ipv6[1] = 0x80;
    if_cfg.tx_src.bytes.ipv6[15] = 2;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &rx_if_id));
    if_cfg.tx_src.bytes.ipv6[15] = 3;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &flood_if_id));
    advance_test_neighbor(&engine, rx_if_id, 0x01010101u,
                          LIBOSPF_NEIGHBOR_FULL);
    advance_test_neighbor(&engine, flood_if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_FULL);

    init_meta_v3(&meta);
    build_v3_router_lsa(&lsa);
    build_v3_ls_update(update, sizeof(update), &update_len, &meta, &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, rx_if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &first_out));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &second_out));
    if (first_out.if_id == flood_if_id) {
        flood_out = first_out;
        memset(&first_out, 0, sizeof(first_out));
        TEST_ASSERT_EQ_INT(rx_if_id, second_out.if_id);
    } else {
        flood_out = second_out;
        memset(&second_out, 0, sizeof(second_out));
        TEST_ASSERT_EQ_INT(rx_if_id, first_out.if_id);
        TEST_ASSERT_EQ_INT(flood_if_id, flood_out.if_id);
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    ctx.src.bytes.ipv6[0] = 0xfe;
    ctx.src.bytes.ipv6[1] = 0x80;
    ctx.src.bytes.ipv6[15] = 3;
    ctx.dst = flood_out.dst;
    libospf_packet_init(&flood);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &flood, LIBOSPF_VERSION_3, &ctx, flood_out.data,
                           flood_out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(flood_out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, flood.type);
    TEST_ASSERT_EQ_SIZE(1, flood.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(lsa.raw_type, flood.body.ls_update.lsas[0].raw_type);
    TEST_ASSERT_EQ_INT(lsa.adv_router,
                       flood.body.ls_update.lsas[0].adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &extra_out));

    libospf_packet_destroy(&flood);
    libospf_outgoing_destroy(&flood_out);
    libospf_outgoing_destroy(&first_out);
    libospf_outgoing_destroy(&second_out);
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_broadcast_dr_floods_lsu_to_other_neighbor_on_same_interface(
    void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_outgoing_t out;
    size_t flood_count = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x01010101u,
                          LIBOSPF_NEIGHBOR_FULL);
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_FULL);

    build_router_lsa(&lsa);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK) {
        if (out.if_id == if_id && out.dst.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
            out.dst.bytes.ipv4[0] == 224 && out.dst.bytes.ipv4[3] == 5)
            flood_count++;
        libospf_outgoing_destroy(&out);
    }

    TEST_ASSERT(flood_count >= 1u);
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_broadcast_drother_does_not_reflood_lsu_from_dr(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    ospf_engine_impl_t *impl;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_outgoing_t out;
    size_t same_interface_flood_count = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    if_cfg = make_v2_broadcast_ifcfg(0xc0000202u, 1);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    impl = (ospf_engine_impl_t *)engine.impl;
    impl->interfaces[0].state = LIBOSPF_INTERFACE_DROTHER;
    impl->interfaces[0].designated_router = 0x01010101u;
    impl->interfaces[0].backup_designated_router = 0x03030303u;
    advance_test_neighbor(&engine, if_id, 0x01010101u,
                          LIBOSPF_NEIGHBOR_FULL);
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_FULL);

    build_router_lsa(&lsa);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK) {
        if (out.if_id == if_id && out.dst.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
            out.dst.bytes.ipv4[0] == 224 &&
            (out.dst.bytes.ipv4[3] == 5 || out.dst.bytes.ipv4[3] == 6))
            same_interface_flood_count++;
        libospf_outgoing_destroy(&out);
    }

    TEST_ASSERT_EQ_SIZE(0u, same_interface_flood_count);
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv3_ls_update_rejects_malformed_link_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    libospf_lsdb_snapshot_t snapshot;
    uint8_t body[24] = {0};
    uint8_t update[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 44u];
    size_t update_len = 0;
    uint16_t checksum = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    set_link_local_tx_src(&if_cfg.tx_src, 2);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    body[23] = 1u;
    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_V3_LINK;
    lsa.raw_type = 0x0008u;
    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    lsa.age = 1;
    lsa.id = if_cfg.interface_id;
    lsa.adv_router = 0x01010101u;
    lsa.sequence = 0x80000001u;
    lsa.length = 20u + sizeof(body);
    lsa.body = body;
    lsa.body_len = sizeof(body);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(&lsa, &checksum));
    lsa.checksum = checksum;

    init_meta_v3(&meta);
    build_v3_ls_update(update, sizeof(update), &update_len, &meta, &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_lsdb_snapshot(&engine, &snapshot));
    TEST_ASSERT_EQ_SIZE(0u, snapshot.count);
    libospf_lsdb_snapshot_destroy(&snapshot);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv3_as_external_ls_update_uses_as_scope(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t rx_if_id = 0;
    libospf_if_id_t request_if_id = 0;
    ospf_engine_impl_t *impl;
    const ospf_area_t *area0;
    const ospf_area_t *area1;
    const libospf_lsa_t *stored;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 28u];
    uint8_t request[LIBOSPF_OSPFV3_HEADER_LEN + 12u];
    size_t update_len = 0;
    size_t request_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t response;
    libospf_packet_io_context_t ctx;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    set_link_local_tx_src(&if_cfg.tx_src, 2);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &rx_if_id));
    if_cfg.area_id = 1;
    set_link_local_tx_src(&if_cfg.tx_src, 3);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &request_if_id));
    advance_test_neighbor_full(&engine, rx_if_id);
    advance_test_neighbor_full(&engine, request_if_id);

    init_meta_v3(&meta);
    build_v3_external_lsa(&lsa);
    build_v3_ls_update(update, sizeof(update), &update_len, &meta, &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, rx_if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);

    impl = (ospf_engine_impl_t *)engine.impl;
    area0 = ospf_area_find_const(impl, 0);
    area1 = ospf_area_find_const(impl, 1);
    TEST_ASSERT(area0 != NULL);
    TEST_ASSERT(area1 != NULL);
    stored = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                 LIBOSPF_LSA_AS_EXTERNAL, lsa.id,
                                 lsa.adv_router);
    TEST_ASSERT(stored != NULL);
    TEST_ASSERT_EQ_INT(lsa.raw_type, stored->raw_type);
    TEST_ASSERT(libospf_lsdb_lookup_raw_type(&area0->lsdb,
                                             LIBOSPF_LSA_SCOPE_AS,
                                             lsa.raw_type, lsa.id,
                                             lsa.adv_router) == NULL);
    TEST_ASSERT(libospf_lsdb_lookup_raw_type(&area1->lsdb,
                                             LIBOSPF_LSA_SCOPE_AS,
                                             lsa.raw_type, lsa.id,
                                             lsa.adv_router) == NULL);

    build_v3_ls_request_for_area(request, sizeof(request), &request_len, &meta,
                                 1u, lsa.raw_type, lsa.id, lsa.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, request_if_id,
                                                   &meta, request,
                                                   request_len));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(request_if_id, out.if_id);
    memset(&ctx, 0, sizeof(ctx));
    set_link_local_tx_src(&ctx.src, 3);
    ctx.dst = meta.src;
    libospf_packet_init(&response);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &response, LIBOSPF_VERSION_3, &ctx, out.data,
                           out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, response.type);
    TEST_ASSERT_EQ_SIZE(1, response.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(lsa.raw_type,
                       response.body.ls_update.lsas[0].raw_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS,
                       response.body.ls_update.lsas[0].scope);
    TEST_ASSERT_EQ_INT(lsa.id, response.body.ls_update.lsas[0].id);
    TEST_ASSERT_EQ_INT(lsa.adv_router,
                       response.body.ls_update.lsas[0].adv_router);

    libospf_packet_destroy(&response);
    libospf_outgoing_destroy(&out);
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_min_ls_arrival_suppresses_fast_replay(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const ospf_area_t *area;
    const libospf_lsa_t *stored;
    libospf_rx_meta_t meta;
    libospf_lsa_t existing;
    libospf_lsa_t received;
    libospf_lsa_t later;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_ignored = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);
    init_meta(&meta);

    build_router_lsa(&existing);
    set_lsa_sequence(&existing, 0x80000001u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_install_lsa(&engine, if_id,
                                                      &existing));

    build_router_lsa(&received);
    set_lsa_sequence(&received, 0x80000002u);
    build_ls_update(update, sizeof(update), &update_len, &received);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 10000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 10500));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_LSA_IGNORED && event.if_id == if_id &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_ROUTER &&
            event.data.lsa.lsa_id == received.id &&
            event.data.lsa.advertising_router == received.adv_router)
            saw_ignored = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_ignored);

    impl = (ospf_engine_impl_t *)engine.impl;
    area = ospf_area_find_const(impl, 0);
    TEST_ASSERT(area != NULL);
    stored = libospf_lsdb_lookup(&area->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                 LIBOSPF_LSA_ROUTER, received.id,
                                 received.adv_router);
    TEST_ASSERT(stored != NULL);
    TEST_ASSERT_EQ_INT(0x80000002u, stored->sequence);

    build_router_lsa(&later);
    set_lsa_sequence(&later, 0x80000003u);
    build_ls_update(update, sizeof(update), &update_len, &later);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 15000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    stored = libospf_lsdb_lookup(&area->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                 LIBOSPF_LSA_ROUTER, later.id,
                                 later.adv_router);
    TEST_ASSERT(stored != NULL);
    TEST_ASSERT_EQ_INT(0x80000003u, stored->sequence);

    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    existing.body = NULL;
    existing.body_len = 0;
    received.body = NULL;
    received.body_len = 0;
    later.body = NULL;
    later.body_len = 0;
    libospf_lsa_destroy(&existing);
    libospf_lsa_destroy(&received);
    libospf_lsa_destroy(&later);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_update_reports_min_ls_arrival_ignored_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t ack;
    size_t consumed = 0;
    int saw_ignored = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_router_lsa(&lsa);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_LSA_IGNORED &&
            event.if_id == if_id &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_ROUTER &&
            event.data.lsa.lsa_id == lsa.id &&
            event.data.lsa.advertising_router == lsa.adv_router)
            saw_ignored = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_ignored);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    libospf_packet_init(&ack);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&ack, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_ACK, ack.type);
    TEST_ASSERT_EQ_SIZE(1, ack.body.ls_ack.lsa_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, ack.body.ls_ack.headers[0].type);
    TEST_ASSERT_EQ_INT(lsa.id, ack.body.ls_ack.headers[0].id);
    TEST_ASSERT_EQ_INT(lsa.adv_router, ack.body.ls_ack.headers[0].adv_router);
    libospf_packet_destroy(&ack);
    libospf_outgoing_destroy(&out);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_stub_area_ignores_as_external_ls_update(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const libospf_lsa_t *stored;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t lsa_body[16];
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 36u];
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t ack;
    size_t consumed = 0;
    int saw_ignored = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_STUB));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_external_lsa(&lsa, lsa_body, sizeof(lsa_body));
    build_ls_update_variable(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_LSA_IGNORED &&
            event.if_id == if_id &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_AS_EXTERNAL &&
            event.data.lsa.lsa_id == lsa.id &&
            event.data.lsa.advertising_router == lsa.adv_router)
            saw_ignored = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_ignored);

    impl = (ospf_engine_impl_t *)engine.impl;
    stored = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                 LIBOSPF_LSA_AS_EXTERNAL, lsa.id,
                                 lsa.adv_router);
    TEST_ASSERT(stored == NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    libospf_packet_init(&ack);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&ack, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_ACK, ack.type);
    TEST_ASSERT_EQ_SIZE(1, ack.body.ls_ack.lsa_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL,
                       ack.body.ls_ack.headers[0].type);
    TEST_ASSERT_EQ_INT(lsa.id, ack.body.ls_ack.headers[0].id);
    TEST_ASSERT_EQ_INT(lsa.adv_router, ack.body.ls_ack.headers[0].adv_router);

    libospf_packet_destroy(&ack);
    libospf_outgoing_destroy(&out);
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_totally_stub_ls_request_serves_default_summary(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t lsa_body[8u];
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 28u];
    uint8_t request[LIBOSPF_OSPFV2_HEADER_LEN + 12u];
    size_t update_len = 0;
    size_t request_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    ospf_engine_impl_t *impl;
    size_t consumed = 0;
    int saw_rejected = 0;
    int saw_restart = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_TOTALLY_STUB));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_default_summary_lsa(&lsa, lsa_body, sizeof(lsa_body));
    build_ls_update_variable(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_request(request, sizeof(request), &request_len,
                     LIBOSPF_LSA_SUMMARY, 0u, 0x01010101u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED)
            saw_rejected = 1;
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXSTART)
            saw_restart = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(!saw_rejected);
    TEST_ASSERT(!saw_restart);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, packet.type);
    TEST_ASSERT_EQ_SIZE(1, packet.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SUMMARY, packet.body.ls_update.lsas[0].type);
    TEST_ASSERT_EQ_INT(0u, packet.body.ls_update.lsas[0].id);
    TEST_ASSERT_EQ_INT(0x01010101u, packet.body.ls_update.lsas[0].adv_router);
    impl = (ospf_engine_impl_t *)engine.impl;
    TEST_ASSERT(ospf_neighbor_has_retransmission(impl, if_id, 0x01010101u,
                                                 &packet.body.ls_update.lsas[0]));

    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_stub_area_ls_request_rejects_as_external_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t request[LIBOSPF_OSPFV2_HEADER_LEN + 12u];
    size_t request_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_rejected = 0;
    int saw_restart = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_STUB));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_ls_request(request, sizeof(request), &request_len,
                     LIBOSPF_LSA_AS_EXTERNAL, 0xcb007100u, 0x01010101u);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED &&
            event.if_id == if_id &&
            event.data.packet.packet_type == LIBOSPF_PACKET_LS_REQ)
            saw_rejected = 1;
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x01010101u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_FULL &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXSTART)
            saw_restart = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_rejected);
    TEST_ASSERT(saw_restart);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_update_rejects_without_partial_install_or_ack(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t first;
    libospf_lsa_t second;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u + 24u];
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_rejected = 0;
    int saw_installed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_router_lsa_with_id(&first, 0x01010101u);
    build_router_lsa_with_id(&second, 0x01010102u);
    second.checksum ^= 0x0001u;
    build_ls_update_pair(update, sizeof(update), &update_len, &first, &second);
    init_meta(&meta);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_CHECKSUM,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED)
            saw_rejected = 1;
        if (event.type == LIBOSPF_EVENT_LSA_INSTALLED)
            saw_installed = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_rejected);
    TEST_ASSERT(!saw_installed);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    first.body = NULL;
    first.body_len = 0;
    second.body = NULL;
    second.body_len = 0;
    libospf_lsa_destroy(&first);
    libospf_lsa_destroy(&second);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_update_fights_back_self_originated_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    int saw_fight_back = 0;
    int saw_ignored = 0;
    int saw_ls_update = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_router_lsa(&lsa);
    set_lsa_adv_router(&lsa, cfg.router_id);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_LSA_IGNORED &&
            event.if_id == if_id &&
            event.data.lsa.lsa_id == lsa.id &&
            event.data.lsa.advertising_router == cfg.router_id)
            saw_ignored = 1;
        if (event.type == LIBOSPF_EVENT_LSA_INSTALLED &&
            event.data.lsa.lsa_id == cfg.router_id &&
            event.data.lsa.advertising_router == cfg.router_id)
            saw_fight_back = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(!saw_ignored);
    TEST_ASSERT(saw_fight_back);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK) {
        libospf_packet_init(&packet);
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                                out.data, out.len,
                                                &consumed));
        if (packet.type == LIBOSPF_PACKET_LS_UPDATE) {
            TEST_ASSERT_EQ_INT(1u, packet.body.ls_update.lsa_count);
            TEST_ASSERT_EQ_INT(cfg.router_id,
                               packet.body.ls_update.lsas[0].id);
            TEST_ASSERT_EQ_INT(cfg.router_id,
                               packet.body.ls_update.lsas[0].adv_router);
            TEST_ASSERT_EQ_INT(lsa.sequence + 1u,
                               packet.body.ls_update.lsas[0].sequence);
            saw_ls_update = 1;
        }
        libospf_packet_destroy(&packet);
        libospf_outgoing_destroy(&out);
    }
    TEST_ASSERT(saw_ls_update);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_update_flushes_max_sequence_self_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    int saw_flush_event = 0;
    int saw_flush_update = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_router_lsa_with_id(&lsa, cfg.router_id);
    set_lsa_adv_router(&lsa, cfg.router_id);
    set_lsa_sequence(&lsa, 0x7fffffffu);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.data.lsa.lsa_id == cfg.router_id &&
            event.data.lsa.advertising_router == cfg.router_id)
            saw_flush_event = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_flush_event);

    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK) {
        libospf_packet_init(&packet);
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                                out.data, out.len,
                                                &consumed));
        if (packet.type == LIBOSPF_PACKET_LS_UPDATE) {
            TEST_ASSERT_EQ_INT(1u, packet.body.ls_update.lsa_count);
            TEST_ASSERT_EQ_INT(3600u, packet.body.ls_update.lsas[0].age);
            TEST_ASSERT_EQ_INT(0x7fffffffu,
                               packet.body.ls_update.lsas[0].sequence);
            saw_flush_update = 1;
        }
        libospf_packet_destroy(&packet);
        libospf_outgoing_destroy(&out);
    }
    TEST_ASSERT(saw_flush_update);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv3_self_originated_router_lsa_fights_back(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    libospf_lsdb_snapshot_t snapshot;
    uint8_t update[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 28u];
    size_t update_len = 0;
    int found_higher = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    set_link_local_tx_src(&if_cfg.tx_src, 2);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    init_meta_v3(&meta);
    build_v3_router_lsa(&lsa);
    set_lsa_adv_router(&lsa, cfg.router_id);
    set_lsa_sequence(&lsa, 0x80000005u);
    build_v3_ls_update(update, sizeof(update), &update_len, &meta, &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    libospf_lsa_destroy(&lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_lsdb_snapshot(&engine, &snapshot));
    for (size_t i = 0; i < snapshot.count; i++) {
        const libospf_lsa_t *item = snapshot.items[i];

        if (item->version == LIBOSPF_VERSION_3 &&
            item->type == LIBOSPF_LSA_ROUTER &&
            item->adv_router == cfg.router_id &&
            item->sequence == 0x80000006u)
            found_higher = 1;
    }
    TEST_ASSERT(found_higher);
    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_db_desc_initial_slave_negotiation(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t response;
    size_t consumed = 0;
    int saw_exchange = 0;
    int saw_accepted = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXSTART &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXCHANGE)
            saw_exchange = 1;
        if (event.type == LIBOSPF_EVENT_PACKET_ACCEPTED &&
            event.if_id == if_id &&
            event.data.packet.packet_type == LIBOSPF_PACKET_DB_DESC)
            saw_accepted = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_exchange);
    TEST_ASSERT(saw_accepted);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&response);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&response, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, response.type);
    TEST_ASSERT_EQ_INT(1500, response.body.db_desc.interface_mtu);
    TEST_ASSERT_EQ_INT(0, response.body.db_desc.flags & 0x05u);
    TEST_ASSERT_EQ_INT(0x12345678u, response.body.db_desc.sequence);

    libospf_packet_destroy(&response);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_db_desc_initial_master_waits_for_exchange_done(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t response;
    size_t consumed = 0;
    int saw_exchange = 0;
    int saw_full = 0;
    int saw_accepted = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x04040404u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, 0x12345678u);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXSTART &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXCHANGE)
            saw_exchange = 1;
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXCHANGE &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_FULL)
            saw_full = 1;
        if (event.type == LIBOSPF_EVENT_PACKET_ACCEPTED &&
            event.if_id == if_id &&
            event.data.packet.packet_type == LIBOSPF_PACKET_DB_DESC)
            saw_accepted = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_exchange);
    TEST_ASSERT(!saw_full);
    TEST_ASSERT(saw_accepted);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&response);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&response, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, response.type);
    TEST_ASSERT_EQ_INT(0, response.body.db_desc.flags);
    TEST_ASSERT_EQ_INT(0x12345679u, response.body.db_desc.sequence);
    libospf_packet_destroy(&response);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_ospfv3_db_desc_initial_slave_negotiation(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t db_desc[LIBOSPF_OSPFV3_HEADER_LEN + 12u];
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t response;
    libospf_packet_io_context_t ctx;
    size_t consumed = 0;
    int saw_exchange = 0;
    int saw_accepted = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.tx_src.bytes.ipv6[0] = 0xfe;
    if_cfg.tx_src.bytes.ipv6[1] = 0x80;
    if_cfg.tx_src.bytes.ipv6[15] = 2;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);

    init_meta_v3(&meta);
    build_v3_db_desc(db_desc, sizeof(db_desc), &db_desc_len, &meta,
                     0x03030303u, 1500, 0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXSTART &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXCHANGE)
            saw_exchange = 1;
        if (event.type == LIBOSPF_EVENT_PACKET_ACCEPTED &&
            event.if_id == if_id &&
            event.data.packet.packet_type == LIBOSPF_PACKET_DB_DESC)
            saw_accepted = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_exchange);
    TEST_ASSERT(saw_accepted);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    memset(&ctx, 0, sizeof(ctx));
    ctx.src = if_cfg.tx_src;
    ctx.dst = meta.src;
    libospf_packet_init(&response);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &response, LIBOSPF_VERSION_3, &ctx, out.data,
                           out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, response.type);
    TEST_ASSERT_EQ_INT(1500, response.body.db_desc.interface_mtu);
    TEST_ASSERT_EQ_INT(0, response.body.db_desc.flags & 0x05u);
    TEST_ASSERT_EQ_INT(0x12345678u, response.body.db_desc.sequence);
    libospf_packet_destroy(&response);

    memset(&ctx, 0, sizeof(ctx));
    ctx.src = meta.dst;
    ctx.dst = meta.src;
    consumed = 0;
    libospf_packet_init(&response);
    TEST_ASSERT(libospf_packet_parse_with_context(
                    &response, LIBOSPF_VERSION_3, &ctx, out.data, out.len,
                    &consumed) != LIBOSPF_OK);
    libospf_packet_destroy(&response);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_db_desc_rejects_oversized_mtu(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_rejected = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1400;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED &&
            event.if_id == if_id &&
            event.data.packet.packet_type == LIBOSPF_PACKET_DB_DESC)
            saw_rejected = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_rejected);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_db_desc_empty_exchange_reaches_full(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t response;
    size_t consumed = 0;
    int saw_full = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, 0x12345679u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXCHANGE &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_FULL)
            saw_full = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_full);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&response);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&response, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, response.type);
    TEST_ASSERT_EQ_INT(0, response.body.db_desc.flags);
    TEST_ASSERT_EQ_INT(0x12345679u, response.body.db_desc.sequence);

    libospf_packet_destroy(&response);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_db_desc_duplicate_retransmits_response(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t response;
    size_t consumed = 0;
    int saw_regress = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXCHANGE &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXSTART)
            saw_regress = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(!saw_regress);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&response);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&response, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, response.type);
    TEST_ASSERT_EQ_INT(0x12345678u, response.body.db_desc.sequence);
    TEST_ASSERT_EQ_INT(0, response.body.db_desc.flags & 0x05u);

    libospf_packet_destroy(&response);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_db_desc_same_sequence_changed_flags_restarts_exchange(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_restart = 0;
    int saw_full = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXCHANGE &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXSTART)
            saw_restart = 1;
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_FULL)
            saw_full = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_restart);
    TEST_ASSERT(!saw_full);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_db_desc_missing_lsa_header_queues_ls_request(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u + 20u];
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    int saw_loading = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_router_lsa(&lsa);
    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len,
                                  0x03030303u, 1500, 0x00u, 0x12345679u,
                                  &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXCHANGE &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_LOADING)
            saw_loading = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_loading);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    TEST_ASSERT_EQ_INT(0, packet.body.db_desc.flags & 0x05u);
    TEST_ASSERT_EQ_INT(0x12345679u, packet.body.db_desc.sequence);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_REQ, packet.type);
    TEST_ASSERT_EQ_SIZE(1, packet.body.ls_req.request_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, packet.body.ls_req.requests[0].type);
    TEST_ASSERT_EQ_INT(lsa.id, packet.body.ls_req.requests[0].id);
    TEST_ASSERT_EQ_INT(lsa.adv_router, packet.body.ls_req.requests[0].adv_router);

    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_db_desc_final_empty_stays_loading_with_pending_request(
    void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u + 20u];
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    int saw_loading = 0;
    int saw_full = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    drain_events(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_router_lsa(&lsa);
    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len,
                                  0x03030303u, 1500, 0x02u, 0x12345679u,
                                  &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    drain_events(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    TEST_ASSERT_EQ_INT(0, packet.body.db_desc.flags & 0x05u);
    TEST_ASSERT_EQ_INT(0x12345679u, packet.body.db_desc.sequence);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_REQ, packet.type);
    TEST_ASSERT_EQ_SIZE(1, packet.body.ls_req.request_count);
    TEST_ASSERT_EQ_INT(lsa.id, packet.body.ls_req.requests[0].id);
    TEST_ASSERT_EQ_INT(lsa.adv_router, packet.body.ls_req.requests[0].adv_router);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x00u, 0x1234567au);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXCHANGE &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_LOADING)
            saw_loading = 1;
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_FULL)
            saw_full = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_loading);
    TEST_ASSERT(!saw_full);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_db_desc_duplicate_non_empty_does_not_repeat_ls_request(
    void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u + 20u];
    size_t db_desc_len = 0;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    drain_events(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_router_lsa(&lsa);
    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len,
                                  0x03030303u, 1500, 0x02u, 0x12345679u,
                                  &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    drain_events(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_REQ, packet.type);
    TEST_ASSERT_EQ_SIZE(1, packet.body.ls_req.request_count);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    drain_events(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_db_desc_newer_lsa_header_queues_ls_request(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t old_lsa;
    libospf_lsa_t new_lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u + 20u];
    size_t update_len = 0;
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    int saw_loading = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_router_lsa(&old_lsa);
    build_router_lsa(&new_lsa);
    set_lsa_sequence(&new_lsa, old_lsa.sequence + 1u);
    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_update_from_router(update, sizeof(update), &update_len, &old_lsa,
                                0x03030303u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len,
                                  0x03030303u, 1500, 0x00u, 0x12345679u,
                                  &new_lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXCHANGE &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_LOADING)
            saw_loading = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_loading);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_REQ, packet.type);
    TEST_ASSERT_EQ_SIZE(1, packet.body.ls_req.request_count);
    TEST_ASSERT_EQ_INT(new_lsa.id, packet.body.ls_req.requests[0].id);
    TEST_ASSERT_EQ_INT(new_lsa.adv_router,
                       packet.body.ls_req.requests[0].adv_router);

    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);
    old_lsa.body = NULL;
    old_lsa.body_len = 0;
    new_lsa.body = NULL;
    new_lsa.body_len = 0;
    libospf_lsa_destroy(&old_lsa);
    libospf_lsa_destroy(&new_lsa);
    libospf_engine_destroy(&engine);
}

static void
test_ospfv2_db_desc_signed_newer_lsa_header_queues_ls_request(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t old_lsa;
    libospf_lsa_t new_lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u + 20u];
    size_t update_len = 0;
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    int saw_loading = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_router_lsa(&old_lsa);
    build_router_lsa(&new_lsa);
    set_lsa_sequence(&old_lsa, 0xffffffffu);
    set_lsa_sequence(&new_lsa, 0u);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_update_from_router(update, sizeof(update), &update_len, &old_lsa,
                                0x03030303u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len,
                                  0x03030303u, 1500, 0x00u, 0x12345679u,
                                  &new_lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXCHANGE &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_LOADING)
            saw_loading = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_loading);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_REQ, packet.type);
    TEST_ASSERT_EQ_SIZE(1, packet.body.ls_req.request_count);
    TEST_ASSERT_EQ_INT(new_lsa.id, packet.body.ls_req.requests[0].id);
    TEST_ASSERT_EQ_INT(new_lsa.adv_router,
                       packet.body.ls_req.requests[0].adv_router);

    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);
    old_lsa.body = NULL;
    old_lsa.body_len = 0;
    new_lsa.body = NULL;
    new_lsa.body_len = 0;
    libospf_lsa_destroy(&old_lsa);
    libospf_lsa_destroy(&new_lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_update_accepts_signed_newer_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t old_lsa;
    libospf_lsa_t new_lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_replaced = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);
    init_meta(&meta);

    build_router_lsa(&old_lsa);
    build_router_lsa(&new_lsa);
    set_lsa_sequence(&old_lsa, 0xffffffffu);
    set_lsa_sequence(&new_lsa, 0u);

    build_ls_update_from_router(update, sizeof(update), &update_len, &old_lsa,
                                0x01010101u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_update_from_router(update, sizeof(update), &update_len, &new_lsa,
                                0x01010101u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 1000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_LSA_REPLACED &&
            event.if_id == if_id &&
            event.data.lsa.lsa_id == new_lsa.id &&
            event.data.lsa.advertising_router == new_lsa.adv_router)
            saw_replaced = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_replaced);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);
    old_lsa.body = NULL;
    old_lsa.body_len = 0;
    new_lsa.body = NULL;
    new_lsa.body_len = 0;
    libospf_lsa_destroy(&old_lsa);
    libospf_lsa_destroy(&new_lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_requested_ls_update_completes_loading(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u + 20u];
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t db_desc_len = 0;
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_full = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_router_lsa(&lsa);
    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len,
                                  0x03030303u, 1500, 0x00u, 0x12345679u,
                                  &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_update_from_router(update, sizeof(update), &update_len, &lsa,
                                0x03030303u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_LOADING &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_FULL)
            saw_full = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_full);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_p2p_loading_to_full_originates_router_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_interface_config_t bcast_cfg;
    libospf_if_id_t if_id = 0;
    libospf_if_id_t bcast_if_id = 0;
    ospf_engine_impl_t *impl;
    const ospf_area_t *area;
    const libospf_lsa_t *network_lsa;
    uint32_t network_sequence;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u + 20u];
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t db_desc_len = 0;
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    int saw_full = 0;
    int saw_self_lsa = 0;
    int saw_self_update = 0;
    int saw_network_lsa_replaced = 0;
    int saw_network_update = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    impl = (ospf_engine_impl_t *)engine.impl;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    memset(&bcast_cfg, 0, sizeof(bcast_cfg));
    bcast_cfg.version = LIBOSPF_VERSION_2;
    bcast_cfg.type = LIBOSPF_IF_BROADCAST;
    bcast_cfg.area_id = 0;
    bcast_cfg.ipv4_addr = 0x0a00000au;
    bcast_cfg.ipv4_mask = 0xffffff00u;
    bcast_cfg.priority = 1;
    bcast_cfg.mtu = 1500;
    bcast_cfg.hello_interval_ms = 10000;
    bcast_cfg.dead_interval_ms = 40000;
    bcast_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &bcast_cfg,
                                                   &bcast_if_id));
    impl->interfaces[1].state = LIBOSPF_INTERFACE_DR;
    advance_test_neighbor(&engine, bcast_if_id, 0x04040404u,
                          LIBOSPF_NEIGHBOR_FULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_v2_network_lsa(
                           impl, &impl->interfaces[1]));
    area = ospf_area_find_const(impl, 0);
    TEST_ASSERT(area != NULL);
    network_lsa = libospf_lsdb_lookup(&area->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                      LIBOSPF_LSA_NETWORK, 0x0a00000au,
                                      0x02020202u);
    TEST_ASSERT(network_lsa != NULL);
    network_sequence = network_lsa->sequence;
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);

    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_router_lsa(&lsa);
    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len,
                                  0x03030303u, 1500, 0x00u, 0x12345679u,
                                  &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_update_from_router(update, sizeof(update), &update_len, &lsa,
                                0x03030303u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_LOADING &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_FULL)
            saw_full = 1;
        if (event.type == LIBOSPF_EVENT_LSA_INSTALLED &&
            event.if_id == if_id &&
            event.data.lsa.lsa_id == 0x02020202u &&
            event.data.lsa.advertising_router == 0x02020202u)
            saw_self_lsa = 1;
        if (event.type == LIBOSPF_EVENT_LSA_REPLACED &&
            event.if_id == bcast_if_id &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_NETWORK &&
            event.data.lsa.lsa_id == 0x0a00000au &&
            event.data.lsa.advertising_router == 0x02020202u)
            saw_network_lsa_replaced = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_full);
    TEST_ASSERT(saw_self_lsa);
    TEST_ASSERT(!saw_network_lsa_replaced);
    network_lsa = libospf_lsdb_lookup(&area->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                      LIBOSPF_LSA_NETWORK, 0x0a00000au,
                                      0x02020202u);
    TEST_ASSERT(network_lsa != NULL);
    TEST_ASSERT_EQ_INT(network_sequence, network_lsa->sequence);

    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK) {
        libospf_packet_init(&packet);
        consumed = 0;
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                                out.data, out.len,
                                                &consumed));
        if (packet.type == LIBOSPF_PACKET_LS_UPDATE &&
            packet.body.ls_update.lsa_count == 1 &&
            packet.body.ls_update.lsas[0].id == 0x02020202u &&
            packet.body.ls_update.lsas[0].adv_router == 0x02020202u)
            saw_self_update = 1;
        if (packet.type == LIBOSPF_PACKET_LS_UPDATE &&
            packet.body.ls_update.lsa_count == 1 &&
            packet.body.ls_update.lsas[0].type == LIBOSPF_LSA_NETWORK &&
            packet.body.ls_update.lsas[0].id == 0x0a00000au &&
            packet.body.ls_update.lsas[0].adv_router == 0x02020202u)
            saw_network_update = 1;
        libospf_packet_destroy(&packet);
        libospf_outgoing_destroy(&out);
    }
    TEST_ASSERT(saw_self_update);
    TEST_ASSERT(!saw_network_update);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_broadcast_dr_loading_to_full_originates_network_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_interface_config_t p2p_cfg;
    libospf_if_id_t if_id = 0;
    libospf_if_id_t p2p_if_id = 0;
    ospf_engine_impl_t *impl;
    const ospf_area_t *area;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u + 20u];
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t db_desc_len = 0;
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;
    int saw_full = 0;
    int saw_network_lsa = 0;
    int saw_router_lsa = 0;
    int saw_network_update = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));

    memset(&p2p_cfg, 0, sizeof(p2p_cfg));
    p2p_cfg.version = LIBOSPF_VERSION_2;
    p2p_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    p2p_cfg.area_id = 0;
    p2p_cfg.ipv4_addr = 0x0a000006u;
    p2p_cfg.ipv4_mask = 0xfffffffcu;
    p2p_cfg.mtu = 1500;
    p2p_cfg.hello_interval_ms = 10000;
    p2p_cfg.dead_interval_ms = 40000;
    p2p_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_engine_add_interface(&engine, &p2p_cfg, &p2p_if_id));
    impl = (ospf_engine_impl_t *)engine.impl;
    area = ospf_area_find_const(impl, 0);
    TEST_ASSERT(area != NULL);
    advance_test_neighbor(&engine, p2p_if_id, 0x01010101u,
                          LIBOSPF_NEIGHBOR_FULL);

    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);

    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_router_lsa(&lsa);
    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len,
                                  0x03030303u, 1500, 0x00u, 0x12345679u,
                                  &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_update_from_router(update, sizeof(update), &update_len, &lsa,
                                0x03030303u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_LOADING &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_FULL)
            saw_full = 1;
        if (event.type == LIBOSPF_EVENT_LSA_INSTALLED &&
            event.if_id == if_id &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_NETWORK &&
            event.data.lsa.lsa_id == 0x0a000002u &&
            event.data.lsa.advertising_router == 0x02020202u)
            saw_network_lsa = 1;
        if (event.type == LIBOSPF_EVENT_LSA_INSTALLED &&
            event.if_id == p2p_if_id &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_ROUTER &&
            event.data.lsa.lsa_id == 0x02020202u &&
            event.data.lsa.advertising_router == 0x02020202u)
            saw_router_lsa = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_full);
    TEST_ASSERT(saw_network_lsa);
    TEST_ASSERT(!saw_router_lsa);
    TEST_ASSERT(libospf_lsdb_lookup(&area->lsdb,
                                    LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 0x02020202u,
                                    0x02020202u) == NULL);

    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK) {
        libospf_packet_init(&packet);
        consumed = 0;
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                                out.data, out.len,
                                                &consumed));
        if (packet.type == LIBOSPF_PACKET_LS_UPDATE &&
            packet.body.ls_update.lsa_count == 1 &&
            packet.body.ls_update.lsas[0].type == LIBOSPF_LSA_NETWORK &&
            packet.body.ls_update.lsas[0].id == 0x0a000002u &&
            packet.body.ls_update.lsas[0].adv_router == 0x02020202u)
            saw_network_update = 1;
        libospf_packet_destroy(&packet);
        libospf_outgoing_destroy(&out);
    }
    TEST_ASSERT(saw_network_update);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv3_p2p_loading_to_full_originates_router_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const ospf_area_t *area;
    const libospf_lsa_t *router_lsa;
    libospf_rx_meta_t meta;
    uint8_t db_desc[LIBOSPF_OSPFV3_HEADER_LEN + 12u];
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_full = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 100u;
    if_cfg.mtu = 1500;
    if_cfg.rxmt_interval_ms = 5000;
    set_link_local_tx_src(&if_cfg.tx_src, 2);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta_v3(&meta);

    build_v3_db_desc(db_desc, sizeof(db_desc), &db_desc_len, &meta,
                     0x03030303u, 1500, 0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_v3_db_desc(db_desc, sizeof(db_desc), &db_desc_len, &meta,
                     0x03030303u, 1500, 0x00u, 0x12345679u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_EXCHANGE &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_FULL)
            saw_full = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_full);

    impl = (ospf_engine_impl_t *)engine.impl;
    area = ospf_area_find_const(impl, 0);
    TEST_ASSERT(area != NULL);
    router_lsa = libospf_lsdb_lookup_raw_type(
        &area->lsdb, LIBOSPF_LSA_SCOPE_AREA, 0x2001u, 0u, cfg.router_id);
    TEST_ASSERT(router_lsa != NULL);

    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_ospfv3_broadcast_dr_loading_to_full_originates_network_lsa(
    void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    const ospf_area_t *area;
    const libospf_lsa_t *network_lsa;
    libospf_rx_meta_t meta;
    uint8_t db_desc[LIBOSPF_OSPFV3_HEADER_LEN + 12u];
    size_t db_desc_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 300u;
    if_cfg.mtu = 1500;
    if_cfg.priority = 1;
    if_cfg.rxmt_interval_ms = 5000;
    set_link_local_tx_src(&if_cfg.tx_src, 2);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    impl = (ospf_engine_impl_t *)engine.impl;
    impl->interfaces[0].state = LIBOSPF_INTERFACE_DR;
    impl->interfaces[0].designated_router = cfg.router_id;
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta_v3(&meta);

    build_v3_db_desc(db_desc, sizeof(db_desc), &db_desc_len, &meta,
                     0x03030303u, 1500, 0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_v3_db_desc(db_desc, sizeof(db_desc), &db_desc_len, &meta,
                     0x03030303u, 1500, 0x00u, 0x12345679u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    area = ospf_area_find_const(impl, 0);
    TEST_ASSERT(area != NULL);
    network_lsa = libospf_lsdb_lookup_raw_type(
        &area->lsdb, LIBOSPF_LSA_SCOPE_AREA, 0x2002u, 300u, cfg.router_id);
    TEST_ASSERT(network_lsa != NULL);
    TEST_ASSERT_EQ_SIZE(12u, network_lsa->body_len);

    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_loading_waits_for_all_requested_lsas(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t first;
    libospf_lsa_t second;
    uint8_t db_desc[LIBOSPF_OSPFV2_HEADER_LEN + 8u + 40u];
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t db_desc_len = 0;
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t request;
    size_t consumed = 0;
    int saw_full_after_first = 0;
    int saw_full_after_second = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor(&engine, if_id, 0x03030303u,
                          LIBOSPF_NEIGHBOR_EXSTART);
    init_meta(&meta);

    build_db_desc(db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500,
                  0x07u, 0x12345678u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_router_lsa_with_id(&first, 0x01010101u);
    build_router_lsa_with_id(&second, 0x01010102u);
    build_db_desc_with_two_lsa_headers(
        db_desc, sizeof(db_desc), &db_desc_len, 0x03030303u, 1500, 0x00u,
        0x12345679u, &first, &second);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&request);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&request, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, request.type);
    libospf_packet_destroy(&request);
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&request);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&request, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_REQ, request.type);
    TEST_ASSERT_EQ_SIZE(2u, request.body.ls_req.request_count);
    libospf_packet_destroy(&request);
    libospf_outgoing_destroy(&out);

    build_ls_update_from_router(update, sizeof(update), &update_len, &first,
                                0x03030303u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_LOADING &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_FULL)
            saw_full_after_first = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(!saw_full_after_first);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_update_from_router(update, sizeof(update), &update_len, &second,
                                0x03030303u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x03030303u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_LOADING &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_FULL)
            saw_full_after_second = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_full_after_second);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    first.body = NULL;
    first.body_len = 0;
    second.body = NULL;
    second.body_len = 0;
    libospf_lsa_destroy(&first);
    libospf_lsa_destroy(&second);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_request_returns_requested_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    uint8_t request[LIBOSPF_OSPFV2_HEADER_LEN + 12u];
    size_t update_len = 0;
    size_t request_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t response;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_router_lsa(&lsa);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_request(request, sizeof(request), &request_len, LIBOSPF_LSA_ROUTER,
                     lsa.id, lsa.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&response);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&response, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, response.type);
    TEST_ASSERT_EQ_SIZE(1, response.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(lsa.id, response.body.ls_update.lsas[0].id);
    TEST_ASSERT_EQ_INT(lsa.adv_router,
                       response.body.ls_update.lsas[0].adv_router);
    TEST_ASSERT_EQ_INT(lsa.sequence, response.body.ls_update.lsas[0].sequence);

    libospf_packet_destroy(&response);
    libospf_outgoing_destroy(&out);
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_ack_clears_update_response_retransmission(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    uint8_t request[LIBOSPF_OSPFV2_HEADER_LEN + 12u];
    uint8_t ack[LIBOSPF_OSPFV2_HEADER_LEN + 20u];
    size_t update_len = 0;
    size_t request_len = 0;
    size_t ack_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_ack_accepted = 0;
    int saw_rejected = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_router_lsa(&lsa);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_request(request, sizeof(request), &request_len, LIBOSPF_LSA_ROUTER,
                     lsa.id, lsa.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_ack(ack, sizeof(ack), &ack_len, &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta, ack,
                                                   ack_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_ACCEPTED &&
            event.if_id == if_id &&
            event.data.packet.packet_type == LIBOSPF_PACKET_LS_ACK)
            saw_ack_accepted = 1;
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED &&
            event.data.packet.packet_type == LIBOSPF_PACKET_LS_ACK)
            saw_rejected = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_ack_accepted);
    TEST_ASSERT(!saw_rejected);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_same_ls_update_implicitly_clears_retransmission(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    uint8_t request[LIBOSPF_OSPFV2_HEADER_LEN + 12u];
    size_t update_len = 0;
    size_t request_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_router_lsa(&lsa);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_request(request, sizeof(request), &request_len, LIBOSPF_LSA_ROUTER,
                     lsa.id, lsa.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    lsa.age = 10;
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 1));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_stale_ls_ack_does_not_clear_retransmission(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    libospf_lsa_t stale;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    uint8_t request[LIBOSPF_OSPFV2_HEADER_LEN + 12u];
    uint8_t ack[LIBOSPF_OSPFV2_HEADER_LEN + 20u];
    size_t update_len = 0;
    size_t request_len = 0;
    size_t ack_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t response;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);
    init_meta(&meta);

    build_router_lsa(&lsa);
    stale = lsa;
    set_lsa_sequence(&stale, lsa.sequence - 1u);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_request(request, sizeof(request), &request_len, LIBOSPF_LSA_ROUTER,
                     lsa.id, lsa.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_ack(ack, sizeof(ack), &ack_len, &stale);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta, ack,
                                                   ack_len));
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 1));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&response);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&response, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, response.type);
    TEST_ASSERT_EQ_SIZE(1, response.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(lsa.sequence, response.body.ls_update.lsas[0].sequence);
    libospf_packet_destroy(&response);
    libospf_outgoing_destroy(&out);

    lsa.body = NULL;
    lsa.body_len = 0;
    stale.body = NULL;
    stale.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_lsa_destroy(&stale);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_request_rejects_missing_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t request[LIBOSPF_OSPFV2_HEADER_LEN + 12u];
    size_t request_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_rejected = 0;
    int saw_bad_ls_req_restart = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    build_ls_request(request, sizeof(request), &request_len, LIBOSPF_LSA_ROUTER,
                     0x01010101u, 0x01010101u);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED)
            saw_rejected = 1;
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x01010101u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_FULL &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXSTART)
            saw_bad_ls_req_restart = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_rejected);
    TEST_ASSERT(saw_bad_ls_req_restart);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_request_rejects_missing_known_lsa_types(void)
{
    static const uint32_t types[] = {
        LIBOSPF_LSA_NETWORK,
        LIBOSPF_LSA_SUMMARY,
        LIBOSPF_LSA_ASBR_SUMMARY,
        LIBOSPF_LSA_NSSA,
        LIBOSPF_LSA_OPAQUE_LINK,
        LIBOSPF_LSA_OPAQUE_AREA,
        LIBOSPF_LSA_OPAQUE_AS,
        0x7fu,
    };

    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        libospf_engine_t engine;
        libospf_engine_config_t cfg;
        libospf_interface_config_t if_cfg;
        libospf_if_id_t if_id = 0;
        libospf_rx_meta_t meta;
        uint8_t request[LIBOSPF_OSPFV2_HEADER_LEN + 12u];
        size_t request_len = 0;
        libospf_event_t event;
        libospf_outgoing_t out;
        int saw_rejected = 0;
        int saw_bad_ls_req_restart = 0;

        memset(&cfg, 0, sizeof(cfg));
        cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
        cfg.router_id = 0x02020202u;
        TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

        memset(&if_cfg, 0, sizeof(if_cfg));
        if_cfg.version = LIBOSPF_VERSION_2;
        if_cfg.type = LIBOSPF_IF_BROADCAST;
        if_cfg.area_id = 0;
        if_cfg.hello_interval_ms = 10000;
        if_cfg.dead_interval_ms = 40000;
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_engine_add_interface(&engine, &if_cfg,
                                                       &if_id));
        advance_test_neighbor_full(&engine, if_id);

        build_ls_request(request, sizeof(request), &request_len, types[i],
                         0x01010101u, 0x01010101u);
        init_meta(&meta);
        TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                           libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                       request, request_len));

        libospf_event_init(&event);
        while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
            if (event.type == LIBOSPF_EVENT_PACKET_REJECTED)
                saw_rejected = 1;
            if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
                event.if_id == if_id &&
                event.data.neighbor_state.router_id == 0x01010101u &&
                event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_FULL &&
                event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXSTART)
                saw_bad_ls_req_restart = 1;
            libospf_event_destroy(&event);
            libospf_event_init(&event);
        }
        TEST_ASSERT(saw_rejected);
        TEST_ASSERT(saw_bad_ls_req_restart);
        TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                           libospf_engine_pop_outgoing(&engine, &out));

        libospf_engine_destroy(&engine);
    }
}

static void test_ospfv2_ls_request_rejects_without_synchronized_neighbor(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t request[LIBOSPF_OSPFV2_HEADER_LEN + 12u];
    size_t request_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_rejected = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    build_ls_request(request, sizeof(request), &request_len, LIBOSPF_LSA_ROUTER,
                     0x01010101u, 0x01010101u);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED)
            saw_rejected = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_rejected);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv3_ls_request_rejects_missing_known_lsa_types(void)
{
    static const uint32_t raw_types[] = {
        0x2002u,
        0x2003u,
        0x2004u,
        0x4005u,
        0x2007u,
        0x0008u,
        0x2009u,
        0x200au,
    };

    for (size_t i = 0; i < sizeof(raw_types) / sizeof(raw_types[0]); i++) {
        libospf_engine_t engine;
        libospf_engine_config_t cfg;
        libospf_interface_config_t if_cfg;
        libospf_if_id_t if_id = 0;
        libospf_rx_meta_t meta;
        uint8_t request[LIBOSPF_OSPFV3_HEADER_LEN + 12u];
        size_t request_len = 0;
        libospf_event_t event;
        libospf_outgoing_t out;
        int saw_rejected = 0;
        int saw_bad_ls_req_restart = 0;

        memset(&cfg, 0, sizeof(cfg));
        cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
        cfg.router_id = 0x02020202u;
        TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

        memset(&if_cfg, 0, sizeof(if_cfg));
        if_cfg.version = LIBOSPF_VERSION_3;
        if_cfg.type = LIBOSPF_IF_BROADCAST;
        if_cfg.area_id = 0;
        if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
        if_cfg.tx_src.bytes.ipv6[0] = 0xfe;
        if_cfg.tx_src.bytes.ipv6[1] = 0x80;
        if_cfg.tx_src.bytes.ipv6[15] = 2;
        if_cfg.hello_interval_ms = 10000;
        if_cfg.dead_interval_ms = 40000;
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_engine_add_interface(&engine, &if_cfg,
                                                       &if_id));
        advance_test_neighbor_full(&engine, if_id);

        init_meta_v3(&meta);
        build_v3_ls_request(request, sizeof(request), &request_len, &meta,
                            raw_types[i], 1u, 0x01010101u);
        TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                           libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                       request, request_len));

        libospf_event_init(&event);
        while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
            if (event.type == LIBOSPF_EVENT_PACKET_REJECTED)
                saw_rejected = 1;
            if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
                event.if_id == if_id &&
                event.data.neighbor_state.router_id == 0x01010101u &&
                event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_FULL &&
                event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXSTART)
                saw_bad_ls_req_restart = 1;
            libospf_event_destroy(&event);
            libospf_event_init(&event);
        }
        TEST_ASSERT(saw_rejected);
        TEST_ASSERT(saw_bad_ls_req_restart);
        TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                           libospf_engine_pop_outgoing(&engine, &out));

        libospf_engine_destroy(&engine);
    }
}

static void test_ospfv3_totally_stub_ls_request_serves_default_prefix(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t lsa_body[8u];
    uint8_t update[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 28u];
    uint8_t request[LIBOSPF_OSPFV3_HEADER_LEN + 12u];
    size_t update_len = 0;
    size_t request_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t packet;
    libospf_packet_io_context_t ctx;
    size_t consumed = 0;
    int saw_rejected = 0;
    int saw_restart = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_TOTALLY_STUB));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.tx_src.bytes.ipv6[0] = 0xfe;
    if_cfg.tx_src.bytes.ipv6[1] = 0x80;
    if_cfg.tx_src.bytes.ipv6[15] = 2;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    init_meta_v3(&meta);
    build_v3_default_inter_area_prefix_lsa(&lsa, lsa_body, sizeof(lsa_body),
                                           99u);
    build_v3_ls_update(update, sizeof(update), &update_len, &meta, &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_v3_ls_request(request, sizeof(request), &request_len, &meta,
                        lsa.raw_type, lsa.id, lsa.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED)
            saw_rejected = 1;
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXSTART)
            saw_restart = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(!saw_rejected);
    TEST_ASSERT(!saw_restart);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    memset(&ctx, 0, sizeof(ctx));
    ctx.src = if_cfg.tx_src;
    ctx.dst = meta.src;
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &packet, LIBOSPF_VERSION_3, &ctx, out.data, out.len,
                           &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, packet.type);
    TEST_ASSERT_EQ_SIZE(1, packet.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(lsa.raw_type, packet.body.ls_update.lsas[0].raw_type);
    TEST_ASSERT_EQ_INT(lsa.id, packet.body.ls_update.lsas[0].id);

    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv3_stub_area_ls_request_rejects_as_external_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t request[LIBOSPF_OSPFV3_HEADER_LEN + 12u];
    size_t request_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_rejected = 0;
    int saw_restart = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_STUB));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.tx_src.bytes.ipv6[0] = 0xfe;
    if_cfg.tx_src.bytes.ipv6[1] = 0x80;
    if_cfg.tx_src.bytes.ipv6[15] = 2;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    init_meta_v3(&meta);
    build_v3_ls_request(request, sizeof(request), &request_len, &meta,
                        0x4005u, 0xcb007100u, 0x01010101u);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED &&
            event.if_id == if_id &&
            event.data.packet.packet_type == LIBOSPF_PACKET_LS_REQ)
            saw_rejected = 1;
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x01010101u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_FULL &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXSTART)
            saw_restart = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_rejected);
    TEST_ASSERT(saw_restart);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_ospfv3_ls_request_returns_requested_lsa(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 28u];
    uint8_t request[LIBOSPF_OSPFV3_HEADER_LEN + 12u];
    size_t update_len = 0;
    size_t request_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    libospf_packet_t response;
    libospf_packet_io_context_t ctx;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.tx_src.bytes.ipv6[0] = 0xfe;
    if_cfg.tx_src.bytes.ipv6[1] = 0x80;
    if_cfg.tx_src.bytes.ipv6[15] = 2;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    advance_test_neighbor_full(&engine, if_id);

    init_meta_v3(&meta);
    build_v3_router_lsa(&lsa);
    build_v3_ls_update(update, sizeof(update), &update_len, &meta, &lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_v3_ls_request(request, sizeof(request), &request_len, &meta,
                        lsa.raw_type, lsa.id, lsa.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    memset(&ctx, 0, sizeof(ctx));
    ctx.src = if_cfg.tx_src;
    ctx.dst = meta.src;
    libospf_packet_init(&response);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &response, LIBOSPF_VERSION_3, &ctx, out.data,
                           out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, response.type);
    TEST_ASSERT_EQ_SIZE(1, response.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(lsa.raw_type, response.body.ls_update.lsas[0].raw_type);
    TEST_ASSERT_EQ_INT(lsa.adv_router,
                       response.body.ls_update.lsas[0].adv_router);
    TEST_ASSERT_EQ_INT(lsa.sequence, response.body.ls_update.lsas[0].sequence);
    libospf_packet_destroy(&response);

    memset(&ctx, 0, sizeof(ctx));
    ctx.src = meta.dst;
    ctx.dst = meta.src;
    consumed = 0;
    libospf_packet_init(&response);
    TEST_ASSERT(libospf_packet_parse_with_context(
                    &response, LIBOSPF_VERSION_3, &ctx, out.data, out.len,
                    &consumed) != LIBOSPF_OK);
    libospf_packet_destroy(&response);
    libospf_outgoing_destroy(&out);
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_ospfv2_ls_update_rejects_without_synchronized_neighbor(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_rejected = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    build_router_lsa(&lsa);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED)
            saw_rejected = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_rejected);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"Engine exports LSDB snapshot", test_engine_exports_lsdb_snapshot},
        {"Engine LSDB snapshot rejects null inputs",
         test_engine_lsdb_snapshot_rejects_null_inputs},
        {"Engine keeps same Router-LSA key in different areas",
         test_engine_keeps_same_router_lsa_key_in_different_areas},
        {"OSPFv3 interface rejects unusable tx_src",
         test_ospfv3_interface_rejects_unusable_tx_src},
        {"OSPFv2 interface allows non-IPv6 tx_src",
         test_ospfv2_interface_allows_non_ipv6_tx_src},
        {"Broadcast DR starts adjacency with all eligible neighbors",
         test_broadcast_dr_starts_adjacency_with_all_eligible_neighbors},
        {"NBMA BackupSeen Hello recalculates DR adjacency",
         test_nbma_backup_seen_hello_recalculates_dr_adjacency},
        {"Broadcast DROther starts only with DR and BDR",
         test_broadcast_drother_starts_only_with_dr_and_bdr},
        {"Broadcast neighbor demotes when adjacency is no longer eligible",
         test_broadcast_neighbor_demotes_when_adjacency_no_longer_eligible},
        {"P2P two-way queues initial DBDesc",
         test_p2p_two_way_queues_initial_db_desc},
        {"initial DBDesc contains local LSA headers",
         test_dbdesc_initial_contains_local_lsa_headers},
        {"P2P repeated two-way Hello queues initial DBDesc once",
         test_p2p_repeated_two_way_hello_does_not_queue_second_initial_db_desc},
        {"OSPFv2 P2P DBDesc local slave empty exchange reaches Full",
         test_ospfv2_p2p_db_desc_local_slave_empty_exchange_reaches_full},
        {"OSPFv2 P2P DBDesc local slave rejects initial DD without MS",
         test_ospfv2_p2p_db_desc_local_slave_rejects_initial_dd_without_master_bit},
        {"OSPFv2 P2P DBDesc local slave rejects Init bit in Exchange",
         test_ospfv2_p2p_db_desc_local_slave_rejects_init_bit_in_exchange},
        {"OSPFv2 P2P DBDesc local slave sequence jump restarts Exchange",
         test_ospfv2_p2p_db_desc_local_slave_sequence_jump_restarts_exchange},
        {"OSPFv2 P2P DBDesc local master empty exchange reaches Full",
         test_ospfv2_p2p_db_desc_local_master_empty_exchange_reaches_full},
        {"OSPFv2 P2P DBDesc local master rejects slave Init bit in Exchange",
         test_ospfv2_p2p_db_desc_local_master_rejects_slave_init_bit_in_exchange},
        {"OSPFv2 P2P DBDesc local master rejects wrong slave sequence",
         test_ospfv2_p2p_db_desc_local_master_rejects_wrong_slave_sequence},
        {"OSPFv2 P2P DBDesc local master non-empty drives next DD",
         test_ospfv2_p2p_db_desc_local_master_non_empty_drives_next_dd},
        {"OSPFv2 P2P DBDesc local master ignores duplicate non-empty slave DD",
         test_ospfv2_p2p_db_desc_local_master_ignores_duplicate_non_empty_slave_dd},
        {"OSPFv2 LSUpdate installs LSA and queues LSAck",
         test_ospfv2_ls_update_installs_lsa_and_queues_ack},
        {"OSPFv2 empty LSUpdate does not queue empty LSAck",
         test_ospfv2_empty_ls_update_does_not_queue_empty_ack},
        {"OSPFv2 LSUpdate floods new LSA to other area interface",
         test_ospfv2_ls_update_floods_new_lsa_to_other_area_interface},
        {"OSPFv3 LSUpdate floods new LSA to other area interface",
         test_ospfv3_ls_update_floods_new_lsa_to_other_area_interface},
        {"broadcast DR floods LSU to other neighbor on same interface",
         test_broadcast_dr_floods_lsu_to_other_neighbor_on_same_interface},
        {"broadcast DROther does not reflood LSU from DR",
         test_broadcast_drother_does_not_reflood_lsu_from_dr},
        {"OSPFv3 LSUpdate rejects malformed Link-LSA",
         test_ospfv3_ls_update_rejects_malformed_link_lsa},
        {"OSPFv3 AS-external LSUpdate uses AS scope",
         test_ospfv3_as_external_ls_update_uses_as_scope},
        {"OSPFv2 MinLSArrival suppresses fast replay",
         test_ospfv2_min_ls_arrival_suppresses_fast_replay},
        {"OSPFv2 LSUpdate reports MinLSArrival ignored LSA",
         test_ospfv2_ls_update_reports_min_ls_arrival_ignored_lsa},
        {"OSPFv2 stub area ignores AS external LSUpdate",
         test_ospfv2_stub_area_ignores_as_external_ls_update},
        {"OSPFv2 totally stub LSRequest serves default summary",
         test_ospfv2_totally_stub_ls_request_serves_default_summary},
        {"OSPFv2 stub area rejects AS external LSRequest",
         test_ospfv2_stub_area_ls_request_rejects_as_external_lsa},
        {"OSPFv2 LSUpdate rejects without partial install or ack",
         test_ospfv2_ls_update_rejects_without_partial_install_or_ack},
        {"OSPFv2 LSUpdate fights back self-originated LSA",
         test_ospfv2_ls_update_fights_back_self_originated_lsa},
        {"OSPFv2 LSUpdate flushes max sequence self LSA",
         test_ospfv2_ls_update_flushes_max_sequence_self_lsa},
        {"OSPFv3 self-originated Router-LSA fights back",
         test_ospfv3_self_originated_router_lsa_fights_back},
        {"OSPFv2 DBDesc initial slave negotiation",
         test_ospfv2_db_desc_initial_slave_negotiation},
        {"OSPFv2 DBDesc initial master waits for exchange done",
         test_ospfv2_db_desc_initial_master_waits_for_exchange_done},
        {"OSPFv3 DBDesc initial slave negotiation",
         test_ospfv3_db_desc_initial_slave_negotiation},
        {"OSPFv2 DBDesc rejects oversized MTU",
         test_ospfv2_db_desc_rejects_oversized_mtu},
        {"OSPFv2 DBDesc empty exchange reaches Full",
         test_ospfv2_db_desc_empty_exchange_reaches_full},
        {"OSPFv2 DBDesc duplicate retransmits response",
         test_ospfv2_db_desc_duplicate_retransmits_response},
        {"OSPFv2 DBDesc same sequence changed flags restarts exchange",
         test_ospfv2_db_desc_same_sequence_changed_flags_restarts_exchange},
        {"OSPFv2 DBDesc missing LSA header queues LSRequest",
         test_ospfv2_db_desc_missing_lsa_header_queues_ls_request},
        {"OSPFv2 DBDesc final empty stays Loading with pending request",
         test_ospfv2_db_desc_final_empty_stays_loading_with_pending_request},
        {"OSPFv2 DBDesc duplicate non-empty does not repeat LSRequest",
         test_ospfv2_db_desc_duplicate_non_empty_does_not_repeat_ls_request},
        {"OSPFv2 DBDesc newer LSA header queues LSRequest",
         test_ospfv2_db_desc_newer_lsa_header_queues_ls_request},
        {"OSPFv2 DBDesc signed newer LSA header queues LSRequest",
         test_ospfv2_db_desc_signed_newer_lsa_header_queues_ls_request},
        {"OSPFv2 LSUpdate accepts signed newer LSA",
         test_ospfv2_ls_update_accepts_signed_newer_lsa},
        {"OSPFv2 requested LSUpdate completes Loading",
         test_ospfv2_requested_ls_update_completes_loading},
        {"OSPFv2 P2P Loading to Full originates Router-LSA",
         test_ospfv2_p2p_loading_to_full_originates_router_lsa},
        {"OSPFv2 broadcast DR Loading to Full originates Network-LSA",
         test_ospfv2_broadcast_dr_loading_to_full_originates_network_lsa},
        {"OSPFv3 P2P Loading to Full originates Router-LSA",
         test_ospfv3_p2p_loading_to_full_originates_router_lsa},
        {"OSPFv3 broadcast DR Loading to Full originates Network-LSA",
         test_ospfv3_broadcast_dr_loading_to_full_originates_network_lsa},
        {"OSPFv2 Loading waits for all requested LSAs",
         test_ospfv2_loading_waits_for_all_requested_lsas},
        {"OSPFv2 LSRequest returns requested LSA",
         test_ospfv2_ls_request_returns_requested_lsa},
        {"OSPFv2 LSAck clears LSUpdate response retransmission",
         test_ospfv2_ls_ack_clears_update_response_retransmission},
        {"OSPFv2 same LSUpdate implicitly clears retransmission",
         test_ospfv2_same_ls_update_implicitly_clears_retransmission},
        {"OSPFv2 stale LSAck does not clear retransmission",
         test_ospfv2_stale_ls_ack_does_not_clear_retransmission},
        {"OSPFv2 LSRequest rejects missing LSA",
         test_ospfv2_ls_request_rejects_missing_lsa},
        {"OSPFv2 LSRequest rejects missing known LSA types",
         test_ospfv2_ls_request_rejects_missing_known_lsa_types},
        {"OSPFv2 LSRequest rejects without synchronized neighbor",
         test_ospfv2_ls_request_rejects_without_synchronized_neighbor},
        {"OSPFv3 LSRequest rejects missing known LSA types",
         test_ospfv3_ls_request_rejects_missing_known_lsa_types},
        {"OSPFv3 totally stub LSRequest serves default prefix",
         test_ospfv3_totally_stub_ls_request_serves_default_prefix},
        {"OSPFv3 stub area rejects AS external LSRequest",
         test_ospfv3_stub_area_ls_request_rejects_as_external_lsa},
        {"OSPFv3 LSRequest returns requested LSA",
         test_ospfv3_ls_request_returns_requested_lsa},
        {"OSPFv2 LSUpdate rejects without synchronized neighbor",
         test_ospfv2_ls_update_rejects_without_synchronized_neighbor},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
