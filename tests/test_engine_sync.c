#include <libospf/engine.h>
#include <libospf/lsa.h>
#include <libospf/packet.h>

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

static void test_ospfv2_ls_update_reports_ignored_lsa_and_queues_ack(void)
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
    libospf_outgoing_destroy(&out);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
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

int main(void)
{
    const test_case_t tests[] = {
        {"OSPFv2 LSUpdate installs LSA and queues LSAck",
         test_ospfv2_ls_update_installs_lsa_and_queues_ack},
        {"OSPFv2 LSUpdate reports ignored LSA and queues LSAck",
         test_ospfv2_ls_update_reports_ignored_lsa_and_queues_ack},
        {"OSPFv2 LSUpdate rejects without partial install or ack",
         test_ospfv2_ls_update_rejects_without_partial_install_or_ack},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
