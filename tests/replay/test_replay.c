#include <libospf/engine.h>
#include <libospf/lsa.h>
#include <libospf/packet.h>

#include "../test_main.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern const uint8_t libospf_corpus_ospfv2_hello_from_frr[];
extern const size_t libospf_corpus_ospfv2_hello_from_frr_len;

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

static libospf_rx_meta_t make_v3_meta(void)
{
    libospf_rx_meta_t meta;

    memset(&meta, 0, sizeof(meta));
    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    meta.src.bytes.ipv6[0] = 0xfe;
    meta.src.bytes.ipv6[1] = 0x80;
    meta.src.bytes.ipv6[15] = 1;
    meta.dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
    meta.dst.bytes.ipv6[0] = 0xff;
    meta.dst.bytes.ipv6[1] = 0x02;
    meta.dst.bytes.ipv6[15] = 5;
    meta.ttl = 1;
    return meta;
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

static void setup_v2_engine(libospf_engine_t *engine, libospf_if_id_t *if_id,
                            libospf_interface_type_t type)
{
    libospf_engine_config_t cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x02020202u,
    };
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = type;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc0000201u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(engine, &if_cfg, if_id));
    drain_events(engine);
}

static void setup_v3_engine(libospf_engine_t *engine, libospf_if_id_t *if_id)
{
    libospf_engine_config_t cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_3,
        .router_id = 0x02020202u,
    };
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.interface_id = 7u;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.tx_src.bytes.ipv6[0] = 0xfe;
    if_cfg.tx_src.bytes.ipv6[1] = 0x80;
    if_cfg.tx_src.bytes.ipv6[15] = 2;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(engine, &if_cfg, if_id));
    drain_events(engine);
}

static void build_router_lsa(libospf_lsa_t *lsa)
{
    static uint8_t body[] = {0, 0, 0, 0};
    uint16_t checksum = 0;

    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 1;
    lsa->options = 0x02u;
    lsa->id = 0x01010101u;
    lsa->adv_router = 0x01010101u;
    lsa->sequence = 0x80000001u;
    lsa->length = 24;
    lsa->body = body;
    lsa->body_len = sizeof(body);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void build_v2_hello(uint8_t *buf, size_t buf_len, size_t *written)
{
    libospf_packet_t pkt;
    uint32_t neighbor = 0x02020202u;

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = 0x01010101u;
    pkt.body.hello.network_mask = 0xffffff00u;
    pkt.body.hello.hello_interval = 10u;
    pkt.body.hello.options = 0x02u;
    pkt.body.hello.dead_interval = 40u;
    pkt.body.hello.neighbor_count = 1u;
    pkt.body.hello.neighbors = &neighbor;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    pkt.body.hello.neighbor_count = 0;
    pkt.body.hello.neighbors = NULL;
    libospf_packet_destroy(&pkt);
}

static void build_ls_update(uint8_t *buf, size_t buf_len, size_t *written,
                            const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    uint8_t raw_body[4u + 64u];
    size_t lsa_len = 0;

    memset(raw_body, 0, sizeof(raw_body));
    raw_body[3] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(lsa, raw_body + 4,
                                         sizeof(raw_body) - 4u, &lsa_len));
    libospf_packet_init(&pkt);
    pkt.version = lsa->version;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = 0x01010101u;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = 4u + lsa_len;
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
    uint8_t raw_body[4u + 64u];
    size_t lsa_len = 0;

    memset(raw_body, 0, sizeof(raw_body));
    raw_body[3] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(lsa, raw_body + 4,
                                         sizeof(raw_body) - 4u, &lsa_len));
    memset(&ctx, 0, sizeof(ctx));
    ctx.src = meta->src;
    ctx.dst = meta->dst;
    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_3;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = 0x01010101u;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = 4u + lsa_len;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, buf,
                                                         buf_len, written));
    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void test_replay_unknown_packet_type_is_rejected(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta = make_v2_meta(0xc0000202u, 0xe0000005u);
    libospf_event_t event;
    libospf_packet_t pkt;
    uint8_t packet[LIBOSPF_OSPFV2_HEADER_LEN];
    size_t packet_len = 0;
    int saw_rejected = 0;

    setup_v2_engine(&engine, &if_id, LIBOSPF_IF_POINT_TO_POINT);
    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = 99u;
    pkt.raw_type = 99u;
    pkt.header.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, packet, sizeof(packet),
                                            &packet_len));
    TEST_ASSERT(libospf_engine_feed_datagram(&engine, if_id, &meta, packet,
                                             packet_len) != LIBOSPF_OK);
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED)
            saw_rejected = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_rejected);
    libospf_event_destroy(&event);
    libospf_packet_destroy(&pkt);
    libospf_engine_destroy(&engine);
}

static void test_replay_v3_malformed_link_lsa_prefix_count_is_rejected(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta = make_v3_meta();
    libospf_lsa_t lsa;
    libospf_lsdb_snapshot_t snapshot;
    uint8_t body[24] = {0};
    uint8_t update[LIBOSPF_OSPFV3_HEADER_LEN + 4u + 44u];
    size_t update_len = 0;
    uint16_t checksum = 0;

    setup_v3_engine(&engine, &if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    body[23] = 1u;
    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_V3_LINK;
    lsa.raw_type = LIBOSPF_LSA_V3_LINK;
    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    lsa.age = 1;
    lsa.id = 7u;
    lsa.adv_router = 0x01010101u;
    lsa.sequence = 0x80000001u;
    lsa.length = 20u + sizeof(body);
    lsa.body = body;
    lsa.body_len = sizeof(body);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(&lsa, &checksum));
    lsa.checksum = checksum;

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

static void test_replay_v2_dd_initial_includes_local_summary(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta = make_v2_meta(0x0a000001u, 0xe0000005u);
    libospf_lsa_t lsa;
    uint8_t hello[128];
    size_t hello_len = 0;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    size_t consumed = 0;

    setup_v2_engine(&engine, &if_id, LIBOSPF_IF_POINT_TO_POINT);
    build_router_lsa(&lsa);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_install_lsa(&engine, if_id, &lsa));
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    drain_events(&engine);

    build_v2_hello(hello, sizeof(hello), &hello_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, pkt.type);
    TEST_ASSERT_EQ_SIZE(20u, pkt.raw_body_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, pkt.raw_body[3]);
    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_replay_broadcast_same_interface_flooding(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta = make_v2_meta(0xc0000202u, 0xe0000005u);
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_outgoing_t out;
    size_t flood_count = 0;

    setup_v2_engine(&engine, &if_id, LIBOSPF_IF_BROADCAST);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x03030303u,
                           LIBOSPF_NEIGHBOR_FULL));

    build_router_lsa(&lsa);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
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

static void drain_initial_interface_event(libospf_engine_t *engine,
                                          libospf_if_id_t if_id)
{
    libospf_event_t event;

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_DOWN,
                       event.data.interface_state.old_state);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_POINT_TO_POINT,
                       event.data.interface_state.new_state);
    libospf_event_destroy(&event);
}

static void assert_replay_events(libospf_engine_t *engine,
                                 libospf_if_id_t if_id)
{
    libospf_event_t event;
    int saw_neighbor_init = 0;
    int saw_packet_accept = 0;

    libospf_event_init(&event);
    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK) {
        TEST_ASSERT(event.if_id == if_id);
        TEST_ASSERT(event.type != LIBOSPF_EVENT_PACKET_REJECTED);

        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.data.neighbor_state.router_id == 0x01010101u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_DOWN &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_INIT)
            saw_neighbor_init = 1;

        if (event.type == LIBOSPF_EVENT_PACKET_ACCEPTED &&
            event.data.packet.version == LIBOSPF_VERSION_2 &&
            event.data.packet.packet_type == LIBOSPF_PACKET_HELLO &&
            event.data.packet.length ==
                libospf_corpus_ospfv2_hello_from_frr_len)
            saw_packet_accept = 1;

        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }

    TEST_ASSERT(saw_neighbor_init);
    TEST_ASSERT(saw_packet_accept);
}

static void test_replay_ospfv2_hello_from_frr_is_accepted(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x02020202u,
    };
    libospf_interface_config_t if_cfg = {0};
    libospf_rx_meta_t meta = {0};
    libospf_if_id_t if_id;
    libospf_outgoing_t out;

    TEST_ASSERT_EQ_SIZE(44, libospf_corpus_ospfv2_hello_from_frr_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0x0a000002u;
    if_cfg.ipv4_mask = 0xfffffffcu;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &if_id));
    drain_initial_interface_event(&engine, if_id);

    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.src.bytes.ipv4[0] = 10;
    meta.src.bytes.ipv4[3] = 1;
    meta.ttl = 1;
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_engine_feed_datagram(
            &engine, if_id, &meta, libospf_corpus_ospfv2_hello_from_frr,
            libospf_corpus_ospfv2_hello_from_frr_len));

    assert_replay_events(&engine, if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"replay ospfv2 hello from frr is accepted",
         test_replay_ospfv2_hello_from_frr_is_accepted},
        {"replay unknown packet type is rejected",
         test_replay_unknown_packet_type_is_rejected},
        {"replay v3 malformed Link-LSA prefix count is rejected",
         test_replay_v3_malformed_link_lsa_prefix_count_is_rejected},
        {"replay v2 DD initial includes local summary",
         test_replay_v2_dd_initial_includes_local_summary},
        {"replay broadcast same-interface flooding",
         test_replay_broadcast_same_interface_flooding},
    };
    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
