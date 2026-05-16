#include <libospf/engine.h>
#include <libospf/alloc.h>
#include <libospf/packet.h>

#include "fixtures/ospf_packets.h"
#include "test_main.h"

#include <string.h>

static void test_engine_add_interface_and_initial_deadline(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    uint64_t deadline = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    TEST_ASSERT(if_id != 0);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_next_deadline(&engine, &deadline));
    TEST_ASSERT_EQ_SIZE(10000, deadline);

    libospf_engine_destroy(&engine);
}

static void test_empty_pop_returns_not_found(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_event_t event;
    libospf_outgoing_t out;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_add_multiple_interfaces_returns_increasing_ids(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t first = 0;
    libospf_if_id_t second = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.hello_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &second));

    TEST_ASSERT_EQ_INT(1, first);
    TEST_ASSERT_EQ_INT(2, second);

    libospf_engine_destroy(&engine);
}

static void test_next_deadline_chooses_earliest(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    uint64_t deadline = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    if_cfg.hello_interval_ms = 2500;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_next_deadline(&engine, &deadline));
    TEST_ASSERT_EQ_SIZE(2500, deadline);

    libospf_engine_destroy(&engine);
}

static void test_empty_engine_has_no_deadline(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    uint64_t deadline = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_next_deadline(&engine, &deadline));

    libospf_engine_destroy(&engine);
}

static void test_tick_and_feed_datagram_return_sensible_status(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_packet_t pkt;
    uint8_t hdr[LIBOSPF_OSPFV2_HEADER_LEN + 8u];
    size_t written = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&meta, 0, sizeof(meta));
    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_type = LIBOSPF_PACKET_DB_DESC;
    pkt.header.router_id = 0x01010101u;
    pkt.body.db_desc.interface_mtu = 1500;
    pkt.body.db_desc.options = 0x02u;
    pkt.body.db_desc.flags = 0x07u;
    pkt.body.db_desc.sequence = 1u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, hdr, sizeof(hdr),
                                            &written));
    TEST_ASSERT_EQ_SIZE(sizeof(hdr), written);
    libospf_packet_destroy(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_feed_datagram(&engine, 99, &meta, hdr,
                                                   sizeof(hdr)));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 1234));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hdr, sizeof(hdr)));

    libospf_engine_destroy(&engine);
}

static void test_feed_datagram_rejects_invalid_lengths(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t short_hdr[LIBOSPF_OSPFV2_HEADER_LEN - 1];
    uint8_t too_long[LIBOSPF_OSPFV2_HEADER_LEN];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    memset(&meta, 0, sizeof(meta));
    memset(short_hdr, 0, sizeof(short_hdr));
    short_hdr[0] = LIBOSPF_VERSION_2;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   NULL, 0));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   short_hdr,
                                                   sizeof(short_hdr)));

    memset(too_long, 0, sizeof(too_long));
    too_long[0] = LIBOSPF_VERSION_2;
    too_long[2] = 0;
    too_long[3] = sizeof(too_long) + 1u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   too_long,
                                                   sizeof(too_long)));

    libospf_engine_destroy(&engine);
}

static void test_feed_datagram_rejects_trailing_bytes(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hdr[LIBOSPF_OSPFV2_HEADER_LEN + 1u];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    memset(&meta, 0, sizeof(meta));
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = LIBOSPF_VERSION_2;
    hdr[2] = 0;
    hdr[3] = LIBOSPF_OSPFV2_HEADER_LEN;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hdr, sizeof(hdr)));

    libospf_engine_destroy(&engine);
}

static void test_feed_datagram_rejects_wrong_version(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hdr[LIBOSPF_OSPFV2_HEADER_LEN];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 1000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    memset(&meta, 0, sizeof(meta));
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = LIBOSPF_VERSION_3;
    hdr[2] = 0;
    hdr[3] = sizeof(hdr);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hdr, sizeof(hdr)));

    libospf_engine_destroy(&engine);
}

static void test_outgoing_destroy_frees_and_resets(void)
{
    libospf_outgoing_t out;

    memset(&out, 0, sizeof(out));
    out.if_id = 7;
    out.ttl = 1;
    out.len = 4;
    out.data = libospf_malloc(out.len);
    TEST_ASSERT(out.data != NULL);

    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(0, out.if_id);
    TEST_ASSERT_EQ_INT(0, out.ttl);
    TEST_ASSERT_EQ_SIZE(0, out.len);
    TEST_ASSERT(out.data == NULL);

    libospf_outgoing_destroy(NULL);
}

static void test_null_input_handling(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    uint64_t deadline = 0;
    uint8_t byte = 0;
    libospf_rx_meta_t meta;
    libospf_event_t event;
    libospf_outgoing_t out;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 1000;
    memset(&meta, 0, sizeof(meta));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_engine_init(NULL, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(NULL, &if_cfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, NULL, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_next_deadline(NULL, &deadline));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_next_deadline(&engine, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_pop_event(NULL, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_pop_event(&engine, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_pop_outgoing(NULL, &out));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_pop_outgoing(&engine, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_tick(NULL, 0));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(NULL, 1, &meta, &byte,
                                                   sizeof(byte)));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, 1, NULL, &byte,
                                                   sizeof(byte)));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, 1, &meta, NULL,
                                                   sizeof(byte)));

    libospf_engine_destroy(&engine);
}

static void init_test_meta(libospf_rx_meta_t *meta)
{
    memset(meta, 0, sizeof(*meta));
    meta->src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta->src.bytes.ipv4[0] = 192;
    meta->src.bytes.ipv4[1] = 0;
    meta->src.bytes.ipv4[2] = 2;
    meta->src.bytes.ipv4[3] = 1;
}

static int add_test_interface(libospf_engine_t *engine,
                              libospf_version_t version,
                              libospf_if_id_t *if_id)
{
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = version;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    return libospf_engine_add_interface(engine, &if_cfg, if_id);
}

static void assert_drained_events_include_neighbor_transition_and_accept(
    libospf_engine_t *engine, libospf_if_id_t if_id, uint32_t router_id,
    libospf_neighbor_state_t old_state, libospf_neighbor_state_t new_state)
{
    libospf_event_t ev;
    int saw_neighbor = 0;
    int saw_accept = 0;

    libospf_event_init(&ev);
    while (libospf_engine_pop_event(engine, &ev) == LIBOSPF_OK) {
        if (ev.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            ev.if_id == if_id &&
            ev.data.neighbor_state.router_id == router_id &&
            ev.data.neighbor_state.old_state == old_state &&
            ev.data.neighbor_state.new_state == new_state)
            saw_neighbor = 1;

        if (ev.type == LIBOSPF_EVENT_PACKET_ACCEPTED && ev.if_id == if_id)
            saw_accept = 1;

        libospf_event_destroy(&ev);
        libospf_event_init(&ev);
    }

    TEST_ASSERT(saw_neighbor);
    TEST_ASSERT(saw_accept);
}

static void test_feed_ospfv2_hello_creates_init_neighbor_event(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_2, &if_id));

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, fixture_ospfv2_hello_noauth,
                           sizeof(fixture_ospfv2_hello_noauth)));

    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    libospf_engine_destroy(&engine);
}

static void test_feed_ospfv3_hello_creates_init_neighbor_event(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_3, &if_id));

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   fixture_ospfv3_hello,
                                                   sizeof(fixture_ospfv3_hello)));

    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    libospf_engine_destroy(&engine);
}

static void build_hello_with_neighbor(libospf_version_t version,
                                      const uint8_t *fixture,
                                      size_t fixture_len,
                                      uint32_t neighbor_id, uint8_t *buf,
                                      size_t buf_len, size_t *written)
{
    libospf_packet_t pkt;
    uint32_t *neighbors;
    size_t consumed = 0;

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, version, fixture,
                                            fixture_len, &consumed));
    neighbors = libospf_malloc(sizeof(*neighbors));
    TEST_ASSERT(neighbors != NULL);
    neighbors[0] = neighbor_id;
    pkt.body.hello.neighbor_count = 1;
    pkt.body.hello.neighbors = neighbors;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    libospf_packet_destroy(&pkt);
}

static void test_feed_ospfv2_hello_listing_us_advances_neighbor_to_two_way(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[64];
    size_t hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_2, &if_id));
    build_hello_with_neighbor(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                              sizeof(fixture_ospfv2_hello_noauth),
                              cfg.router_id, hello, sizeof(hello),
                              &hello_len);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, fixture_ospfv2_hello_noauth,
                           sizeof(fixture_ospfv2_hello_noauth)));
    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_INIT,
        LIBOSPF_NEIGHBOR_TWO_WAY);

    libospf_engine_destroy(&engine);
}

static void test_feed_ospfv3_hello_listing_us_advances_neighbor_to_two_way(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[64];
    size_t hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_3, &if_id));
    build_hello_with_neighbor(LIBOSPF_VERSION_3, fixture_ospfv3_hello,
                              sizeof(fixture_ospfv3_hello), cfg.router_id,
                              hello, sizeof(hello), &hello_len);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   fixture_ospfv3_hello,
                                                   sizeof(fixture_ospfv3_hello)));
    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_INIT,
        LIBOSPF_NEIGHBOR_TWO_WAY);

    libospf_engine_destroy(&engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"engine add interface and initial deadline",
         test_engine_add_interface_and_initial_deadline},
        {"empty pop returns not found", test_empty_pop_returns_not_found},
        {"add multiple interfaces returns increasing ids",
         test_add_multiple_interfaces_returns_increasing_ids},
        {"next deadline chooses earliest", test_next_deadline_chooses_earliest},
        {"empty engine has no deadline", test_empty_engine_has_no_deadline},
        {"tick and feed datagram return sensible status",
         test_tick_and_feed_datagram_return_sensible_status},
        {"feed datagram rejects invalid lengths",
         test_feed_datagram_rejects_invalid_lengths},
        {"feed datagram rejects trailing bytes",
         test_feed_datagram_rejects_trailing_bytes},
        {"feed datagram rejects wrong version",
         test_feed_datagram_rejects_wrong_version},
        {"outgoing destroy frees and resets", test_outgoing_destroy_frees_and_resets},
        {"null input handling", test_null_input_handling},
        {"feed OSPFv2 hello creates init neighbor event",
         test_feed_ospfv2_hello_creates_init_neighbor_event},
        {"feed OSPFv3 hello creates init neighbor event",
         test_feed_ospfv3_hello_creates_init_neighbor_event},
        {"feed OSPFv2 hello listing us advances neighbor to two-way",
         test_feed_ospfv2_hello_listing_us_advances_neighbor_to_two_way},
        {"feed OSPFv3 hello listing us advances neighbor to two-way",
         test_feed_ospfv3_hello_listing_us_advances_neighbor_to_two_way},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
