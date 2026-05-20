#include <libospf/alloc.h>
#include <libospf/engine.h>
#include <libospf/event.h>
#include <libospf/lsa.h>
#include <libospf/packet.h>
#include <libospf/timer_adapter.h>

#include "fixtures/alloc_tracker.h"
#include "fixtures/ospf_packets.h"
#include "test_main.h"

#include <string.h>
#include <stdint.h>

static void init_engine(libospf_engine_t *engine, uint32_t router_id)
{
    libospf_engine_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = router_id;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(engine, &cfg));
}

static void add_v2_interface(libospf_engine_t *engine,
                             libospf_if_id_t *if_id,
                             uint64_t hello_interval_ms,
                             uint64_t dead_interval_ms)
{
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc0000201u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = hello_interval_ms;
    if_cfg.dead_interval_ms = dead_interval_ms;
    if_cfg.rxmt_interval_ms = 5000;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(engine, &if_cfg, if_id));
}

static void init_meta(libospf_rx_meta_t *meta)
{
    memset(meta, 0, sizeof(*meta));
    meta->src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta->src.bytes.ipv4[0] = 192;
    meta->src.bytes.ipv4[1] = 0;
    meta->src.bytes.ipv4[2] = 2;
    meta->src.bytes.ipv4[3] = 2;
    meta->ttl = 1;
}

static void set_test_allocator(alloc_tracker_t *tracker,
                               libospf_allocator_t *allocator)
{
    memset(allocator, 0, sizeof(*allocator));
    allocator->malloc_fn = alloc_tracker_malloc;
    allocator->calloc_fn = alloc_tracker_calloc;
    allocator->realloc_fn = alloc_tracker_realloc;
    allocator->free_fn = alloc_tracker_free;
    allocator->ctx = tracker;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(allocator));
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

static void build_hello_with_intervals(uint16_t hello_interval,
                                       uint32_t dead_interval, uint8_t *buf,
                                       size_t buf_len, size_t *written)
{
    libospf_packet_t pkt;
    size_t consumed = 0;

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2,
                                            fixture_ospfv2_hello_noauth,
                                            sizeof(fixture_ospfv2_hello_noauth),
                                            &consumed));
    pkt.body.hello.hello_interval = hello_interval;
    pkt.body.hello.dead_interval = dead_interval;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    libospf_packet_destroy(&pkt);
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

static void build_ls_request_pair(uint8_t *buf, size_t buf_len,
                                  size_t *written,
                                  const libospf_lsa_t *first,
                                  const libospf_lsa_t *second)
{
    libospf_packet_t pkt;
    libospf_ls_request_entry_t requests[2];

    memset(requests, 0, sizeof(requests));
    requests[0].type = LIBOSPF_LSA_ROUTER;
    requests[0].id = first->id;
    requests[0].adv_router = first->adv_router;
    requests[1].type = LIBOSPF_LSA_ROUTER;
    requests[1].id = second->id;
    requests[1].adv_router = second->adv_router;

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_REQ;
    pkt.raw_type = LIBOSPF_PACKET_LS_REQ;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.body.ls_req.request_count = 2;
    pkt.body.ls_req.requests = requests;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.body.ls_req.request_count = 0;
    pkt.body.ls_req.requests = NULL;
    libospf_packet_destroy(&pkt);
}

static void build_ls_request(uint8_t *buf, size_t buf_len, size_t *written,
                             const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    libospf_ls_request_entry_t request;

    memset(&request, 0, sizeof(request));
    request.type = LIBOSPF_LSA_ROUTER;
    request.id = lsa->id;
    request.adv_router = lsa->adv_router;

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

static void assert_ipv4_addr(const libospf_addr_t *addr, uint8_t a, uint8_t b,
                             uint8_t c, uint8_t d)
{
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, addr->family);
    TEST_ASSERT_EQ_INT(a, addr->bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(b, addr->bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(c, addr->bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(d, addr->bytes.ipv4[3]);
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

static void test_tick_due_hello_queues_packet_and_advances_deadline(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    uint64_t deadline = 0;
    size_t consumed = 0;

    init_engine(&engine, 0x01010101u);
    add_v2_interface(&engine, &if_id, 10000, 40000);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 10000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_HELLO, pkt.type);
    TEST_ASSERT_EQ_INT(0x01010101u, pkt.header.router_id);
    TEST_ASSERT_EQ_INT(0, pkt.header.area_id);
    TEST_ASSERT_EQ_INT(0xffffff00u, pkt.body.hello.network_mask);
    TEST_ASSERT_EQ_INT(10, pkt.body.hello.hello_interval);
    TEST_ASSERT_EQ_INT(40, pkt.body.hello.dead_interval);
    TEST_ASSERT_EQ_INT(1, pkt.body.hello.priority);
    TEST_ASSERT_EQ_SIZE(0, pkt.body.hello.neighbor_count);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_next_deadline(&engine, &deadline));
    TEST_ASSERT_EQ_SIZE(20000, deadline);

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_hello_outgoing_allocates_actual_packet_size(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_outgoing_t out;

    alloc_tracker_reset(&tracker);
    set_test_allocator(&tracker, &allocator);
    init_engine(&engine, 0x01010101u);
    add_v2_interface(&engine, &if_id, 10000, 40000);
    tracker.max_single_allocation = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 10000u));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT(out.len < 128u);
    TEST_ASSERT(tracker.max_single_allocation < 1024u);

    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
    libospf_allocator_reset();
}

static void test_tick_due_ospfv3_hello_uses_configured_source_checksum(void)
{
    static const uint8_t src[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0,
                                    0,    0,    0, 0, 0, 0, 0, 1};
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    libospf_packet_io_context_t ctx;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(if_cfg.tx_src.bytes.ipv6, src, sizeof(src));
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 10000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));

    memset(&ctx, 0, sizeof(ctx));
    ctx.src = if_cfg.tx_src;
    ctx.dst = out.dst;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, out.data, out.len,
                           &consumed));
    TEST_ASSERT_EQ_SIZE(out.len, consumed);
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_HELLO, pkt.type);

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_next_deadline_includes_neighbor_dead_deadline(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth)];
    size_t hello_len = 0;
    uint64_t deadline = 0;

    init_engine(&engine, 0x02020202u);
    add_v2_interface(&engine, &if_id, 60000, 40000);
    init_meta(&meta);
    build_hello_with_intervals(60, 40, hello, sizeof(hello), &hello_len);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_next_deadline(&engine, &deadline));
    TEST_ASSERT_EQ_SIZE(40000, deadline);

    libospf_engine_destroy(&engine);
}

static void test_tick_before_neighbor_dead_deadline_keeps_neighbor_up(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_event_t event;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth)];
    size_t hello_len = 0;

    init_engine(&engine, 0x02020202u);
    add_v2_interface(&engine, &if_id, 60000, 40000);
    init_meta(&meta);
    build_hello_with_intervals(60, 40, hello, sizeof(hello), &hello_len);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 39999));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        TEST_ASSERT(event.type != LIBOSPF_EVENT_NEIGHBOR_STATE ||
                    event.data.neighbor_state.new_state !=
                        LIBOSPF_NEIGHBOR_DOWN);
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);
    libospf_engine_destroy(&engine);
}

static void test_tick_neighbor_dead_deadline_transitions_down(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_event_t event;
    int saw_neighbor_down = 0;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth)];
    size_t hello_len = 0;

    init_engine(&engine, 0x02020202u);
    add_v2_interface(&engine, &if_id, 60000, 40000);
    init_meta(&meta);
    build_hello_with_intervals(60, 40, hello, sizeof(hello), &hello_len);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x01010101u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_INIT &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_DOWN)
            saw_neighbor_down = 1;

        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_neighbor_down);
    libospf_engine_destroy(&engine);
}

static void test_tick_retransmits_only_unacked_ls_request_response_lsa(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t first;
    libospf_lsa_t second;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u + 24u];
    uint8_t request[LIBOSPF_OSPFV2_HEADER_LEN + 24u];
    uint8_t ack[LIBOSPF_OSPFV2_HEADER_LEN + 20u];
    size_t update_len = 0;
    size_t request_len = 0;
    size_t ack_len = 0;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    size_t consumed = 0;

    init_engine(&engine, 0x02020202u);
    add_v2_interface(&engine, &if_id, 10000, 40000);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    build_router_lsa_with_id(&first, 0x01010101u);
    build_router_lsa_with_id(&second, 0x02020202u);
    build_ls_update_pair(update, sizeof(update), &update_len, &first, &second);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    drain_events(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    build_ls_request_pair(request, sizeof(request), &request_len, &first,
                          &second);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, pkt.type);
    TEST_ASSERT_EQ_SIZE(2, pkt.body.ls_update.lsa_count);
    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);

    build_ls_ack(ack, sizeof(ack), &ack_len, &first);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta, ack,
                                                   ack_len));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 5000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    consumed = 0;
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, pkt.type);
    TEST_ASSERT_EQ_SIZE(1, pkt.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(second.id, pkt.body.ls_update.lsas[0].id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    first.body = NULL;
    first.body_len = 0;
    second.body = NULL;
    second.body_len = 0;
    libospf_lsa_destroy(&first);
    libospf_lsa_destroy(&second);
    libospf_engine_destroy(&engine);
}

static void test_tick_retransmits_ls_request_responses_by_destination(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t first;
    libospf_lsa_t second;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u + 24u];
    uint8_t first_request[LIBOSPF_OSPFV2_HEADER_LEN + 12u];
    uint8_t second_request[LIBOSPF_OSPFV2_HEADER_LEN + 12u];
    size_t update_len = 0;
    size_t first_request_len = 0;
    size_t second_request_len = 0;
    libospf_outgoing_t first_out;
    libospf_outgoing_t second_out;
    libospf_outgoing_t extra_out;

    init_engine(&engine, 0x02020202u);
    add_v2_interface(&engine, &if_id, 10000, 40000);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    build_router_lsa_with_id(&first, 0x01010101u);
    build_router_lsa_with_id(&second, 0x02020202u);
    build_ls_update_pair(update, sizeof(update), &update_len, &first, &second);
    build_ls_request(first_request, sizeof(first_request), &first_request_len,
                     &first);
    build_ls_request(second_request, sizeof(second_request),
                     &second_request_len, &second);

    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    drain_events(&engine);
    while (libospf_engine_pop_outgoing(&engine, &extra_out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&extra_out);

    meta.src.bytes.ipv4[3] = 2;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   first_request,
                                                   first_request_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &extra_out));
    libospf_outgoing_destroy(&extra_out);

    meta.src.bytes.ipv4[3] = 3;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   second_request,
                                                   second_request_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &extra_out));
    libospf_outgoing_destroy(&extra_out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 5000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &first_out));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &second_out));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &extra_out));
    assert_ipv4_addr(&first_out.dst, 192, 0, 2, 2);
    assert_ipv4_addr(&second_out.dst, 192, 0, 2, 3);

    libospf_outgoing_destroy(&second_out);
    libospf_outgoing_destroy(&first_out);
    first.body = NULL;
    first.body_len = 0;
    second.body = NULL;
    second.body_len = 0;
    libospf_lsa_destroy(&first);
    libospf_lsa_destroy(&second);
    libospf_engine_destroy(&engine);
}

static void test_tick_sends_due_delayed_lsa_ack(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    size_t consumed = 0;

    init_engine(&engine, 0x02020202u);
    add_v2_interface(&engine, &if_id, 10000, 40000);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    build_router_lsa_with_id(&lsa, 0x01010101u);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    drain_events(&engine);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 1000));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    drain_events(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 1999));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 2000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_ACK, pkt.type);
    TEST_ASSERT_EQ_SIZE(1, pkt.body.ls_ack.lsa_count);
    TEST_ASSERT_EQ_INT(lsa.id, pkt.body.ls_ack.headers[0].id);
    TEST_ASSERT_EQ_INT(lsa.adv_router, pkt.body.ls_ack.headers[0].adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_tick_groups_due_delayed_lsa_acks(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t first;
    libospf_lsa_t second;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u + 24u];
    size_t update_len = 0;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    size_t consumed = 0;

    init_engine(&engine, 0x02020202u);
    add_v2_interface(&engine, &if_id, 10000, 40000);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    build_router_lsa_with_id(&first, 0x01010101u);
    build_router_lsa_with_id(&second, 0x02020202u);
    build_ls_update_pair(update, sizeof(update), &update_len, &first, &second);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    drain_events(&engine);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 1000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    drain_events(&engine);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 2000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_ACK, pkt.type);
    TEST_ASSERT_EQ_SIZE(2, pkt.body.ls_ack.lsa_count);
    TEST_ASSERT_EQ_INT(first.id, pkt.body.ls_ack.headers[0].id);
    TEST_ASSERT_EQ_INT(second.id, pkt.body.ls_ack.headers[1].id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    first.body = NULL;
    first.body_len = 0;
    second.body = NULL;
    second.body_len = 0;
    libospf_lsa_destroy(&first);
    libospf_lsa_destroy(&second);
    libospf_engine_destroy(&engine);
}

static void test_next_deadline_prefers_due_delayed_ack_over_later_timers(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_lsa_t lsa;
    uint8_t update[LIBOSPF_OSPFV2_HEADER_LEN + 4u + 24u];
    size_t update_len = 0;
    libospf_outgoing_t out;
    uint64_t deadline = 0;

    init_engine(&engine, 0x02020202u);
    add_v2_interface(&engine, &if_id, 10000, 40000);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));

    build_router_lsa_with_id(&lsa, 0x01010101u);
    build_ls_update(update, sizeof(update), &update_len, &lsa);
    init_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    drain_events(&engine);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 1000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_next_deadline(&engine, &deadline));
    TEST_ASSERT_EQ_SIZE(2000, deadline);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_engine_tick_ages_and_removes_maxage_lsa_without_retrans(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_lsa_t lsa;
    libospf_lsdb_snapshot_t snapshot;
    uint16_t checksum = 0;

    init_engine(&engine, 0x02020202u);
    add_v2_interface(&engine, &if_id, 10000, 40000);
    build_router_lsa_with_id(&lsa, 0x02020202u);
    lsa.age = 3599u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(&lsa, &checksum));
    lsa.checksum = checksum;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_install_lsa(&engine, if_id, &lsa));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 1000u));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 3000u));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_lsdb_snapshot(&engine, &snapshot));
    TEST_ASSERT_EQ_SIZE(0u, snapshot.count);
    libospf_lsdb_snapshot_destroy(&snapshot);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
    libospf_engine_destroy(&engine);
}

static void test_posix_run_once_without_deadline_is_idle_ok(void)
{
    libospf_engine_t engine;
    libospf_timer_adapter_t adapter;
    uint64_t deadline = 0;

    memset(&adapter, 0, sizeof(adapter));
    init_engine(&engine, 0x03030303u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_timer_adapter_posix_run_once(&adapter, &engine,
                                                            12345));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_next_deadline(&engine, &deadline));

    libospf_engine_destroy(&engine);
}

static void test_self_originated_lsa_refresh_deadline_is_reported(void)
{
    libospf_engine_t engine;
    uint64_t deadline = 0;

    init_engine(&engine, 0x03030303u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_schedule_lsa_refresh(&engine, 1000,
                                                                30000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_next_deadline(&engine, &deadline));
    TEST_ASSERT(deadline == 31000u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 31000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_next_deadline(&engine, &deadline));
    TEST_ASSERT(deadline == 1831000u);

    libospf_engine_destroy(&engine);
}

static void test_self_originated_lsa_refresh_waits_for_min_ls_interval(void)
{
    libospf_engine_t engine;
    uint64_t deadline = 0;

    init_engine(&engine, 0x03030303u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_schedule_lsa_refresh(&engine, 1000,
                                                                1000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 2000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_next_deadline(&engine, &deadline));
    TEST_ASSERT(deadline == 6000u);

    libospf_engine_destroy(&engine);
}

static void test_posix_run_once_rejects_null_arguments(void)
{
    libospf_engine_t engine;
    libospf_timer_adapter_t adapter;

    memset(&adapter, 0, sizeof(adapter));
    init_engine(&engine, 0x03030303u);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_timer_adapter_posix_run_once(NULL, &engine, 0));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_timer_adapter_posix_run_once(&adapter, NULL, 0));

    libospf_engine_destroy(&engine);
}

static void test_posix_run_once_due_deadline_ticks_without_sleep(void)
{
    libospf_engine_t engine;
    libospf_timer_adapter_t adapter;
    libospf_if_id_t if_id = 0;
    libospf_outgoing_t out;

    memset(&adapter, 0, sizeof(adapter));
    init_engine(&engine, 0x03030303u);
    add_v2_interface(&engine, &if_id, 10000, 40000);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_timer_adapter_posix_run_once(&adapter, &engine,
                                                            10000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_posix_sleep_chunk_preserves_small_delay(void)
{
    TEST_ASSERT_EQ_SIZE(1234,
                        libospf_timer_adapter_posix_test_sleep_chunk_ms(1234));
}

static void test_posix_sleep_chunk_clamps_huge_delay(void)
{
    uint64_t chunk = libospf_timer_adapter_posix_test_sleep_chunk_ms(UINT64_MAX);

    TEST_ASSERT(chunk > 0);
    TEST_ASSERT(chunk < UINT64_MAX);
    TEST_ASSERT(chunk <= LIBOSPF_TIMER_ADAPTER_POSIX_MAX_SLEEP_MS);
}

int main(void)
{
    const test_case_t tests[] = {
        {"tick due hello queues packet and advances deadline",
         test_tick_due_hello_queues_packet_and_advances_deadline},
        {"hello outgoing allocates actual packet size",
         test_hello_outgoing_allocates_actual_packet_size},
        {"tick due OSPFv3 hello uses configured source checksum",
         test_tick_due_ospfv3_hello_uses_configured_source_checksum},
        {"next deadline includes neighbor dead deadline",
         test_next_deadline_includes_neighbor_dead_deadline},
        {"tick before neighbor dead deadline keeps neighbor up",
         test_tick_before_neighbor_dead_deadline_keeps_neighbor_up},
        {"tick neighbor dead deadline transitions down",
         test_tick_neighbor_dead_deadline_transitions_down},
        {"tick retransmits only unacked LSRequest response LSA",
         test_tick_retransmits_only_unacked_ls_request_response_lsa},
        {"tick retransmits LSRequest responses by destination",
         test_tick_retransmits_ls_request_responses_by_destination},
        {"tick sends due delayed LSAck", test_tick_sends_due_delayed_lsa_ack},
        {"tick groups due delayed LSAcks",
         test_tick_groups_due_delayed_lsa_acks},
        {"next deadline prefers due delayed ack over later timers",
         test_next_deadline_prefers_due_delayed_ack_over_later_timers},
        {"engine tick ages and removes MaxAge LSA without retrans",
         test_engine_tick_ages_and_removes_maxage_lsa_without_retrans},
        {"posix run once without deadline is idle ok",
         test_posix_run_once_without_deadline_is_idle_ok},
        {"self-originated LSA refresh deadline is reported",
         test_self_originated_lsa_refresh_deadline_is_reported},
        {"self-originated LSA refresh waits for MinLSInterval",
         test_self_originated_lsa_refresh_waits_for_min_ls_interval},
        {"posix run once rejects null arguments",
         test_posix_run_once_rejects_null_arguments},
        {"posix run once due deadline ticks without sleep",
         test_posix_run_once_due_deadline_ticks_without_sleep},
        {"posix sleep chunk preserves small delay",
         test_posix_sleep_chunk_preserves_small_delay},
        {"posix sleep chunk clamps huge delay",
         test_posix_sleep_chunk_clamps_huge_delay},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
