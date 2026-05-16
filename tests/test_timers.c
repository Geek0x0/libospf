#include <libospf/engine.h>
#include <libospf/event.h>
#include <libospf/packet.h>
#include <libospf/timer_adapter.h>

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

static void test_next_deadline_includes_neighbor_dead_deadline(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint64_t deadline = 0;

    init_engine(&engine, 0x02020202u);
    add_v2_interface(&engine, &if_id, 60000, 40000);
    init_meta(&meta);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, fixture_ospfv2_hello_noauth,
                           sizeof(fixture_ospfv2_hello_noauth)));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_next_deadline(&engine, &deadline));
    TEST_ASSERT_EQ_SIZE(40000, deadline);

    libospf_engine_destroy(&engine);
}

static void test_tick_neighbor_dead_deadline_transitions_down(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_event_t event;

    init_engine(&engine, 0x02020202u);
    add_v2_interface(&engine, &if_id, 60000, 40000);
    init_meta(&meta);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, fixture_ospfv2_hello_noauth,
                           sizeof(fixture_ospfv2_hello_noauth)));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_NEIGHBOR_STATE, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(0x01010101u, event.data.neighbor_state.router_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_INIT,
                       event.data.neighbor_state.old_state);
    TEST_ASSERT_EQ_INT(LIBOSPF_NEIGHBOR_DOWN,
                       event.data.neighbor_state.new_state);

    libospf_event_destroy(&event);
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
        {"next deadline includes neighbor dead deadline",
         test_next_deadline_includes_neighbor_dead_deadline},
        {"tick neighbor dead deadline transitions down",
         test_tick_neighbor_dead_deadline_transitions_down},
        {"posix run once without deadline is idle ok",
         test_posix_run_once_without_deadline_is_idle_ok},
        {"posix sleep chunk clamps huge delay",
         test_posix_sleep_chunk_clamps_huge_delay},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
