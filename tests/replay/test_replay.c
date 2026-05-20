#include <libospf/engine.h>
#include <libospf/packet.h>

#include "../test_main.h"

#include <stddef.h>
#include <stdint.h>

extern const uint8_t libospf_corpus_ospfv2_hello_from_frr[];
extern const size_t libospf_corpus_ospfv2_hello_from_frr_len;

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
    };
    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
