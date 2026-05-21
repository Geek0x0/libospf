#include <libospf/engine.h>
#include <libospf/alloc.h>
#include <libospf/auth.h>
#include <libospf/packet.h>

#include "fixtures/alloc_tracker.h"
#include "fixtures/ospf_packets.h"
#include "internal.h"
#include "test_main.h"

#include <string.h>

static const uint8_t test_v3_src[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0,
                                        0,    0,    0, 0, 0, 0, 0, 1};
static const uint8_t test_v3_dst[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0,
                                        0,    0,    0, 0, 0, 0, 0, 5};

static void test_put_u16(uint8_t *buf, uint16_t value)
{
    buf[0] = (uint8_t)(value >> 8);
    buf[1] = (uint8_t)value;
}

static uint16_t test_checksum_v3_pseudo(const uint8_t *buf, size_t len)
{
    uint32_t sum;
    uint8_t pseudo[40];
    size_t i;

    memset(pseudo, 0, sizeof(pseudo));
    memcpy(pseudo, test_v3_src, sizeof(test_v3_src));
    memcpy(pseudo + 16, test_v3_dst, sizeof(test_v3_dst));
    pseudo[34] = (uint8_t)(len >> 8);
    pseudo[35] = (uint8_t)len;
    pseudo[39] = 89;

    sum = 0;
    for (i = 0; i < sizeof(pseudo); i += 2) {
        sum += (uint16_t)(((uint16_t)pseudo[i] << 8) | pseudo[i + 1u]);
        while ((sum >> 16) != 0)
            sum = (sum & 0xffffu) + (sum >> 16);
    }

    for (i = 0; i < len; i += 2) {
        uint8_t high;
        uint8_t low;

        high = (i == 12u || i == 13u) ? 0 : buf[i];
        low = 0;
        if (i + 1u < len)
            low = (i + 1u == 12u || i + 1u == 13u) ? 0 : buf[i + 1u];
        sum += (uint16_t)(((uint16_t)high << 8) | low);
        while ((sum >> 16) != 0)
            sum = (sum & 0xffffu) + (sum >> 16);
    }

    return (uint16_t)(~sum & 0xffffu);
}

static void test_set_v3_pseudo_checksum(uint8_t *buf, size_t len)
{
    test_put_u16(buf + 12, test_checksum_v3_pseudo(buf, len));
}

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

static void test_engine_static_branch_coverage_helper(void)
{
    TEST_ASSERT(libospf_engine_test_static_branch_coverage() > 0u);
    TEST_ASSERT(ospf_interface_test_static_branch_coverage() > 0u);
}

static void assert_initial_interface_state_event(
    libospf_engine_t *engine, libospf_if_id_t if_id,
    libospf_interface_state_t new_state)
{
    libospf_event_t event;

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_DOWN,
                       event.data.interface_state.old_state);
    TEST_ASSERT_EQ_INT(new_state, event.data.interface_state.new_state);
    libospf_event_destroy(&event);
}

static void assert_interface_state_event(
    libospf_engine_t *engine, libospf_if_id_t if_id,
    libospf_interface_state_t old_state, libospf_interface_state_t new_state)
{
    libospf_event_t event;

    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(old_state, event.data.interface_state.old_state);
    TEST_ASSERT_EQ_INT(new_state, event.data.interface_state.new_state);
    libospf_event_destroy(&event);
}

static void assert_no_interface_state_event(libospf_engine_t *engine)
{
    libospf_event_t event;

    libospf_event_init(&event);
    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK) {
        TEST_ASSERT(event.type != LIBOSPF_EVENT_INTERFACE_STATE);
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
}

static void test_p2p_interface_starts_point_to_point(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = {.version = LIBOSPF_VERSION_2,
                                        .type =
                                            LIBOSPF_IF_POINT_TO_POINT};
    libospf_if_id_t if_id = 0;
    libospf_event_t event;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_POINT_TO_POINT);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    libospf_engine_destroy(&engine);
}

static void test_broadcast_interface_starts_waiting(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = {.version = LIBOSPF_VERSION_2,
                                        .type = LIBOSPF_IF_BROADCAST};
    libospf_if_id_t if_id = 0;
    libospf_event_t event;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    libospf_engine_destroy(&engine);
}

static void test_broadcast_waiting_timer_fires_at_dead_interval(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = {.version = LIBOSPF_VERSION_2,
                                        .type = LIBOSPF_IF_BROADCAST,
                                        .priority = 1,
                                        .hello_interval_ms = 10000,
                                        .dead_interval_ms = 40000};
    libospf_if_id_t if_id = 0;
    libospf_event_t event;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 39999));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    assert_interface_state_event(&engine, if_id, LIBOSPF_INTERFACE_WAITING,
                                 LIBOSPF_INTERFACE_DR);

    libospf_engine_destroy(&engine);
}

static void test_interface_event_enqueue_failure_preserves_next_id(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = {.version = LIBOSPF_VERSION_2,
                                        .type =
                                            LIBOSPF_IF_POINT_TO_POINT};
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT_EQ_INT(1, if_id);
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_POINT_TO_POINT);

    alloc_tracker_reset(&tracker);
    tracker.allocs = 1;
    tracker.fail_after = 1;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    libospf_allocator_reset();

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT_EQ_INT(2, if_id);
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_POINT_TO_POINT);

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

static void test_engine_init_rejects_missing_config_and_invalid_mode(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = (libospf_engine_version_mode_t)(LIBOSPF_ENGINE_VERSION_DUAL + 1);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_engine_init(&engine, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_engine_init(&engine, &cfg));
}

static void test_add_interface_rejects_invalid_version_and_type(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = (libospf_version_t)(LIBOSPF_VERSION_3 + 1);
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = (libospf_interface_type_t)(LIBOSPF_IF_VIRTUAL_LINK + 1);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    libospf_engine_destroy(&engine);
}

static void test_add_interface_rejects_excessive_cost(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.cost = 70000;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    libospf_engine_destroy(&engine);
}

static void test_single_version_engine_rejects_other_version_interface(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.tx_src.bytes.ipv6[0] = 0xfe;
    if_cfg.tx_src.bytes.ipv6[1] = 0x80;
    if_cfg.tx_src.bytes.ipv6[15] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    libospf_engine_destroy(&engine);

    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    libospf_engine_destroy(&engine);
}

static void test_add_interface_rejects_invalid_ipv6_prefix_config(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.ipv6_prefix.family = LIBOSPF_ADDR_FAMILY_IPV4;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.tx_src.bytes.ipv6[0] = 0xfe;
    if_cfg.tx_src.bytes.ipv6[1] = 0x80;
    if_cfg.tx_src.bytes.ipv6[15] = 1;
    if_cfg.ipv6_prefix.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.ipv6_prefix_len = 129u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    libospf_engine_destroy(&engine);
}

static void test_ospfv3_interface_rejects_invalid_tx_source(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    if_cfg.tx_src.bytes.ipv4[0] = 192;
    if_cfg.tx_src.bytes.ipv4[2] = 2;
    if_cfg.tx_src.bytes.ipv4[3] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memset(if_cfg.tx_src.bytes.ipv6, 0, sizeof(if_cfg.tx_src.bytes.ipv6));
    if_cfg.tx_src.bytes.ipv6[0] = 0x20;
    if_cfg.tx_src.bytes.ipv6[1] = 0x01;
    if_cfg.tx_src.bytes.ipv6[15] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    memset(if_cfg.tx_src.bytes.ipv6, 0, sizeof(if_cfg.tx_src.bytes.ipv6));
    if_cfg.tx_src.bytes.ipv6[0] = 0xfe;
    if_cfg.tx_src.bytes.ipv6[1] = 0x40;
    if_cfg.tx_src.bytes.ipv6[15] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    libospf_engine_destroy(&engine);
}

static void test_ospfv3_interface_accepts_upper_link_local_tx_source(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if_cfg.tx_src.bytes.ipv6[0] = 0xfe;
    if_cfg.tx_src.bytes.ipv6[1] = 0xbf;
    if_cfg.tx_src.bytes.ipv6[15] = 1;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    TEST_ASSERT(if_id != 0);
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_POINT_TO_POINT);

    libospf_engine_destroy(&engine);
}

static void test_nbma_interface_starts_waiting(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = {.version = LIBOSPF_VERSION_2,
                                        .type = LIBOSPF_IF_NBMA};
    libospf_if_id_t if_id = 0;
    libospf_event_t event;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    libospf_engine_destroy(&engine);
}

static void test_point_to_multipoint_interface_starts_point_to_point(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = {.version = LIBOSPF_VERSION_2,
                                        .type =
                                            LIBOSPF_IF_POINT_TO_MULTIPOINT};
    libospf_if_id_t if_id = 0;
    libospf_event_t event;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_POINT_TO_POINT);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
    libospf_engine_destroy(&engine);
}

static void test_direct_virtual_link_interface_add_is_rejected(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {.version_mode =
                                       LIBOSPF_ENGINE_VERSION_2,
                                   .router_id = 0x02020202u};
    libospf_interface_config_t ifcfg = {.version = LIBOSPF_VERSION_2,
                                        .type = LIBOSPF_IF_VIRTUAL_LINK};
    libospf_if_id_t if_id = 0;
    libospf_event_t event;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));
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
    meta.ttl = 1;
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
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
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
    
    memset(too_long, 0, sizeof(too_long));
    too_long[0] = LIBOSPF_VERSION_2;
    too_long[2] = 0;
    too_long[3] = LIBOSPF_OSPFV2_HEADER_LEN - 1u;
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

static void test_feed_datagram_rejects_oversized_packet(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_event_t event;
    uint8_t *buf;
    size_t len = (size_t)LIBOSPF_MAX_PACKET_LEN + 1u;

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

    buf = libospf_malloc(len);
    TEST_ASSERT(buf != NULL);
    memset(buf, 0, len);
    buf[0] = LIBOSPF_VERSION_2;
    memset(&meta, 0, sizeof(meta));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_engine_feed_datagram(&engine, if_id, &meta, buf,
                                                   len));
    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    libospf_event_destroy(&event);
    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_PACKET_REJECTED, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_2, event.data.packet.version);
    TEST_ASSERT_EQ_SIZE(len, event.data.packet.length);
    libospf_event_destroy(&event);

    libospf_free(buf);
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
    meta->ttl = 1;
}

static void init_test_meta_v3(libospf_rx_meta_t *meta)
{
    memset(meta, 0, sizeof(*meta));
    meta->src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    meta->dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(meta->src.bytes.ipv6, test_v3_src, sizeof(test_v3_src));
    memcpy(meta->dst.bytes.ipv6, test_v3_dst, sizeof(test_v3_dst));
    meta->ttl = 1;
}

static void set_test_tx_src_v3(libospf_interface_config_t *if_cfg)
{
    if_cfg->tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(if_cfg->tx_src.bytes.ipv6, test_v3_src, sizeof(test_v3_src));
}

static void setup_v2_p2p_engine(libospf_engine_t *engine,
                                libospf_if_id_t *if_id)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(engine, &if_cfg, if_id));
}

static void setup_v3_p2p_engine(libospf_engine_t *engine,
                                libospf_if_id_t *if_id)
{
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.instance_id = 0;
    if_cfg.interface_id = 101;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    if_cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(if_cfg.tx_src.bytes.ipv6, test_v3_src, sizeof(test_v3_src));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(engine, &if_cfg, if_id));
}

static int add_test_interface(libospf_engine_t *engine,
                              libospf_version_t version,
                              libospf_if_id_t *if_id)
{
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = version;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if (version == LIBOSPF_VERSION_3)
        set_test_tx_src_v3(&if_cfg);
    return libospf_engine_add_interface(engine, &if_cfg, if_id);
}

static int add_test_interface_type(libospf_engine_t *engine,
                                   libospf_version_t version,
                                   libospf_interface_type_t type,
                                   libospf_if_id_t *if_id)
{
    libospf_interface_config_t if_cfg;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = version;
    if_cfg.type = type;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.mtu = 1500;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if (version == LIBOSPF_VERSION_3)
        set_test_tx_src_v3(&if_cfg);
    return libospf_engine_add_interface(engine, &if_cfg, if_id);
}

static libospf_err_t simple_auth_verifier(
    void *ctx, const libospf_auth_verify_request_t *req)
{
    const uint8_t *expected = ctx;

    if (req == NULL || req->version != LIBOSPF_VERSION_2 ||
        req->packet == NULL ||
        req->packet_len < LIBOSPF_OSPFV2_HEADER_LEN ||
        req->external_security_valid != 0 || req->key_id != 0 ||
        req->sequence != 0 || req->digest_len != 8u ||
        req->digest == NULL)
        return LIBOSPF_ERR_AUTH;

    return libospf_auth_simple_verify(expected, req->digest);
}

typedef struct crypto_auth_expect {
    uint8_t key_id;
    uint32_t sequence;
    const uint8_t *digest;
    size_t digest_len;
} crypto_auth_expect_t;

typedef struct engine_crypto_sign_ctx {
    unsigned int calls;
    size_t packet_len;
} engine_crypto_sign_ctx_t;

static libospf_err_t engine_crypto_signer(void *ctx,
                                          libospf_auth_digest_request_t *req)
{
    engine_crypto_sign_ctx_t *sign_ctx = ctx;

    if (sign_ctx == NULL || req == NULL || req->version != LIBOSPF_VERSION_2 ||
        req->packet == NULL || req->packet_len < LIBOSPF_OSPFV2_HEADER_LEN ||
        req->key == NULL || req->digest == NULL || req->digest_len == 0)
        return LIBOSPF_ERR_INVALID;

    sign_ctx->calls++;
    sign_ctx->packet_len = req->packet_len;
    for (size_t i = 0; i < req->digest_len; i++)
        req->digest[i] = (uint8_t)(0xe0u + i);
    return LIBOSPF_OK;
}

static libospf_err_t crypto_auth_verifier(
    void *ctx, const libospf_auth_verify_request_t *req)
{
    const crypto_auth_expect_t *expected = ctx;

    if (expected == NULL || req == NULL || req->version != LIBOSPF_VERSION_2 ||
        req->packet == NULL || req->packet_len < LIBOSPF_OSPFV2_HEADER_LEN ||
        req->key_id != expected->key_id ||
        req->sequence != expected->sequence ||
        req->digest_len != expected->digest_len || req->digest == NULL)
        return LIBOSPF_ERR_AUTH;
    if (memcmp(req->digest, expected->digest, expected->digest_len) != 0)
        return LIBOSPF_ERR_AUTH;

    return LIBOSPF_OK;
}

static void assert_next_event_is_reject(libospf_engine_t *engine,
                                        libospf_if_id_t if_id)
{
    libospf_event_t ev;
    int saw_reject = 0;

    libospf_event_init(&ev);
    while (libospf_engine_pop_event(engine, &ev) == LIBOSPF_OK) {
        if (ev.type == LIBOSPF_EVENT_PACKET_REJECTED && ev.if_id == if_id)
            saw_reject = 1;
        libospf_event_destroy(&ev);
        libospf_event_init(&ev);
    }

    TEST_ASSERT(saw_reject);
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

static void assert_drained_events_include_neighbor_interface_and_accept(
    libospf_engine_t *engine, libospf_if_id_t if_id, uint32_t router_id,
    libospf_neighbor_state_t old_neighbor_state,
    libospf_neighbor_state_t new_neighbor_state,
    libospf_interface_state_t old_interface_state,
    libospf_interface_state_t new_interface_state)
{
    libospf_event_t ev;
    int saw_neighbor = 0;
    int saw_interface = 0;
    int saw_accept = 0;

    libospf_event_init(&ev);
    while (libospf_engine_pop_event(engine, &ev) == LIBOSPF_OK) {
        if (ev.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            ev.if_id == if_id &&
            ev.data.neighbor_state.router_id == router_id &&
            ev.data.neighbor_state.old_state == old_neighbor_state &&
            ev.data.neighbor_state.new_state == new_neighbor_state)
            saw_neighbor = 1;

        if (ev.type == LIBOSPF_EVENT_INTERFACE_STATE &&
            ev.if_id == if_id &&
            ev.data.interface_state.old_state == old_interface_state &&
            ev.data.interface_state.new_state == new_interface_state)
            saw_interface = 1;

        if (ev.type == LIBOSPF_EVENT_PACKET_ACCEPTED && ev.if_id == if_id)
            saw_accept = 1;

        libospf_event_destroy(&ev);
        libospf_event_init(&ev);
    }

    TEST_ASSERT(saw_neighbor);
    TEST_ASSERT(saw_interface);
    TEST_ASSERT(saw_accept);
}

static void assert_drained_events_include_neighbor_state(
    libospf_engine_t *engine, libospf_if_id_t if_id, uint32_t router_id,
    libospf_neighbor_state_t old_state, libospf_neighbor_state_t new_state)
{
    libospf_event_t ev;
    int saw_neighbor = 0;

    libospf_event_init(&ev);
    while (libospf_engine_pop_event(engine, &ev) == LIBOSPF_OK) {
        if (ev.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            ev.if_id == if_id &&
            ev.data.neighbor_state.router_id == router_id &&
            ev.data.neighbor_state.old_state == old_state &&
            ev.data.neighbor_state.new_state == new_state)
            saw_neighbor = 1;

        libospf_event_destroy(&ev);
        libospf_event_init(&ev);
    }

    TEST_ASSERT(saw_neighbor);
}

static int drain_events_saw_neighbor_state(
    libospf_engine_t *engine, libospf_if_id_t if_id, uint32_t router_id,
    libospf_neighbor_state_t old_state, libospf_neighbor_state_t new_state)
{
    libospf_event_t ev;
    int saw_neighbor = 0;

    libospf_event_init(&ev);
    while (libospf_engine_pop_event(engine, &ev) == LIBOSPF_OK) {
        if (ev.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            ev.if_id == if_id &&
            ev.data.neighbor_state.router_id == router_id &&
            ev.data.neighbor_state.old_state == old_state &&
            ev.data.neighbor_state.new_state == new_state)
            saw_neighbor = 1;

        libospf_event_destroy(&ev);
        libospf_event_init(&ev);
    }

    return saw_neighbor;
}

static int drain_events_saw_neighbor_down(libospf_engine_t *engine,
                                          libospf_if_id_t if_id,
                                          uint32_t router_id)
{
    libospf_event_t ev;
    int saw_neighbor_down = 0;

    libospf_event_init(&ev);
    while (libospf_engine_pop_event(engine, &ev) == LIBOSPF_OK) {
        if (ev.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            ev.if_id == if_id &&
            ev.data.neighbor_state.router_id == router_id &&
            ev.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_DOWN)
            saw_neighbor_down = 1;

        libospf_event_destroy(&ev);
        libospf_event_init(&ev);
    }

    return saw_neighbor_down;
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
    uint8_t hello[sizeof(fixture_ospfv3_hello)];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_3, &if_id));

    memcpy(hello, fixture_ospfv3_hello, sizeof(hello));
    test_set_v3_pseudo_checksum(hello, sizeof(hello));
    init_test_meta_v3(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, sizeof(hello)));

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
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint32_t *neighbors;
    uint8_t v3_fixture[128];
    const uint8_t *parse_fixture = fixture;
    size_t consumed = 0;

    if (version == LIBOSPF_VERSION_3) {
        TEST_ASSERT(fixture_len <= sizeof(v3_fixture));
        memcpy(v3_fixture, fixture, fixture_len);
        test_set_v3_pseudo_checksum(v3_fixture, fixture_len);
        parse_fixture = v3_fixture;
        memset(&ctx, 0, sizeof(ctx));
        ctx.src.family = LIBOSPF_ADDR_FAMILY_IPV6;
        ctx.dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
        memcpy(ctx.src.bytes.ipv6, test_v3_src, sizeof(test_v3_src));
        memcpy(ctx.dst.bytes.ipv6, test_v3_dst, sizeof(test_v3_dst));
    }

    libospf_packet_init(&pkt);
    if (version == LIBOSPF_VERSION_3)
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_parse_with_context(
                               &pkt, version, &ctx, parse_fixture, fixture_len,
                               &consumed));
    else
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_parse(&pkt, version, parse_fixture,
                                                fixture_len, &consumed));
    neighbors = libospf_malloc(sizeof(*neighbors));
    TEST_ASSERT(neighbors != NULL);
    neighbors[0] = neighbor_id;
    pkt.body.hello.neighbor_count = 1;
    pkt.body.hello.neighbors = neighbors;
    if (version == LIBOSPF_VERSION_3)
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_write_with_context(&pkt, &ctx, buf,
                                                             buf_len,
                                                             written));
    else
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_write(&pkt, buf, buf_len, written));
    libospf_packet_destroy(&pkt);
}

static uint16_t test_ospf_checksum(uint8_t *buf, size_t len)
{
    uint32_t sum = 0;

    buf[12] = 0;
    buf[13] = 0;
    for (size_t i = 0; i < len; i += 2u) {
        uint16_t word = (uint16_t)buf[i] << 8;
        if (i + 1u < len)
            word |= buf[i + 1u];
        sum += word;
        while ((sum >> 16) != 0)
            sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xffffu);
}

static void put_u16(uint8_t *buf, uint16_t value)
{
    buf[0] = (uint8_t)(value >> 8);
    buf[1] = (uint8_t)value;
}

static void put_u32(uint8_t *buf, uint32_t value)
{
    buf[0] = (uint8_t)(value >> 24);
    buf[1] = (uint8_t)(value >> 16);
    buf[2] = (uint8_t)(value >> 8);
    buf[3] = (uint8_t)value;
}

static void build_hello_from_router_with_mask(
    libospf_version_t version, const uint8_t *fixture, size_t fixture_len,
    uint32_t router_id, uint32_t neighbor_id, uint32_t network_mask,
    uint8_t priority, uint32_t dr, uint32_t bdr, uint8_t *buf, size_t buf_len,
    size_t *written)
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
    pkt.header.router_id = router_id;
    pkt.body.hello.network_mask = network_mask;
    pkt.body.hello.priority = priority;
    pkt.body.hello.designated_router = dr;
    pkt.body.hello.backup_designated_router = bdr;
    pkt.body.hello.neighbor_count = 1;
    pkt.body.hello.neighbors = neighbors;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    libospf_packet_destroy(&pkt);
}

static void build_hello_from_router(libospf_version_t version,
                                    const uint8_t *fixture,
                                    size_t fixture_len, uint32_t router_id,
                                    uint32_t neighbor_id, uint8_t priority,
                                    uint32_t dr, uint32_t bdr, uint8_t *buf,
                                    size_t buf_len, size_t *written)
{
    build_hello_from_router_with_mask(version, fixture, fixture_len, router_id,
                                      neighbor_id, 0xffffff00u, priority, dr,
                                      bdr, buf, buf_len, written);
}

static void build_v2_hello_packet(uint8_t *buf, size_t buf_len,
                                  uint32_t router_id, uint32_t neighbor_id,
                                  size_t *written)
{
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), router_id,
                            neighbor_id, 1, 0, 0, buf, buf_len, written);
}

static void build_hello_from_router_without_neighbors(
    libospf_version_t version, const uint8_t *fixture, size_t fixture_len,
    uint32_t router_id, uint8_t priority, uint32_t dr, uint32_t bdr,
    uint8_t *buf, size_t buf_len, size_t *written)
{
    libospf_packet_t pkt;
    size_t consumed = 0;

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, version, fixture,
                                            fixture_len, &consumed));
    pkt.header.router_id = router_id;
    pkt.body.hello.priority = priority;
    pkt.body.hello.designated_router = dr;
    pkt.body.hello.backup_designated_router = bdr;
    pkt.body.hello.neighbor_count = 0;
    pkt.body.hello.neighbors = NULL;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    libospf_packet_destroy(&pkt);
}

static void test_engine_rejects_unknown_ospfv2_packet_type(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_rx_meta_t meta;
    libospf_if_id_t if_id = 0;
    libospf_event_t event;
    uint8_t packet[LIBOSPF_OSPFV2_HEADER_LEN];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.rxmt_interval_ms = 5000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));
    libospf_event_init(&event);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    libospf_event_destroy(&event);

    memset(&meta, 0, sizeof(meta));
    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.src.bytes.ipv4[0] = 192;
    meta.src.bytes.ipv4[1] = 0;
    meta.src.bytes.ipv4[2] = 2;
    meta.src.bytes.ipv4[3] = 2;
    meta.dst.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.dst.bytes.ipv4[0] = 224;
    meta.dst.bytes.ipv4[3] = 5;
    meta.ttl = 1;

    memset(packet, 0, sizeof(packet));
    packet[0] = LIBOSPF_VERSION_2;
    packet[1] = 99u;
    put_u16(packet + 2, sizeof(packet));
    put_u32(packet + 4, 0x02020202u);
    put_u32(packet + 8, 0);
    put_u16(packet + 12, test_ospf_checksum(packet, sizeof(packet)));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   packet, sizeof(packet)));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_PACKET_REJECTED, event.type);
    libospf_event_destroy(&event);

    libospf_engine_destroy(&engine);
}

static void build_v3_hello_from_router(uint32_t router_id,
                                       uint32_t neighbor_id, uint8_t priority,
                                       uint32_t dr, uint32_t bdr,
                                       uint8_t *buf, size_t buf_len,
                                       size_t *written)
{
    libospf_packet_io_context_t ctx;
    libospf_packet_t pkt;
    uint32_t *neighbors;
    uint8_t fixture[sizeof(fixture_ospfv3_hello)];
    size_t consumed = 0;

    memcpy(fixture, fixture_ospfv3_hello, sizeof(fixture));
    test_set_v3_pseudo_checksum(fixture, sizeof(fixture));
    memset(&ctx, 0, sizeof(ctx));
    ctx.src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    ctx.dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(ctx.src.bytes.ipv6, test_v3_src, sizeof(test_v3_src));
    memcpy(ctx.dst.bytes.ipv6, test_v3_dst, sizeof(test_v3_dst));

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse_with_context(
                           &pkt, LIBOSPF_VERSION_3, &ctx, fixture,
                           sizeof(fixture), &consumed));
    neighbors = libospf_malloc(sizeof(*neighbors));
    TEST_ASSERT(neighbors != NULL);
    neighbors[0] = neighbor_id;
    pkt.header.router_id = router_id;
    pkt.body.hello.priority = priority;
    pkt.body.hello.designated_router = dr;
    pkt.body.hello.backup_designated_router = bdr;
    pkt.body.hello.neighbor_count = 1;
    pkt.body.hello.neighbors = neighbors;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write_with_context(&pkt, &ctx, buf,
                                                         buf_len, written));
    libospf_packet_destroy(&pkt);
}

static void build_v3_hello_packet(uint8_t *buf, size_t buf_len,
                                  uint32_t router_id,
                                  libospf_rx_meta_t *meta, size_t *written)
{
    build_v3_hello_from_router(router_id, 0x01010101u, 1, 0, 0, buf,
                               buf_len, written);
    memset(meta, 0, sizeof(*meta));
    meta->src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    meta->dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(meta->src.bytes.ipv6, test_v3_src, sizeof(test_v3_src));
    memcpy(meta->dst.bytes.ipv6, test_v3_dst, sizeof(test_v3_dst));
    meta->ttl = 1;
}

static void test_engine_rejects_wrong_ospf_ttl(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[64];
    size_t hello_len = 0;

    setup_v2_p2p_engine(&engine, &if_id);
    build_v2_hello_packet(hello, sizeof(hello), 0x02020202u, 0, &hello_len);

    memset(&meta, 0, sizeof(meta));
    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.src.bytes.ipv4[0] = 192;
    meta.src.bytes.ipv4[2] = 2;
    meta.src.bytes.ipv4[3] = 2;
    meta.dst.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.dst.bytes.ipv4[0] = 224;
    meta.dst.bytes.ipv4[3] = 5;
    meta.ttl = 2;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));

    libospf_engine_destroy(&engine);
}

static void test_engine_rejects_ospfv3_non_link_local_source(void)
{
    libospf_engine_t engine;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[80];
    size_t hello_len = 0;

    setup_v3_p2p_engine(&engine, &if_id);
    build_v3_hello_packet(hello, sizeof(hello), 0x02020202u, &meta,
                          &hello_len);

    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memset(meta.src.bytes.ipv6, 0, sizeof(meta.src.bytes.ipv6));
    meta.src.bytes.ipv6[0] = 0x20;
    meta.src.bytes.ipv6[1] = 0x01;
    meta.src.bytes.ipv6[15] = 1;
    meta.ttl = 1;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));

    libospf_engine_destroy(&engine);
}

static void test_neighbor_hello_refreshes_inactivity_deadline(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[64];
    size_t hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_POINT_TO_POINT);

    build_hello_with_neighbor(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                              sizeof(fixture_ospfv2_hello_noauth),
                              cfg.router_id, hello, sizeof(hello),
                              &hello_len);
    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_TWO_WAY,
        LIBOSPF_NEIGHBOR_EXSTART);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 39999));
    TEST_ASSERT(!drain_events_saw_neighbor_down(&engine, if_id, 0x01010101u));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    TEST_ASSERT(!drain_events_saw_neighbor_down(&engine, if_id, 0x01010101u));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    TEST_ASSERT(!drain_events_saw_neighbor_down(&engine, if_id, 0x01010101u));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 79998));
    TEST_ASSERT(!drain_events_saw_neighbor_down(&engine, if_id, 0x01010101u));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 79999));
    TEST_ASSERT(drain_events_saw_neighbor_state(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_EXSTART,
        LIBOSPF_NEIGHBOR_DOWN));

    libospf_engine_destroy(&engine);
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
    uint8_t initial_hello[sizeof(fixture_ospfv3_hello)];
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

    memcpy(initial_hello, fixture_ospfv3_hello, sizeof(initial_hello));
    test_set_v3_pseudo_checksum(initial_hello, sizeof(initial_hello));
    init_test_meta_v3(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   initial_hello,
                                                   sizeof(initial_hello)));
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

static void test_feed_ospfv2_hello_omitting_us_regresses_two_way_to_init(void)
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

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, fixture_ospfv2_hello_noauth,
                           sizeof(fixture_ospfv2_hello_noauth)));
    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_TWO_WAY,
        LIBOSPF_NEIGHBOR_INIT);

    libospf_engine_destroy(&engine);
}

static void test_point_to_point_two_way_starts_exstart_and_initial_db_desc(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_event_t ev;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    uint8_t hello[64];
    size_t hello_len = 0;
    size_t consumed = 0;
    int saw_exstart = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface_type(&engine, LIBOSPF_VERSION_2,
                                               LIBOSPF_IF_POINT_TO_POINT,
                                               &if_id));
    build_hello_with_neighbor(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                              sizeof(fixture_ospfv2_hello_noauth),
                              cfg.router_id, hello, sizeof(hello),
                              &hello_len);
    init_test_meta(&meta);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, fixture_ospfv2_hello_noauth,
                           sizeof(fixture_ospfv2_hello_noauth)));
    while (libospf_engine_pop_event(&engine, &ev) == LIBOSPF_OK)
        libospf_event_destroy(&ev);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    libospf_event_init(&ev);
    while (libospf_engine_pop_event(&engine, &ev) == LIBOSPF_OK) {
        if (ev.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            ev.if_id == if_id &&
            ev.data.neighbor_state.router_id == 0x01010101u &&
            ev.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_TWO_WAY &&
            ev.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXSTART)
            saw_exstart = 1;
        libospf_event_destroy(&ev);
        libospf_event_init(&ev);
    }
    TEST_ASSERT(saw_exstart);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, pkt.type);
    TEST_ASSERT_EQ_INT(0x07u, pkt.body.db_desc.flags);
    TEST_ASSERT(pkt.body.db_desc.sequence != 0u);
    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_hello_advertises_elected_dr(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    uint8_t hello[64];
    size_t hello_len = 0;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336401u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0, 0, hello, sizeof(hello),
                            &hello_len);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    do {
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_engine_pop_outgoing(&engine, &out));

        libospf_packet_init(&pkt);
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_parse(&pkt, LIBOSPF_VERSION_2,
                                                out.data, out.len,
                                                &consumed));
        if (pkt.type != LIBOSPF_PACKET_HELLO) {
            libospf_packet_destroy(&pkt);
            libospf_outgoing_destroy(&out);
            consumed = 0;
        }
    } while (pkt.type != LIBOSPF_PACKET_HELLO);
    TEST_ASSERT_EQ_INT(0xc0000201u, pkt.body.hello.designated_router);
    TEST_ASSERT_EQ_INT(0xc6336401u, pkt.body.hello.backup_designated_router);

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_broadcast_dr_election_promotes_declared_bdr(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    uint8_t hello[64];
    size_t hello_len = 0;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0, 0x02020202u, hello,
                            sizeof(hello), &hello_len);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 10000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(0xc0000201u, pkt.body.hello.designated_router);
    TEST_ASSERT_EQ_INT(0xc6336403u, pkt.body.hello.backup_designated_router);

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_broadcast_priority_zero_elects_no_dr_or_bdr(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    uint8_t hello[64];
    size_t hello_len = 0;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 0, 0, 0, hello, sizeof(hello),
                            &hello_len);
    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    assert_interface_state_event(&engine, if_id, LIBOSPF_INTERFACE_WAITING,
                                 LIBOSPF_INTERFACE_DROTHER);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(0u, pkt.body.hello.designated_router);
    TEST_ASSERT_EQ_INT(0u, pkt.body.hello.backup_designated_router);

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_broadcast_declared_dr_sticks_over_higher_priority(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    uint8_t dr_hello[64];
    uint8_t challenger_hello[64];
    size_t dr_hello_len = 0;
    size_t challenger_hello_len = 0;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0x02020202u, 0, dr_hello,
                            sizeof(dr_hello), &dr_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x04040404u,
                            cfg.router_id, 100, 0, 0, challenger_hello,
                            sizeof(challenger_hello),
                            &challenger_hello_len);
    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   dr_hello, dr_hello_len));
    assert_drained_events_include_neighbor_interface_and_accept(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT, LIBOSPF_INTERFACE_WAITING,
        LIBOSPF_INTERFACE_BACKUP);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, challenger_hello,
                           challenger_hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x04040404u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 10000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(0xc0000201u, pkt.body.hello.designated_router);
    TEST_ASSERT_EQ_INT(0xc6336403u, pkt.body.hello.backup_designated_router);

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_broadcast_declared_bdr_sticks_over_higher_priority(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    uint8_t dr_hello[64];
    uint8_t bdr_hello[64];
    uint8_t challenger_hello[64];
    size_t dr_hello_len = 0;
    size_t bdr_hello_len = 0;
    size_t challenger_hello_len = 0;
    size_t i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336401u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0x02020202u, 0, dr_hello,
                            sizeof(dr_hello), &dr_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x03030303u,
                            cfg.router_id, 1, 0, 0x03030303u, bdr_hello,
                            sizeof(bdr_hello), &bdr_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x04040404u,
                            cfg.router_id, 100, 0, 0, challenger_hello,
                            sizeof(challenger_hello),
                            &challenger_hello_len);

    init_test_meta(&meta);
    meta.src.bytes.ipv4[3] = 2;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   dr_hello, dr_hello_len));

    meta.src.bytes.ipv4[3] = 3;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   bdr_hello, bdr_hello_len));

    meta.src.bytes.ipv4[3] = 4;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, challenger_hello,
                           challenger_hello_len));

    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_WAITING;
    iface->designated_router = 0;
    iface->backup_designated_router = 0;
    for (i = 0; i < impl->neighbor_count; i++)
        impl->neighbors[i].state = LIBOSPF_NEIGHBOR_TWO_WAY;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_interface_recalculate_dr(impl, iface));
    TEST_ASSERT_EQ_INT(0x02020202u, iface->designated_router);
    TEST_ASSERT_EQ_INT(0x03030303u, iface->backup_designated_router);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_self_declared_dr_is_not_bdr_candidate(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    uint8_t high_dr_hello[64];
    uint8_t losing_dr_hello[64];
    uint8_t bdr_candidate_hello[64];
    size_t high_dr_hello_len = 0;
    size_t losing_dr_hello_len = 0;
    size_t bdr_candidate_hello_len = 0;
    size_t i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336401u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x05050505u,
                            cfg.router_id, 100, 0x05050505u, 0,
                            high_dr_hello, sizeof(high_dr_hello),
                            &high_dr_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x04040404u,
                            cfg.router_id, 90, 0x04040404u, 0,
                            losing_dr_hello, sizeof(losing_dr_hello),
                            &losing_dr_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x03030303u,
                            cfg.router_id, 10, 0, 0, bdr_candidate_hello,
                            sizeof(bdr_candidate_hello),
                            &bdr_candidate_hello_len);

    init_test_meta(&meta);
    meta.src.bytes.ipv4[3] = 5;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   high_dr_hello,
                                                   high_dr_hello_len));
    meta.src.bytes.ipv4[3] = 4;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   losing_dr_hello,
                                                   losing_dr_hello_len));
    meta.src.bytes.ipv4[3] = 3;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, bdr_candidate_hello,
                           bdr_candidate_hello_len));

    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_WAITING;
    iface->designated_router = 0;
    iface->backup_designated_router = 0;
    for (i = 0; i < impl->neighbor_count; i++)
        impl->neighbors[i].state = LIBOSPF_NEIGHBOR_TWO_WAY;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_interface_recalculate_dr(impl, iface));
    TEST_ASSERT_EQ_INT(0x05050505u, iface->designated_router);
    TEST_ASSERT_EQ_INT(0x03030303u, iface->backup_designated_router);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_local_self_declared_dr_is_not_bdr_candidate(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    uint8_t high_dr_hello[64];
    uint8_t bdr_candidate_hello[64];
    size_t high_dr_hello_len = 0;
    size_t bdr_candidate_hello_len = 0;
    size_t i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336401u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 90;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x05050505u,
                            cfg.router_id, 100, 0x05050505u, 0,
                            high_dr_hello, sizeof(high_dr_hello),
                            &high_dr_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x03030303u,
                            cfg.router_id, 10, 0, 0, bdr_candidate_hello,
                            sizeof(bdr_candidate_hello),
                            &bdr_candidate_hello_len);

    init_test_meta(&meta);
    meta.src.bytes.ipv4[3] = 5;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   high_dr_hello,
                                                   high_dr_hello_len));
    meta.src.bytes.ipv4[3] = 3;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, bdr_candidate_hello,
                           bdr_candidate_hello_len));

    impl = (ospf_engine_impl_t *)engine.impl;
    iface = &impl->interfaces[0];
    iface->state = LIBOSPF_INTERFACE_WAITING;
    iface->designated_router = cfg.router_id;
    iface->backup_designated_router = 0;
    for (i = 0; i < impl->neighbor_count; i++)
        impl->neighbors[i].state = LIBOSPF_NEIGHBOR_TWO_WAY;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_interface_recalculate_dr(impl, iface));
    TEST_ASSERT_EQ_INT(0x05050505u, iface->designated_router);
    TEST_ASSERT_EQ_INT(0x03030303u, iface->backup_designated_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_DROTHER, iface->state);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_bdr_fallback_chooses_later_better_candidate(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    uint8_t first_hello[64];
    uint8_t dr_hello[64];
    uint8_t bdr_hello[64];
    size_t first_hello_len = 0;
    size_t dr_hello_len = 0;
    size_t bdr_hello_len = 0;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336401u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0, 0, first_hello,
                            sizeof(first_hello), &first_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x03030303u,
                            cfg.router_id, 100, 0, 0, dr_hello,
                            sizeof(dr_hello), &dr_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x04040404u,
                            cfg.router_id, 50, 0, 0, bdr_hello,
                            sizeof(bdr_hello), &bdr_hello_len);

    init_test_meta(&meta);
    meta.src.bytes.ipv4[3] = 2;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   first_hello,
                                                   first_hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    meta.src.bytes.ipv4[3] = 3;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   dr_hello, dr_hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x03030303u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    meta.src.bytes.ipv4[3] = 4;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   bdr_hello, bdr_hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x04040404u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    assert_interface_state_event(&engine, if_id, LIBOSPF_INTERFACE_WAITING,
                                 LIBOSPF_INTERFACE_DROTHER);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(0xc0000203u, pkt.body.hello.designated_router);
    TEST_ASSERT_EQ_INT(0xc0000204u, pkt.body.hello.backup_designated_router);

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_broadcast_declared_dr_by_ipv4_address_starts_adjacency(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    uint8_t hello[64];
    size_t hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0xc0000202u, 0, hello,
                            sizeof(hello), &hello_len);
    init_test_meta(&meta);
    meta.src.bytes.ipv4[3] = 2;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_TWO_WAY,
        LIBOSPF_NEIGHBOR_EXSTART);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_local_dr_starts_adjacency(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    uint8_t hello[64];
    size_t hello_len = 0;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    assert_interface_state_event(&engine, if_id, LIBOSPF_INTERFACE_WAITING,
                                 LIBOSPF_INTERFACE_DR);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);

    build_hello_with_neighbor(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                              sizeof(fixture_ospfv2_hello_noauth),
                              cfg.router_id, hello, sizeof(hello),
                              &hello_len);
    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_TWO_WAY,
        LIBOSPF_NEIGHBOR_EXSTART);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, pkt.type);

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_broadcast_local_backup_starts_adjacency(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    uint8_t hello[64];
    size_t hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0, 0x02020202u, hello,
                            sizeof(hello), &hello_len);
    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_interface_and_accept(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT, LIBOSPF_INTERFACE_WAITING,
        LIBOSPF_INTERFACE_BACKUP);

    build_hello_with_neighbor(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                              sizeof(fixture_ospfv2_hello_noauth),
                              cfg.router_id, hello, sizeof(hello),
                              &hello_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_TWO_WAY,
        LIBOSPF_NEIGHBOR_EXSTART);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_backup_starts_adjacency_with_later_bdr_hello(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    uint8_t dr_hello[64];
    uint8_t bdr_hello[64];
    size_t dr_hello_len = 0;
    size_t bdr_hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0x02020202u, 0, dr_hello,
                            sizeof(dr_hello), &dr_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x04040404u,
                            cfg.router_id, 1, 0, 0x04040404u, bdr_hello,
                            sizeof(bdr_hello), &bdr_hello_len);
    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   dr_hello, dr_hello_len));
    assert_drained_events_include_neighbor_interface_and_accept(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT, LIBOSPF_INTERFACE_WAITING,
        LIBOSPF_INTERFACE_BACKUP);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   bdr_hello, bdr_hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x04040404u, LIBOSPF_NEIGHBOR_TWO_WAY,
        LIBOSPF_NEIGHBOR_EXSTART);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_backup_ignores_later_bdr_recalculation(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t dr_hello[64];
    uint8_t bdr_hello[64];
    size_t dr_hello_len = 0;
    size_t bdr_hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0x02020202u, 0, dr_hello,
                            sizeof(dr_hello), &dr_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x04040404u,
                            cfg.router_id, 1, 0, 0x04040404u, bdr_hello,
                            sizeof(bdr_hello), &bdr_hello_len);
    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   dr_hello, dr_hello_len));
    assert_drained_events_include_neighbor_interface_and_accept(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT, LIBOSPF_INTERFACE_WAITING,
        LIBOSPF_INTERFACE_BACKUP);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   bdr_hello, bdr_hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x04040404u, LIBOSPF_NEIGHBOR_TWO_WAY,
        LIBOSPF_NEIGHBOR_EXSTART);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_drothers_remain_two_way(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    libospf_event_t ev;
    uint8_t dr_hello[64];
    uint8_t bdr_hello[64];
    uint8_t drother_hello[64];
    size_t dr_hello_len = 0;
    size_t bdr_hello_len = 0;
    size_t drother_hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0x02020202u, 0, dr_hello,
                            sizeof(dr_hello), &dr_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x04040404u,
                            cfg.router_id, 100, 0, 0, bdr_hello,
                            sizeof(bdr_hello), &bdr_hello_len);
    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   bdr_hello, bdr_hello_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   dr_hello, dr_hello_len));
    while (libospf_engine_pop_event(&engine, &ev) == LIBOSPF_OK)
        libospf_event_destroy(&ev);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x01010101u,
                            cfg.router_id, 1, 0, 0, drother_hello,
                            sizeof(drother_hello), &drother_hello_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   drother_hello,
                                                   drother_hello_len));
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_INIT,
        LIBOSPF_NEIGHBOR_TWO_WAY);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_broadcast_drother_ignores_stale_bdr_for_priority_zero_neighbor(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    libospf_event_t ev;
    uint8_t dr_hello[64];
    uint8_t bdr_hello[64];
    uint8_t lost_two_way_hello[64];
    uint8_t priority_zero_hello[64];
    size_t dr_hello_len = 0;
    size_t bdr_hello_len = 0;
    size_t lost_two_way_hello_len = 0;
    size_t priority_zero_hello_len = 0;
    int saw_init = 0;
    int saw_two_way = 0;
    int saw_exstart = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 0;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x04040404u,
                            cfg.router_id, 100, 0, 0, dr_hello,
                            sizeof(dr_hello), &dr_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 50, 0, 0, bdr_hello,
                            sizeof(bdr_hello), &bdr_hello_len);

    init_test_meta(&meta);
    meta.src.bytes.ipv4[3] = 4;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   dr_hello, dr_hello_len));
    meta.src.bytes.ipv4[3] = 2;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   bdr_hello, bdr_hello_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    while (libospf_engine_pop_event(&engine, &ev) == LIBOSPF_OK)
        libospf_event_destroy(&ev);
    while (libospf_engine_pop_outgoing(&engine, &out) == LIBOSPF_OK)
        libospf_outgoing_destroy(&out);

    build_hello_from_router_without_neighbors(
        LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
        sizeof(fixture_ospfv2_hello_noauth), 0x02020202u, 0, 0, 0,
        lost_two_way_hello, sizeof(lost_two_way_hello),
        &lost_two_way_hello_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, lost_two_way_hello,
                           lost_two_way_hello_len));
    libospf_event_init(&ev);
    while (libospf_engine_pop_event(&engine, &ev) == LIBOSPF_OK) {
        if (ev.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            ev.if_id == if_id &&
            ev.data.neighbor_state.router_id == 0x02020202u &&
            ev.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_INIT)
            saw_init = 1;
        libospf_event_destroy(&ev);
        libospf_event_init(&ev);
    }
    TEST_ASSERT(saw_init);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 0, 0, 0, priority_zero_hello,
                            sizeof(priority_zero_hello),
                            &priority_zero_hello_len);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, priority_zero_hello,
                           priority_zero_hello_len));

    libospf_event_init(&ev);
    while (libospf_engine_pop_event(&engine, &ev) == LIBOSPF_OK) {
        if (ev.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            ev.if_id == if_id &&
            ev.data.neighbor_state.router_id == 0x02020202u) {
            if (ev.data.neighbor_state.old_state ==
                    LIBOSPF_NEIGHBOR_INIT &&
                ev.data.neighbor_state.new_state ==
                    LIBOSPF_NEIGHBOR_TWO_WAY)
                saw_two_way = 1;
            if (ev.data.neighbor_state.new_state ==
                LIBOSPF_NEIGHBOR_EXSTART)
                saw_exstart = 1;
        }
        libospf_event_destroy(&ev);
        libospf_event_init(&ev);
    }
    TEST_ASSERT(saw_two_way);
    TEST_ASSERT(!saw_exstart);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    libospf_engine_destroy(&engine);
}

static void test_broadcast_hello_without_dr_or_bdr_keeps_waiting(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[64];
    size_t hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0, 0, hello, sizeof(hello),
                            &hello_len);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_no_interface_state_event(&engine);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_backup_seen_leaves_waiting(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[64];
    size_t hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0, 0x02020202u, hello,
                            sizeof(hello), &hello_len);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_interface_and_accept(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT, LIBOSPF_INTERFACE_WAITING,
        LIBOSPF_INTERFACE_BACKUP);

    libospf_engine_destroy(&engine);
}

static void test_broadcast_backup_seen_after_waiting_does_not_recalculate(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t first_hello[64];
    uint8_t challenger_hello[64];
    size_t first_hello_len = 0;
    size_t challenger_hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            cfg.router_id, 1, 0, 0x02020202u, first_hello,
                            sizeof(first_hello), &first_hello_len);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x04040404u,
                            cfg.router_id, 100, 0, 0x04040404u,
                            challenger_hello, sizeof(challenger_hello),
                            &challenger_hello_len);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   first_hello,
                                                   first_hello_len));
    assert_drained_events_include_neighbor_interface_and_accept(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT, LIBOSPF_INTERFACE_WAITING,
        LIBOSPF_INTERFACE_BACKUP);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, challenger_hello,
                           challenger_hello_len));
    assert_no_interface_state_event(&engine);

    libospf_engine_destroy(&engine);
}

static void test_ospfv3_broadcast_hello_with_dr_leaves_waiting(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[64];
    size_t hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_3, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);
    build_v3_hello_from_router(0x02020202u, cfg.router_id, 1, 1u, 0,
                               hello, sizeof(hello), &hello_len);

    init_test_meta_v3(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_interface_and_accept(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT, LIBOSPF_INTERFACE_WAITING,
        LIBOSPF_INTERFACE_DROTHER);

    libospf_engine_destroy(&engine);
}

static void test_tick_queues_hello_before_simultaneous_neighbor_dead(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    uint8_t hello[64];
    size_t hello_len = 0;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            0, 1, 0, 0, hello, sizeof(hello), &hello_len);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(1, pkt.body.hello.neighbor_count);
    TEST_ASSERT_EQ_INT(0x02020202u, pkt.body.hello.neighbors[0]);

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_dead_neighbor_is_not_listed_in_subsequent_hello(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_outgoing_t out;
    libospf_packet_t pkt;
    uint8_t hello[64];
    size_t hello_len = 0;
    size_t consumed = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);
    build_hello_from_router(LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
                            sizeof(fixture_ospfv2_hello_noauth), 0x02020202u,
                            0, 1, 0, 0, hello, sizeof(hello), &hello_len);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    libospf_outgoing_destroy(&out);
    assert_drained_events_include_neighbor_state(
        &engine, if_id, 0x02020202u, LIBOSPF_NEIGHBOR_INIT,
        LIBOSPF_NEIGHBOR_DOWN);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 50000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, out.data,
                                            out.len, &consumed));
    TEST_ASSERT_EQ_SIZE(0, pkt.body.hello.neighbor_count);

    libospf_packet_destroy(&pkt);
    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
}

static void test_waiting_timer_retries_after_event_allocation_failure(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 50000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    alloc_tracker_reset(&tracker);
    tracker.allocs = 1;
    tracker.fail_after = 1;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, libospf_engine_tick(&engine, 40000));
    libospf_allocator_reset();

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40001));
    assert_interface_state_event(&engine, if_id, LIBOSPF_INTERFACE_WAITING,
                                 LIBOSPF_INTERFACE_DR);

    libospf_engine_destroy(&engine);
}

static void test_tick_dr_origin_failure_is_visible_and_retried(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_err_t rc;
    const libospf_lsa_t *installed;
    ospf_engine_impl_t *impl;
    const ospf_area_t *area;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x03030303u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.ipv4_addr = 0xc6336403u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.priority = 1;
    if_cfg.hello_interval_ms = 50000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    impl = (ospf_engine_impl_t *)engine.impl;
    area = ospf_area_find_const(impl, 0);
    TEST_ASSERT(area != NULL);
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    assert_no_interface_state_event(&engine);

    alloc_tracker_reset(&tracker);
    tracker.fail_after = 3;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    rc = libospf_engine_tick(&engine, 40000);
    libospf_allocator_reset();
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, rc);

    installed = libospf_lsdb_lookup(&area->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed == NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 40001));
    installed = libospf_lsdb_lookup(&area->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, if_cfg.ipv4_addr,
                                    cfg.router_id);
    TEST_ASSERT(installed != NULL);
    TEST_ASSERT_EQ_INT(12u, installed->body_len);

    libospf_engine_destroy(&engine);
}

static void test_feed_hello_rejects_wrong_area(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth)];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_2, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    memcpy(hello, fixture_ospfv2_hello_noauth, sizeof(hello));
    hello[11] = 1;
    hello[12] = 0;
    hello[13] = 0;
    hello[12] = 0xfa;
    hello[13] = 0x9b;

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, sizeof(hello)));
    assert_next_event_is_reject(&engine, if_id);

    libospf_engine_destroy(&engine);
}

static void test_feed_hello_rejects_self_router_id(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x01010101u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_2, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, fixture_ospfv2_hello_noauth,
                           sizeof(fixture_ospfv2_hello_noauth)));
    assert_next_event_is_reject(&engine, if_id);

    libospf_engine_destroy(&engine);
}

static void test_feed_hello_rejects_interval_mismatch(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth)];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_2, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    memcpy(hello, fixture_ospfv2_hello_noauth, sizeof(hello));
    hello[29] = 5;
    hello[12] = 0;
    hello[13] = 0;
    hello[12] = 0xfa;
    hello[13] = 0xa1;

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, sizeof(hello)));
    assert_next_event_is_reject(&engine, if_id);

    libospf_engine_destroy(&engine);
}

static void test_engine_version_mode_rejects_mismatched_interface_versions(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    libospf_engine_destroy(&engine);

    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    libospf_engine_destroy(&engine);
}

static void test_feed_ospfv3_hello_rejects_wrong_instance_id(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[sizeof(fixture_ospfv3_hello)];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_3;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.instance_id = 7;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    set_test_tx_src_v3(&if_cfg);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    memcpy(hello, fixture_ospfv3_hello, sizeof(hello));
    hello[14] = 6;
    test_set_v3_pseudo_checksum(hello, sizeof(hello));
    init_test_meta_v3(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, sizeof(hello)));
    assert_next_event_is_reject(&engine, if_id);

    libospf_engine_destroy(&engine);
}

static void test_feed_ospfv3_hello_rejects_nonzero_reserved_byte(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[sizeof(fixture_ospfv3_hello)];

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_3, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    memcpy(hello, fixture_ospfv3_hello, sizeof(hello));
    hello[15] = 1;
    test_set_v3_pseudo_checksum(hello, sizeof(hello));
    init_test_meta_v3(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, sizeof(hello)));
    assert_next_event_is_reject(&engine, if_id);

    libospf_engine_destroy(&engine);
}

static void test_feed_ospfv2_crypto_auth_rejects_truncated_digest(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_packet_t pkt;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth) + 16u];
    size_t consumed = 0;
    size_t written = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_2, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2,
                                            fixture_ospfv2_hello_noauth,
                                            sizeof(fixture_ospfv2_hello_noauth),
                                            &consumed));
    pkt.header.auth_type = LIBOSPF_AUTH_CRYPTO;
    pkt.header.crypto_key_id = 1;
    pkt.header.crypto_auth_data_len = 16;
    pkt.header.crypto_sequence = 1;
    memset(pkt.header.crypto_digest, 0xa5, 16u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, hello, sizeof(hello),
                                            &written));
    libospf_packet_destroy(&pkt);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, written - 1u));
    assert_next_event_is_reject(&engine, if_id);

    libospf_engine_destroy(&engine);
}

static void test_engine_rejects_authenticated_ospfv2_without_keyring(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_packet_t pkt;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth)];
    size_t consumed = 0;
    size_t written = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_2, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2,
                                            fixture_ospfv2_hello_noauth,
                                            sizeof(fixture_ospfv2_hello_noauth),
                                            &consumed));
    pkt.header.auth_type = LIBOSPF_AUTH_SIMPLE;
    memcpy(pkt.header.auth_data, "password", 8);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, hello, sizeof(hello),
                                            &written));
    libospf_packet_destroy(&pkt);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_AUTH,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, written));
    assert_next_event_is_reject(&engine, if_id);

    libospf_engine_destroy(&engine);
}

static void test_engine_accepts_authenticated_ospfv2_with_keyring(void)
{
    static const uint8_t password[8] = {'p', 'a', 's', 's',
                                        'w', 'o', 'r', 'd'};
    libospf_auth_keyring_t keyring;
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_packet_t pkt;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth)];
    size_t consumed = 0;
    size_t written = 0;

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_verifier(
                           &keyring, simple_auth_verifier,
                           (void *)password));

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.auth_keyring = &keyring;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2,
                                            fixture_ospfv2_hello_noauth,
                                            sizeof(fixture_ospfv2_hello_noauth),
                                            &consumed));
    pkt.header.auth_type = LIBOSPF_AUTH_SIMPLE;
    memcpy(pkt.header.auth_data, password, sizeof(password));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, hello, sizeof(hello),
                                            &written));
    libospf_packet_destroy(&pkt);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, written));
    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    libospf_engine_destroy(&engine);
    libospf_auth_keyring_destroy(&keyring);
}

static void test_engine_accepts_cryptographic_ospfv2_with_keyring(void)
{
    static const uint8_t digest[16] = {
        0xa0u, 0xa1u, 0xa2u, 0xa3u, 0xa4u, 0xa5u, 0xa6u, 0xa7u,
        0xa8u, 0xa9u, 0xaau, 0xabu, 0xacu, 0xadu, 0xaeu, 0xafu,
    };
    crypto_auth_expect_t expected;
    libospf_auth_keyring_t keyring;
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_packet_t pkt;
    uint8_t hello[sizeof(fixture_ospfv2_hello_noauth) + sizeof(digest)];
    size_t consumed = 0;
    size_t written = 0;

    memset(&expected, 0, sizeof(expected));
    expected.key_id = 7;
    expected.sequence = 0x01020304u;
    expected.digest = digest;
    expected.digest_len = sizeof(digest);

    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_verifier(
                           &keyring, crypto_auth_verifier, &expected));

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.auth_keyring = &keyring;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2,
                                            fixture_ospfv2_hello_noauth,
                                            sizeof(fixture_ospfv2_hello_noauth),
                                            &consumed));
    pkt.header.auth_type = LIBOSPF_AUTH_CRYPTO;
    pkt.header.crypto_key_id = expected.key_id;
    pkt.header.crypto_auth_data_len = (uint8_t)expected.digest_len;
    pkt.header.crypto_sequence = expected.sequence;
    memcpy(pkt.header.crypto_digest, digest, sizeof(digest));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, hello, sizeof(hello),
                                            &written));
    libospf_packet_destroy(&pkt);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, written));
    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    libospf_engine_destroy(&engine);
    libospf_auth_keyring_destroy(&keyring);
}

static void test_tick_ospfv2_crypto_auth_hello_uses_keyring_signer(void)
{
    static const uint8_t secret[] = {0x11u, 0x22u, 0x33u};
    engine_crypto_sign_ctx_t sign_ctx;
    libospf_auth_keyring_t keyring;
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_outgoing_t out;

    memset(&sign_ctx, 0, sizeof(sign_ctx));
    libospf_auth_keyring_init(&keyring);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_add_key(&keyring, 7, "md5",
                                                    secret, sizeof(secret), 16));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_auth_keyring_set_signer(
                           &keyring, engine_crypto_signer, &sign_ctx));

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.area_id = 0;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    if_cfg.auth_keyring = &keyring;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_tick(&engine, 10000));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    TEST_ASSERT_EQ_INT(1, sign_ctx.calls);
    TEST_ASSERT_EQ_SIZE(LIBOSPF_OSPFV2_HEADER_LEN + 20u,
                        sign_ctx.packet_len);
    TEST_ASSERT_EQ_SIZE(sign_ctx.packet_len + 16u, out.len);
    TEST_ASSERT_EQ_INT(0xe0, out.data[sign_ctx.packet_len]);

    libospf_outgoing_destroy(&out);
    libospf_engine_destroy(&engine);
    libospf_auth_keyring_destroy(&keyring);
}

static void test_broadcast_hello_rejects_network_mask_mismatch(void)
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
    build_hello_from_router_with_mask(
        LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
        sizeof(fixture_ospfv2_hello_noauth), 0x01010101u, cfg.router_id,
        0xffff0000u, 1u, 0u, 0u, hello, sizeof(hello), &hello_len);
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_next_event_is_reject(&engine, if_id);

    libospf_engine_destroy(&engine);
}

static void test_stub_area_hello_rejects_external_options(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    libospf_packet_t pkt;
    uint32_t neighbor = 0x02020202u;
    uint8_t hello[64];
    size_t consumed = 0;
    size_t hello_len = 0;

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
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                   &if_id));

    libospf_packet_init(&pkt);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&pkt, LIBOSPF_VERSION_2,
                                            fixture_ospfv2_hello_noauth,
                                            sizeof(fixture_ospfv2_hello_noauth),
                                            &consumed));
    pkt.header.router_id = 0x01010101u;
    pkt.body.hello.options = 0x02u;
    pkt.body.hello.network_mask = 0xffffff00u;
    pkt.body.hello.neighbor_count = 1;
    pkt.body.hello.neighbors = &neighbor;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, hello, sizeof(hello),
                                            &hello_len));
    pkt.body.hello.neighbor_count = 0;
    pkt.body.hello.neighbors = NULL;
    libospf_packet_destroy(&pkt);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_next_event_is_reject(&engine, if_id);
    libospf_engine_destroy(&engine);
}

static void test_normal_area_hello_rejects_missing_external_option(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_if_id_t if_id = 0;
    libospf_rx_meta_t meta;
    uint8_t hello[64];
    size_t hello_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       add_test_interface(&engine, LIBOSPF_VERSION_2, &if_id));
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_WAITING);

    build_hello_from_router_with_mask(
        LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
        sizeof(fixture_ospfv2_hello_noauth), 0x01010101u, cfg.router_id,
        0xffffff00u, 1u, 0u, 0u, hello, sizeof(hello), &hello_len);
    hello[30] &= (uint8_t)~0x02u;
    test_put_u16(hello + 12, test_ospf_checksum(hello, hello_len));

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_next_event_is_reject(&engine, if_id);

    libospf_engine_destroy(&engine);
}

static void test_point_to_point_hello_accepts_network_mask_mismatch(void)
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
                       add_test_interface_type(&engine, LIBOSPF_VERSION_2,
                                               LIBOSPF_IF_POINT_TO_POINT,
                                               &if_id));
    build_hello_from_router_with_mask(
        LIBOSPF_VERSION_2, fixture_ospfv2_hello_noauth,
        sizeof(fixture_ospfv2_hello_noauth), 0x01010101u, cfg.router_id,
        0xffff0000u, 1u, 0u, 0u, hello, sizeof(hello), &hello_len);
    assert_initial_interface_state_event(&engine, if_id,
                                         LIBOSPF_INTERFACE_POINT_TO_POINT);

    init_test_meta(&meta);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   hello, hello_len));
    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_DOWN,
        LIBOSPF_NEIGHBOR_INIT);

    libospf_engine_destroy(&engine);
}

static void test_one_way_received_regresses_two_way_neighbor_to_init(void)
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

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &engine, if_id, &meta, fixture_ospfv2_hello_noauth,
                           sizeof(fixture_ospfv2_hello_noauth)));
    assert_drained_events_include_neighbor_transition_and_accept(
        &engine, if_id, 0x01010101u, LIBOSPF_NEIGHBOR_TWO_WAY,
        LIBOSPF_NEIGHBOR_INIT);

    libospf_engine_destroy(&engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"engine add interface and initial deadline",
         test_engine_add_interface_and_initial_deadline},
        {"engine static branch coverage helper",
         test_engine_static_branch_coverage_helper},
        {"point-to-point interface starts point-to-point",
         test_p2p_interface_starts_point_to_point},
        {"broadcast interface starts waiting",
         test_broadcast_interface_starts_waiting},
        {"broadcast WaitingTimer fires at dead interval",
         test_broadcast_waiting_timer_fires_at_dead_interval},
        {"interface event enqueue failure preserves next ID",
         test_interface_event_enqueue_failure_preserves_next_id},
        {"empty pop returns not found", test_empty_pop_returns_not_found},
        {"engine init rejects missing config and invalid mode",
         test_engine_init_rejects_missing_config_and_invalid_mode},
        {"add interface rejects invalid version and type",
         test_add_interface_rejects_invalid_version_and_type},
        {"add interface rejects excessive cost",
         test_add_interface_rejects_excessive_cost},
        {"single-version engine rejects other-version interface",
         test_single_version_engine_rejects_other_version_interface},
        {"add interface rejects invalid IPv6 prefix config",
         test_add_interface_rejects_invalid_ipv6_prefix_config},
        {"OSPFv3 interface rejects invalid tx source",
         test_ospfv3_interface_rejects_invalid_tx_source},
        {"OSPFv3 interface accepts upper link-local tx source",
         test_ospfv3_interface_accepts_upper_link_local_tx_source},
        {"NBMA interface starts Waiting", test_nbma_interface_starts_waiting},
        {"point-to-multipoint interface starts point-to-point",
         test_point_to_multipoint_interface_starts_point_to_point},
        {"direct virtual link interface add is rejected",
         test_direct_virtual_link_interface_add_is_rejected},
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
        {"engine rejects unknown OSPFv2 packet type",
         test_engine_rejects_unknown_ospfv2_packet_type},
        {"engine rejects wrong OSPF TTL", test_engine_rejects_wrong_ospf_ttl},
        {"engine rejects OSPFv3 non-link-local source",
         test_engine_rejects_ospfv3_non_link_local_source},
        {"feed datagram rejects oversized packet",
         test_feed_datagram_rejects_oversized_packet},
        {"outgoing destroy frees and resets", test_outgoing_destroy_frees_and_resets},
        {"null input handling", test_null_input_handling},
        {"feed OSPFv2 hello creates init neighbor event",
         test_feed_ospfv2_hello_creates_init_neighbor_event},
        {"feed OSPFv3 hello creates init neighbor event",
         test_feed_ospfv3_hello_creates_init_neighbor_event},
        {"neighbor Hello refreshes inactivity deadline",
         test_neighbor_hello_refreshes_inactivity_deadline},
        {"feed OSPFv2 hello listing us advances neighbor to two-way",
         test_feed_ospfv2_hello_listing_us_advances_neighbor_to_two_way},
        {"feed OSPFv3 hello listing us advances neighbor to two-way",
         test_feed_ospfv3_hello_listing_us_advances_neighbor_to_two_way},
        {"feed OSPFv2 hello omitting us regresses two-way to init",
         test_feed_ospfv2_hello_omitting_us_regresses_two_way_to_init},
        {"point-to-point two-way starts exstart and initial DBDesc",
         test_point_to_point_two_way_starts_exstart_and_initial_db_desc},
        {"broadcast hello advertises elected DR",
         test_broadcast_hello_advertises_elected_dr},
        {"broadcast DR election promotes declared BDR",
         test_broadcast_dr_election_promotes_declared_bdr},
        {"broadcast priority zero elects no DR or BDR",
         test_broadcast_priority_zero_elects_no_dr_or_bdr},
        {"broadcast declared DR sticks over higher priority",
         test_broadcast_declared_dr_sticks_over_higher_priority},
        {"broadcast declared BDR sticks over higher priority",
         test_broadcast_declared_bdr_sticks_over_higher_priority},
        {"broadcast self-declared DR is not BDR candidate",
         test_broadcast_self_declared_dr_is_not_bdr_candidate},
        {"broadcast local self-declared DR is not BDR candidate",
         test_broadcast_local_self_declared_dr_is_not_bdr_candidate},
        {"broadcast BDR fallback chooses later better candidate",
         test_broadcast_bdr_fallback_chooses_later_better_candidate},
        {"broadcast declared DR by IPv4 address starts adjacency",
         test_broadcast_declared_dr_by_ipv4_address_starts_adjacency},
        {"broadcast local DR starts adjacency",
         test_broadcast_local_dr_starts_adjacency},
        {"broadcast local Backup starts adjacency",
         test_broadcast_local_backup_starts_adjacency},
        {"broadcast Backup starts adjacency with later BDR Hello",
         test_broadcast_backup_starts_adjacency_with_later_bdr_hello},
        {"broadcast Backup ignores later BDR recalculation",
         test_broadcast_backup_ignores_later_bdr_recalculation},
        {"broadcast DROthers remain two-way",
         test_broadcast_drothers_remain_two_way},
        {"broadcast DROther ignores stale BDR for priority zero neighbor",
         test_broadcast_drother_ignores_stale_bdr_for_priority_zero_neighbor},
        {"broadcast hello without DR or BDR keeps Waiting",
         test_broadcast_hello_without_dr_or_bdr_keeps_waiting},
        {"broadcast BackupSeen leaves Waiting",
         test_broadcast_backup_seen_leaves_waiting},
        {"broadcast BackupSeen after Waiting does not recalculate",
         test_broadcast_backup_seen_after_waiting_does_not_recalculate},
        {"OSPFv3 broadcast hello with DR leaves Waiting",
         test_ospfv3_broadcast_hello_with_dr_leaves_waiting},
        {"tick queues Hello before simultaneous neighbor dead",
         test_tick_queues_hello_before_simultaneous_neighbor_dead},
        {"dead neighbor is not listed in subsequent Hello",
         test_dead_neighbor_is_not_listed_in_subsequent_hello},
        {"WaitingTimer retries after event allocation failure",
         test_waiting_timer_retries_after_event_allocation_failure},
        {"tick DR origin failure is visible and retried",
         test_tick_dr_origin_failure_is_visible_and_retried},
        {"feed hello rejects wrong area", test_feed_hello_rejects_wrong_area},
        {"feed hello rejects self router ID",
         test_feed_hello_rejects_self_router_id},
        {"feed hello rejects interval mismatch",
         test_feed_hello_rejects_interval_mismatch},
        {"engine version mode rejects mismatched interface versions",
         test_engine_version_mode_rejects_mismatched_interface_versions},
        {"feed OSPFv3 hello rejects wrong instance ID",
         test_feed_ospfv3_hello_rejects_wrong_instance_id},
        {"feed OSPFv3 hello rejects nonzero reserved byte",
         test_feed_ospfv3_hello_rejects_nonzero_reserved_byte},
        {"feed OSPFv2 crypto auth rejects truncated digest",
         test_feed_ospfv2_crypto_auth_rejects_truncated_digest},
        {"engine rejects authenticated OSPFv2 without keyring",
         test_engine_rejects_authenticated_ospfv2_without_keyring},
        {"engine accepts authenticated OSPFv2 with keyring",
         test_engine_accepts_authenticated_ospfv2_with_keyring},
        {"engine accepts cryptographic OSPFv2 with keyring",
         test_engine_accepts_cryptographic_ospfv2_with_keyring},
        {"tick OSPFv2 crypto auth Hello uses keyring signer",
         test_tick_ospfv2_crypto_auth_hello_uses_keyring_signer},
        {"broadcast Hello rejects network mask mismatch",
         test_broadcast_hello_rejects_network_mask_mismatch},
        {"stub area Hello rejects external options",
         test_stub_area_hello_rejects_external_options},
        {"normal area Hello rejects missing external option",
         test_normal_area_hello_rejects_missing_external_option},
        {"point-to-point Hello accepts network mask mismatch",
         test_point_to_point_hello_accepts_network_mask_mismatch},
        {"1-WayReceived regresses two-way neighbor to init",
         test_one_way_received_regresses_two_way_neighbor_to_init},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
