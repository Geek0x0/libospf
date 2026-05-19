#include <libospf/libospf.h>

#include "internal.h"

#include "test_main.h"
#include "fixtures/alloc_tracker.h"

#include <string.h>

static libospf_engine_config_t valid_engine_config(void)
{
    libospf_engine_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x01010101u;
    return cfg;
}

static libospf_virtual_link_config_t valid_virtual_link_config(void)
{
    libospf_virtual_link_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.transit_area_id = 1u;
    cfg.endpoint_router_id = 0x02020202u;
    cfg.hello_interval_ms = 10000u;
    cfg.dead_interval_ms = 40000u;
    cfg.rxmt_interval_ms = 5000u;
    return cfg;
}

static libospf_virtual_link_route_t
valid_virtual_link_route(const libospf_virtual_link_config_t *cfg)
{
    libospf_virtual_link_route_t route;

    memset(&route, 0, sizeof(route));
    route.transit_area_id = cfg->transit_area_id;
    route.endpoint_router_id = cfg->endpoint_router_id;
    route.next_hop_router_id = 0x03030303u;
    route.cost = 10u;
    route.path_present = 1;
    return route;
}

static libospf_err_t feed_hello(libospf_engine_t *engine,
                                libospf_if_id_t if_id, uint32_t router_id,
                                uint32_t local_router_id)
{
    libospf_packet_t pkt;
    libospf_rx_meta_t meta;
    uint32_t neighbors[1];
    uint8_t buf[128];
    size_t written = 0;
    libospf_err_t rc;

    memset(&meta, 0, sizeof(meta));
    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.src.bytes.ipv4[0] = 192;
    meta.src.bytes.ipv4[1] = 0;
    meta.src.bytes.ipv4[2] = 2;
    meta.src.bytes.ipv4[3] = 1;

    neighbors[0] = local_router_id;
    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = router_id;
    pkt.header.area_id = 0u;
    pkt.body.hello.hello_interval = 10u;
    pkt.body.hello.dead_interval = 40u;
    pkt.body.hello.neighbor_count = 1u;
    pkt.body.hello.neighbors = neighbors;

    rc = libospf_packet_write(&pkt, buf, sizeof(buf), &written);
    if (rc == LIBOSPF_OK)
        rc = libospf_engine_feed_datagram(engine, if_id, &meta, buf, written);
    pkt.body.hello.neighbors = NULL;
    libospf_packet_destroy(&pkt);
    return rc;
}

static int drain_saw_neighbor_transition(
    libospf_engine_t *engine, libospf_if_id_t if_id, uint32_t router_id,
    libospf_neighbor_state_t old_state, libospf_neighbor_state_t new_state)
{
    libospf_event_t event;
    int saw = 0;

    libospf_event_init(&event);
    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == router_id &&
            event.data.neighbor_state.old_state == old_state &&
            event.data.neighbor_state.new_state == new_state)
            saw = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);
    return saw;
}

static ospf_virtual_link_t *
test_find_virtual_link(libospf_engine_t *engine,
                       const libospf_virtual_link_config_t *vl_cfg)
{
    ospf_engine_impl_t *impl = engine->impl;
    size_t i;

    for (i = 0; i < impl->virtual_link_count; i++) {
        ospf_virtual_link_t *vl = &impl->virtual_links[i];

        if (vl->config.transit_area_id == vl_cfg->transit_area_id &&
            vl->config.endpoint_router_id == vl_cfg->endpoint_router_id)
            return vl;
    }

    return NULL;
}

static ospf_interface_t *test_find_interface(libospf_engine_t *engine,
                                             libospf_if_id_t if_id)
{
    ospf_engine_impl_t *impl = engine->impl;
    size_t i;

    for (i = 0; i < impl->interface_count; i++) {
        if (impl->interfaces[i].id == if_id)
            return &impl->interfaces[i];
    }

    return NULL;
}

static void set_test_allocator(alloc_tracker_t *tracker,
                               libospf_allocator_t *allocator)
{
    allocator->malloc_fn = alloc_tracker_malloc;
    allocator->calloc_fn = alloc_tracker_calloc;
    allocator->realloc_fn = alloc_tracker_realloc;
    allocator->free_fn = alloc_tracker_free;
    allocator->ctx = tracker;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(allocator));
}

static void add_virtual_link_validates_config(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(NULL, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, NULL));

    vl_cfg.transit_area_id = 0u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    vl_cfg = valid_virtual_link_config();
    vl_cfg.endpoint_router_id = 0u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    vl_cfg = valid_virtual_link_config();
    vl_cfg.endpoint_router_id = engine_cfg.router_id;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    vl_cfg = valid_virtual_link_config();
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    libospf_engine_destroy(&engine);
}

static void direct_virtual_link_interface_add_is_rejected(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_VIRTUAL_LINK;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_interface(&engine, &if_cfg, &if_id));

    libospf_engine_destroy(&engine);
}

static void endpoint_route_creates_virtual_interface(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_virtual_link_route_t route = valid_virtual_link_route(&vl_cfg);
    libospf_if_id_t if_id = 0;
    libospf_event_t event;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                &if_id));
    TEST_ASSERT(if_id != 0u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &if_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(LIBOSPF_EVENT_INTERFACE_STATE, event.type);
    TEST_ASSERT_EQ_INT(if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_DOWN,
                       event.data.interface_state.old_state);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_POINT_TO_POINT,
                       event.data.interface_state.new_state);

    libospf_engine_destroy(&engine);
}

static void absent_endpoint_route_does_not_create_virtual_interface(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_virtual_link_route_t route = valid_virtual_link_route(&vl_cfg);
    libospf_if_id_t if_id = 99;

    route.path_present = 0;
    route.next_hop_router_id = 0;
    route.cost = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                &if_id));
    TEST_ASSERT_EQ_INT(0u, if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &if_id));

    libospf_engine_destroy(&engine);
}

static void endpoint_route_removal_deletes_virtual_interface(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_virtual_link_route_t route = valid_virtual_link_route(&vl_cfg);
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                &if_id));
    TEST_ASSERT(if_id != 0u);

    route.path_present = 0;
    route.next_hop_router_id = 0;
    route.cost = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, vl_cfg.endpoint_router_id,
                           LIBOSPF_NEIGHBOR_FULL));

    libospf_engine_destroy(&engine);
}

static void endpoint_route_removal_emits_neighbor_down(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_virtual_link_route_t route = valid_virtual_link_route(&vl_cfg);
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_test_neighbor_advance(
                                         &engine, if_id,
                                         vl_cfg.endpoint_router_id,
                                         LIBOSPF_NEIGHBOR_FULL));
    (void)drain_saw_neighbor_transition(&engine, if_id,
                                        vl_cfg.endpoint_router_id,
                                        LIBOSPF_NEIGHBOR_DOWN,
                                        LIBOSPF_NEIGHBOR_INIT);

    route.path_present = 0;
    route.next_hop_router_id = 0;
    route.cost = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                NULL));
    TEST_ASSERT(drain_saw_neighbor_transition(&engine, if_id,
                                              vl_cfg.endpoint_router_id,
                                              LIBOSPF_NEIGHBOR_FULL,
                                              LIBOSPF_NEIGHBOR_DOWN));

    libospf_engine_destroy(&engine);
}

static void route_removal_event_failure_preserves_virtual_link_route(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_virtual_link_route_t route = valid_virtual_link_route(&vl_cfg);
    libospf_virtual_link_route_t absent_route = route;
    libospf_if_id_t if_id = 0;
    libospf_if_id_t queried_if_id = 0;
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    ospf_virtual_link_t *vl;
    ospf_interface_t *iface;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                &if_id));
    TEST_ASSERT(if_id != 0u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &queried_if_id));
    TEST_ASSERT_EQ_INT(if_id, queried_if_id);

    absent_route.path_present = 0;
    absent_route.next_hop_router_id = 0;
    absent_route.cost = 0;
    alloc_tracker_reset(&tracker);
    tracker.allocs = 1;
    tracker.fail_after = 1;
    set_test_allocator(&tracker, &allocator);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM,
                       libospf_engine_update_virtual_link_route(
                           &engine, &absent_route, NULL));
    libospf_allocator_reset();

    vl = test_find_virtual_link(&engine, &vl_cfg);
    TEST_ASSERT(vl != NULL);
    TEST_ASSERT_EQ_INT(1, vl->route.path_present);
    TEST_ASSERT_EQ_INT(route.next_hop_router_id, vl->route.next_hop_router_id);
    TEST_ASSERT_EQ_INT(route.cost, vl->route.cost);
    TEST_ASSERT_EQ_INT(if_id, vl->if_id);
    iface = test_find_interface(&engine, if_id);
    TEST_ASSERT(iface != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_POINT_TO_POINT, iface->state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &queried_if_id));
    TEST_ASSERT_EQ_INT(if_id, queried_if_id);

    libospf_engine_destroy(&engine);
}

static void route_removal_neighbor_down_failure_rolls_back_interface(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_virtual_link_route_t route = valid_virtual_link_route(&vl_cfg);
    libospf_virtual_link_route_t absent_route = route;
    libospf_if_id_t if_id = 0;
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    ospf_virtual_link_t *vl;
    ospf_interface_t *iface;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                &if_id));
    TEST_ASSERT(if_id != 0u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_test_neighbor_advance(
                                         &engine, if_id,
                                         vl_cfg.endpoint_router_id,
                                         LIBOSPF_NEIGHBOR_FULL));
    (void)drain_saw_neighbor_transition(&engine, if_id,
                                        vl_cfg.endpoint_router_id,
                                        LIBOSPF_NEIGHBOR_DOWN,
                                        LIBOSPF_NEIGHBOR_FULL);

    absent_route.path_present = 0;
    absent_route.next_hop_router_id = 0;
    absent_route.cost = 0;
    alloc_tracker_reset(&tracker);
    tracker.fail_after = 2;
    set_test_allocator(&tracker, &allocator);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM,
                       libospf_engine_update_virtual_link_route(
                           &engine, &absent_route, NULL));
    libospf_allocator_reset();

    vl = test_find_virtual_link(&engine, &vl_cfg);
    TEST_ASSERT(vl != NULL);
    TEST_ASSERT_EQ_INT(1, vl->route.path_present);
    TEST_ASSERT_EQ_INT(route.next_hop_router_id, vl->route.next_hop_router_id);
    TEST_ASSERT_EQ_INT(route.cost, vl->route.cost);
    TEST_ASSERT_EQ_INT(if_id, vl->if_id);
    iface = test_find_interface(&engine, if_id);
    TEST_ASSERT(iface != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_POINT_TO_POINT, iface->state);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, vl_cfg.endpoint_router_id,
                           LIBOSPF_NEIGHBOR_FULL));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(
                           &engine, &absent_route, NULL));
    TEST_ASSERT(drain_saw_neighbor_transition(&engine, if_id,
                                              vl_cfg.endpoint_router_id,
                                              LIBOSPF_NEIGHBOR_FULL,
                                              LIBOSPF_NEIGHBOR_DOWN));

    libospf_engine_destroy(&engine);
}

static void virtual_link_hello_requires_configured_endpoint(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_virtual_link_route_t route = valid_virtual_link_route(&vl_cfg);
    libospf_if_id_t if_id = 0;
    uint32_t wrong_router_id = 0x04040404u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                &if_id));
    (void)drain_saw_neighbor_transition(&engine, if_id,
                                        vl_cfg.endpoint_router_id,
                                        LIBOSPF_NEIGHBOR_DOWN,
                                        LIBOSPF_NEIGHBOR_INIT);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, feed_hello(&engine, if_id, wrong_router_id,
                                              engine_cfg.router_id));
    TEST_ASSERT(!drain_saw_neighbor_transition(&engine, if_id, wrong_router_id,
                                               LIBOSPF_NEIGHBOR_DOWN,
                                               LIBOSPF_NEIGHBOR_INIT));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, wrong_router_id,
                           LIBOSPF_NEIGHBOR_FULL));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       feed_hello(&engine, if_id, vl_cfg.endpoint_router_id,
                                  engine_cfg.router_id));
    TEST_ASSERT(drain_saw_neighbor_transition(&engine, if_id,
                                              vl_cfg.endpoint_router_id,
                                              LIBOSPF_NEIGHBOR_DOWN,
                                              LIBOSPF_NEIGHBOR_INIT));

    libospf_engine_destroy(&engine);
}

static void repeated_reachable_updates_do_not_duplicate_interface(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_virtual_link_route_t route = valid_virtual_link_route(&vl_cfg);
    libospf_if_id_t first_if_id = 0;
    libospf_if_id_t second_if_id = 0;
    libospf_event_t event;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(
                           &engine, &route, &first_if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(
                           &engine, &route, &second_if_id));
    TEST_ASSERT_EQ_INT(first_if_id, second_if_id);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_pop_event(&engine, &event));
    TEST_ASSERT_EQ_INT(first_if_id, event.if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_event(&engine, &event));

    libospf_engine_destroy(&engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"add virtual link validates config", add_virtual_link_validates_config},
        {"direct virtual link interface add is rejected",
         direct_virtual_link_interface_add_is_rejected},
        {"endpoint route creates virtual interface",
         endpoint_route_creates_virtual_interface},
        {"absent endpoint route does not create virtual interface",
         absent_endpoint_route_does_not_create_virtual_interface},
        {"endpoint route removal deletes virtual interface",
         endpoint_route_removal_deletes_virtual_interface},
        {"endpoint route removal emits neighbor down",
         endpoint_route_removal_emits_neighbor_down},
        {"route removal event failure preserves virtual link route",
         route_removal_event_failure_preserves_virtual_link_route},
        {"route removal neighbor down failure rolls back interface",
         route_removal_neighbor_down_failure_rolls_back_interface},
        {"virtual link hello requires configured endpoint",
         virtual_link_hello_requires_configured_endpoint},
        {"repeated reachable updates do not duplicate interface",
         repeated_reachable_updates_do_not_duplicate_interface},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
