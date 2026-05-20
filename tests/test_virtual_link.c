#include <libospf/libospf.h>

#include "internal.h"

#include "test_main.h"
#include "fixtures/alloc_tracker.h"

#include <string.h>

#define OSPF_V2_ROUTER_LSA_FLAG_V 0x04u

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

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

static libospf_interface_config_t valid_p2p_interface_config(uint32_t area_id,
                                                             uint32_t addr)
{
    libospf_interface_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version = LIBOSPF_VERSION_2;
    cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    cfg.area_id = area_id;
    cfg.ipv4_addr = addr;
    cfg.ipv4_mask = 0xffffff00u;
    cfg.hello_interval_ms = 10000u;
    cfg.dead_interval_ms = 40000u;
    cfg.rxmt_interval_ms = 5000u;
    return cfg;
}

static void make_p2p_router_lsa(libospf_lsa_t *lsa, uint32_t router_id,
                                uint32_t peer_router_id,
                                uint32_t link_data, uint16_t metric,
                                uint8_t *body, size_t body_len)
{
    TEST_ASSERT(body_len >= 16u);

    libospf_lsa_init(lsa);
    memset(body, 0, body_len);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->raw_type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->id = router_id;
    lsa->adv_router = router_id;
    lsa->sequence = 0x80000001u;
    lsa->length = 36u;
    lsa->body = body;
    lsa->body_len = 16u;

    put_u16(body + 2, 1u);
    put_u32(body + 4, peer_router_id);
    put_u32(body + 8, link_data);
    body[12] = 1u;
    body[13] = 0u;
    put_u16(body + 14, metric);
}

static void install_reachable_transit_lsas(libospf_engine_t *engine,
                                           uint32_t transit_area_id,
                                           uint32_t local_router_id,
                                           uint32_t endpoint_router_id,
                                           uint16_t cost)
{
    ospf_engine_impl_t *impl = engine->impl;
    ospf_area_t *area = ospf_area_find(impl, transit_area_id);
    libospf_lsa_t local_lsa;
    libospf_lsa_t endpoint_lsa;
    uint8_t local_body[16];
    uint8_t endpoint_body[16];

    TEST_ASSERT(area != NULL);
    make_p2p_router_lsa(&local_lsa, local_router_id, endpoint_router_id,
                        0x0a000001u, cost, local_body, sizeof(local_body));
    make_p2p_router_lsa(&endpoint_lsa, endpoint_router_id, local_router_id,
                        0x0a000002u, cost, endpoint_body,
                        sizeof(endpoint_body));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&area->lsdb,
                                                        &local_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&area->lsdb,
                                                        &endpoint_lsa));
}

static int backbone_router_lsa_has_v_bit(libospf_engine_t *engine,
                                         uint32_t router_id)
{
    libospf_lsdb_filter_t filter;
    libospf_lsdb_snapshot_t snapshot = {0};
    libospf_err_t rc;
    int has_v = 0;

    memset(&filter, 0, sizeof(filter));
    filter.match_version = 1;
    filter.version = LIBOSPF_VERSION_2;
    filter.match_scope = 1;
    filter.scope = LIBOSPF_LSA_SCOPE_AREA;
    filter.match_area_id = 1;
    filter.area_id = 0u;
    filter.match_raw_type = 1;
    filter.raw_type = LIBOSPF_LSA_ROUTER;
    rc = libospf_engine_lsdb_snapshot_filtered(engine, &filter, &snapshot);
    if (rc != LIBOSPF_OK)
        return 0;
    for (size_t i = 0; i < snapshot.count; i++) {
        const libospf_lsa_t *lsa = snapshot.items[i];

        if (lsa->id == router_id && lsa->adv_router == router_id &&
            lsa->body != NULL && lsa->body_len >= 1u &&
            (lsa->body[0] & OSPF_V2_ROUTER_LSA_FLAG_V) != 0u)
            has_v = 1;
    }
    libospf_lsdb_snapshot_destroy(&snapshot);
    return has_v;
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
    meta.ttl = 1;

    neighbors[0] = local_router_id;
    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.raw_type = LIBOSPF_PACKET_HELLO;
    pkt.header.router_id = router_id;
    pkt.header.area_id = 0u;
    pkt.body.hello.hello_interval = 10u;
    pkt.body.hello.options = 0x02u;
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

static int drain_saw_interface_transition(
    libospf_engine_t *engine, libospf_if_id_t if_id,
    libospf_interface_state_t old_state,
    libospf_interface_state_t new_state)
{
    libospf_event_t event;
    int saw = 0;

    libospf_event_init(&event);
    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_INTERFACE_STATE &&
            event.if_id == if_id &&
            event.data.interface_state.old_state == old_state &&
            event.data.interface_state.new_state == new_state)
            saw = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);
    return saw;
}

static void drain_assert_neighbor_and_interface_down(
    libospf_engine_t *engine, libospf_if_id_t if_id, uint32_t router_id)
{
    libospf_event_t event;
    int saw_neighbor = 0;
    int saw_interface = 0;

    libospf_event_init(&event);
    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == router_id &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_FULL &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_DOWN)
            saw_neighbor = 1;
        if (event.type == LIBOSPF_EVENT_INTERFACE_STATE &&
            event.if_id == if_id &&
            event.data.interface_state.old_state ==
                LIBOSPF_INTERFACE_POINT_TO_POINT &&
            event.data.interface_state.new_state == LIBOSPF_INTERFACE_DOWN)
            saw_interface = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);
    TEST_ASSERT(saw_neighbor);
    TEST_ASSERT(saw_interface);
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

static void virtual_link_requires_ospfv2_engine(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();

    engine_cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    libospf_engine_destroy(&engine);
}

static void virtual_link_requires_normal_transit_area(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_if_id_t if_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_STUB));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &if_id));

    libospf_engine_destroy(&engine);
}

static void virtual_link_route_update_validates_route_identity(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_virtual_link_route_t route = valid_virtual_link_route(&vl_cfg);
    libospf_if_id_t if_id = 99;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_update_virtual_link_route(NULL, &route,
                                                                &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_update_virtual_link_route(&engine, &route,
                                                                &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_update_virtual_link_route(&engine, NULL,
                                                                &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);

    route = valid_virtual_link_route(&vl_cfg);
    route.transit_area_id = 0u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_update_virtual_link_route(&engine, &route,
                                                                &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);

    route = valid_virtual_link_route(&vl_cfg);
    route.endpoint_router_id = 0u;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_update_virtual_link_route(&engine, &route,
                                                                &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);

    route = valid_virtual_link_route(&vl_cfg);
    route.endpoint_router_id = engine_cfg.router_id;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_update_virtual_link_route(&engine, &route,
                                                                &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);

    route = valid_virtual_link_route(&vl_cfg);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_update_virtual_link_route(&engine, &route,
                                                                &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);

    libospf_engine_destroy(&engine);
}

static void virtual_link_interface_query_validates_identifier(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_if_id_t if_id = 99;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_virtual_link_interface(
                           NULL, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_virtual_link_interface(
                           &engine, 0u, vl_cfg.endpoint_router_id, &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id, 0u, &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &if_id));
    TEST_ASSERT_EQ_INT(0u, if_id);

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
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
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
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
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

static void present_endpoint_route_requires_next_hop(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_virtual_link_route_t route = valid_virtual_link_route(&vl_cfg);
    libospf_if_id_t if_id = 99;

    route.next_hop_router_id = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                &if_id));
    TEST_ASSERT_EQ_INT(99u, if_id);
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
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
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

static void endpoint_route_removal_emits_interface_down(void)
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
    TEST_ASSERT(drain_saw_interface_transition(
        &engine, if_id, LIBOSPF_INTERFACE_DOWN,
        LIBOSPF_INTERFACE_POINT_TO_POINT));

    route.path_present = 0;
    route.next_hop_router_id = 0;
    route.cost = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(&engine,
                                                                &route,
                                                                NULL));
    TEST_ASSERT(drain_saw_interface_transition(
        &engine, if_id, LIBOSPF_INTERFACE_POINT_TO_POINT,
        LIBOSPF_INTERFACE_DOWN));

    libospf_engine_destroy(&engine);
}

static void spf_reachable_endpoint_activates_virtual_link(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_interface_config_t backbone_if_cfg =
        valid_p2p_interface_config(0u, 0x0a000001u);
    libospf_interface_config_t if_cfg =
        valid_p2p_interface_config(vl_cfg.transit_area_id, 0x0a010001u);
    libospf_if_id_t backbone_if_id = 0;
    libospf_if_id_t transit_if_id = 0;
    libospf_if_id_t vl_if_id = 0;
    ospf_virtual_link_t *vl;
    ospf_interface_t *iface;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &backbone_if_cfg,
                                                    &backbone_if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &transit_if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    install_reachable_transit_lsas(&engine, vl_cfg.transit_area_id,
                                   engine_cfg.router_id,
                                   vl_cfg.endpoint_router_id, 17u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_refresh_abr_summaries(&engine));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &vl_if_id));
    TEST_ASSERT(vl_if_id != 0u);

    vl = test_find_virtual_link(&engine, &vl_cfg);
    TEST_ASSERT(vl != NULL);
    TEST_ASSERT_EQ_INT(1, vl->route.path_present);
    TEST_ASSERT_EQ_INT(vl_cfg.transit_area_id, vl->route.transit_area_id);
    TEST_ASSERT_EQ_INT(vl_cfg.endpoint_router_id, vl->route.endpoint_router_id);
    TEST_ASSERT_EQ_INT(vl_cfg.endpoint_router_id, vl->route.next_hop_router_id);
    TEST_ASSERT_EQ_INT(17u, vl->route.cost);

    iface = test_find_interface(&engine, vl_if_id);
    TEST_ASSERT(iface != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_IF_VIRTUAL_LINK, iface->config.type);
    TEST_ASSERT_EQ_INT(0u, iface->config.area_id);
    TEST_ASSERT_EQ_INT(17u, iface->config.cost);
    TEST_ASSERT_EQ_INT(LIBOSPF_INTERFACE_POINT_TO_POINT, iface->state);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_self_lsas(engine.impl));
    TEST_ASSERT(backbone_router_lsa_has_v_bit(&engine, engine_cfg.router_id));

    libospf_engine_destroy(&engine);
}

static void spf_lost_endpoint_removes_virtual_link(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_interface_config_t backbone_if_cfg =
        valid_p2p_interface_config(0u, 0x0a000001u);
    libospf_interface_config_t if_cfg =
        valid_p2p_interface_config(vl_cfg.transit_area_id, 0x0a010001u);
    libospf_if_id_t backbone_if_id = 0;
    libospf_if_id_t transit_if_id = 0;
    libospf_if_id_t vl_if_id = 0;
    ospf_area_t *area;
    ospf_virtual_link_t *vl;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 0u,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &backbone_if_cfg,
                                                    &backbone_if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &if_cfg,
                                                    &transit_if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));
    install_reachable_transit_lsas(&engine, vl_cfg.transit_area_id,
                                   engine_cfg.router_id,
                                   vl_cfg.endpoint_router_id, 17u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_refresh_abr_summaries(&engine));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &vl_if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_test_neighbor_advance(
                                         &engine, vl_if_id,
                                         vl_cfg.endpoint_router_id,
                                         LIBOSPF_NEIGHBOR_FULL));
    (void)drain_saw_neighbor_transition(&engine, vl_if_id,
                                        vl_cfg.endpoint_router_id,
                                        LIBOSPF_NEIGHBOR_DOWN,
                                        LIBOSPF_NEIGHBOR_FULL);
    (void)drain_saw_interface_transition(
        &engine, vl_if_id, LIBOSPF_INTERFACE_DOWN,
        LIBOSPF_INTERFACE_POINT_TO_POINT);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_self_lsas(engine.impl));
    TEST_ASSERT(backbone_router_lsa_has_v_bit(&engine, engine_cfg.router_id));

    area = ospf_area_find(engine.impl, vl_cfg.transit_area_id);
    TEST_ASSERT(area != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_remove(&area->lsdb,
                                           LIBOSPF_LSA_SCOPE_AREA,
                                           LIBOSPF_LSA_ROUTER,
                                           vl_cfg.endpoint_router_id,
                                           vl_cfg.endpoint_router_id));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_refresh_abr_summaries(&engine));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_virtual_link_interface(
                           &engine, vl_cfg.transit_area_id,
                           vl_cfg.endpoint_router_id, &transit_if_id));
    vl = test_find_virtual_link(&engine, &vl_cfg);
    TEST_ASSERT(vl != NULL);
    TEST_ASSERT_EQ_INT(0u, vl->if_id);
    TEST_ASSERT_EQ_INT(0, vl->route.path_present);
    drain_assert_neighbor_and_interface_down(&engine, vl_if_id,
                                             vl_cfg.endpoint_router_id);

    ((ospf_engine_impl_t *)engine.impl)->now_ms = 5000u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_origin_refresh_self_lsas(engine.impl));
    TEST_ASSERT(!backbone_router_lsa_has_v_bit(&engine, engine_cfg.router_id));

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

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       feed_hello(&engine, if_id, wrong_router_id,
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

static void reachable_update_changes_virtual_interface_cost(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = valid_engine_config();
    libospf_virtual_link_config_t vl_cfg = valid_virtual_link_config();
    libospf_virtual_link_route_t route = valid_virtual_link_route(&vl_cfg);
    libospf_if_id_t first_if_id = 0;
    libospf_if_id_t second_if_id = 0;
    ospf_interface_t *iface;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, vl_cfg.transit_area_id,
                                               LIBOSPF_AREA_NORMAL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_virtual_link(&engine, &vl_cfg));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(
                           &engine, &route, &first_if_id));
    route.cost = 25u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_update_virtual_link_route(
                           &engine, &route, &second_if_id));
    TEST_ASSERT_EQ_INT(first_if_id, second_if_id);

    iface = test_find_interface(&engine, first_if_id);
    TEST_ASSERT(iface != NULL);
    TEST_ASSERT_EQ_INT(25u, iface->config.cost);

    libospf_engine_destroy(&engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"add virtual link validates config", add_virtual_link_validates_config},
        {"direct virtual link interface add is rejected",
         direct_virtual_link_interface_add_is_rejected},
        {"virtual link requires OSPFv2 engine",
         virtual_link_requires_ospfv2_engine},
        {"virtual link requires normal transit area",
         virtual_link_requires_normal_transit_area},
        {"virtual link route update validates route identity",
         virtual_link_route_update_validates_route_identity},
        {"virtual link interface query validates identifier",
         virtual_link_interface_query_validates_identifier},
        {"endpoint route creates virtual interface",
         endpoint_route_creates_virtual_interface},
        {"absent endpoint route does not create virtual interface",
         absent_endpoint_route_does_not_create_virtual_interface},
        {"present endpoint route requires next hop",
         present_endpoint_route_requires_next_hop},
        {"endpoint route removal deletes virtual interface",
         endpoint_route_removal_deletes_virtual_interface},
        {"endpoint route removal emits neighbor down",
         endpoint_route_removal_emits_neighbor_down},
        {"endpoint route removal emits interface down",
         endpoint_route_removal_emits_interface_down},
        {"SPF reachable endpoint activates virtual link",
         spf_reachable_endpoint_activates_virtual_link},
        {"SPF lost endpoint removes virtual link",
         spf_lost_endpoint_removes_virtual_link},
        {"route removal event failure preserves virtual link route",
         route_removal_event_failure_preserves_virtual_link_route},
        {"route removal neighbor down failure rolls back interface",
         route_removal_neighbor_down_failure_rolls_back_interface},
        {"virtual link hello requires configured endpoint",
         virtual_link_hello_requires_configured_endpoint},
        {"repeated reachable updates do not duplicate interface",
         repeated_reachable_updates_do_not_duplicate_interface},
        {"reachable update changes virtual interface cost",
         reachable_update_changes_virtual_interface_cost},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
