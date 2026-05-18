#include <libospf/alloc.h>
#include <libospf/spf.h>

#include "fixtures/alloc_tracker.h"
#include "test_main.h"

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

static const libospf_spf_config_t valid_cfg = {
    .version = LIBOSPF_VERSION_2,
    .router_id = 0x01010101u,
};

static void make_router_lsa_with_stub(libospf_lsa_t *lsa, uint32_t router_id,
                                      uint32_t network, uint32_t mask,
                                      uint16_t metric, uint8_t *body,
                                      size_t body_len)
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
    put_u32(body + 4, network);
    put_u32(body + 8, mask);
    body[12] = 3u;
    body[13] = 0u;
    put_u16(body + 14, metric);
}

static void make_router_lsa_with_transit(libospf_lsa_t *lsa,
                                         uint32_t router_id,
                                         uint32_t dr_ip,
                                         uint32_t interface_ip,
                                         uint16_t metric, uint8_t *body,
                                         size_t body_len)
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
    put_u32(body + 4, dr_ip);
    put_u32(body + 8, interface_ip);
    body[12] = 2u;
    body[13] = 0u;
    put_u16(body + 14, metric);
}

static void make_router_lsa_with_tos_and_stub(libospf_lsa_t *lsa,
                                              uint32_t router_id,
                                              uint8_t *body,
                                              size_t body_len)
{
    TEST_ASSERT(body_len >= 32u);

    libospf_lsa_init(lsa);
    memset(body, 0, body_len);

    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->raw_type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->id = router_id;
    lsa->adv_router = router_id;
    lsa->sequence = 0x80000001u;
    lsa->length = 20u + 32u;
    lsa->body = body;
    lsa->body_len = 32u;

    put_u16(body + 2, 2u);

    put_u32(body + 4, 0x0a000001u);
    put_u32(body + 8, 0x0a000002u);
    body[12] = 1u;
    body[13] = 1u;
    put_u16(body + 14, 5u);
    body[16] = 2u;
    put_u16(body + 18, 50u);

    put_u32(body + 20, 0xc0a80200u);
    put_u32(body + 24, 0xffffff00u);
    body[28] = 3u;
    body[29] = 0u;
    put_u16(body + 30, 12u);
}

static void make_router_lsa_p2p_to_stub(libospf_lsa_t *lsa,
                                        uint32_t router_id,
                                        uint32_t peer_router_id,
                                        uint32_t link_data,
                                        uint16_t p2p_metric,
                                        uint32_t stub_network,
                                        uint32_t stub_mask,
                                        uint16_t stub_metric,
                                        uint8_t *body, size_t body_len)
{
    TEST_ASSERT(body_len >= 28u);

    libospf_lsa_init(lsa);
    memset(body, 0, body_len);

    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->raw_type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->id = router_id;
    lsa->adv_router = router_id;
    lsa->sequence = 0x80000001u;
    lsa->length = 48u;
    lsa->body = body;
    lsa->body_len = 28u;

    put_u16(body + 2, 2u);
    put_u32(body + 4, peer_router_id);
    put_u32(body + 8, link_data);
    body[12] = 1u;
    body[13] = 0u;
    put_u16(body + 14, p2p_metric);
    put_u32(body + 16, stub_network);
    put_u32(body + 20, stub_mask);
    body[24] = 3u;
    body[25] = 0u;
    put_u16(body + 26, stub_metric);
}

static void make_router_lsa_transit_to_stub(libospf_lsa_t *lsa,
                                            uint32_t router_id,
                                            uint32_t dr_ip,
                                            uint32_t interface_ip,
                                            uint16_t transit_metric,
                                            uint32_t stub_network,
                                            uint32_t stub_mask,
                                            uint16_t stub_metric,
                                            uint8_t *body, size_t body_len)
{
    TEST_ASSERT(body_len >= 28u);

    libospf_lsa_init(lsa);
    memset(body, 0, body_len);

    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->raw_type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->id = router_id;
    lsa->adv_router = router_id;
    lsa->sequence = 0x80000001u;
    lsa->length = 48u;
    lsa->body = body;
    lsa->body_len = 28u;

    put_u16(body + 2, 2u);
    put_u32(body + 4, dr_ip);
    put_u32(body + 8, interface_ip);
    body[12] = 2u;
    body[13] = 0u;
    put_u16(body + 14, transit_metric);
    put_u32(body + 16, stub_network);
    put_u32(body + 20, stub_mask);
    body[24] = 3u;
    body[25] = 0u;
    put_u16(body + 26, stub_metric);
}

static void make_network_lsa(libospf_lsa_t *lsa, uint32_t link_state_id,
                             uint32_t adv_router, uint32_t mask,
                             const uint32_t *attached_routers,
                             size_t attached_router_count, uint8_t *body,
                             size_t body_len)
{
    size_t i;

    TEST_ASSERT(body_len >= 4u + (attached_router_count * 4u));

    libospf_lsa_init(lsa);
    memset(body, 0, body_len);

    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_NETWORK;
    lsa->raw_type = LIBOSPF_LSA_NETWORK;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->id = link_state_id;
    lsa->adv_router = adv_router;
    lsa->sequence = 0x80000001u;
    lsa->length = (uint16_t)(20u + 4u + (attached_router_count * 4u));
    lsa->body = body;
    lsa->body_len = 4u + (attached_router_count * 4u);

    put_u32(body, mask);
    for (i = 0; i < attached_router_count; i++)
        put_u32(body + 4u + (i * 4u), attached_routers[i]);
}

static void make_summary_lsa(libospf_lsa_t *lsa, uint32_t link_state_id,
                             uint32_t adv_router, uint32_t mask,
                             uint32_t metric, uint8_t *body,
                             size_t body_len)
{
    TEST_ASSERT(body_len >= 8u);

    libospf_lsa_init(lsa);
    memset(body, 0, body_len);

    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_SUMMARY;
    lsa->raw_type = LIBOSPF_LSA_SUMMARY;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->id = link_state_id;
    lsa->adv_router = adv_router;
    lsa->sequence = 0x80000001u;
    lsa->length = 28u;
    lsa->body = body;
    lsa->body_len = 8u;

    put_u32(body, mask);
    body[4] = 0u;
    body[5] = (uint8_t)(metric >> 16);
    body[6] = (uint8_t)(metric >> 8);
    body[7] = (uint8_t)metric;
}

static void build_two_router_p2p_lsdb(libospf_lsdb_t *db,
                                      uint32_t remote_router_id,
                                      uint32_t root_router_id,
                                      uint32_t p2p_network,
                                      uint32_t p2p_mask,
                                      uint32_t remote_stub_network,
                                      uint32_t remote_stub_mask)
{
    libospf_lsa_t root_lsa;
    libospf_lsa_t remote_lsa;
    uint8_t root_body[28];
    uint8_t remote_body[28];

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(db));

    make_router_lsa_p2p_to_stub(&root_lsa, root_router_id, remote_router_id,
                                p2p_network | 1u, 10u, p2p_network,
                                p2p_mask, 0u, root_body, sizeof(root_body));
    make_router_lsa_p2p_to_stub(&remote_lsa, remote_router_id,
                                root_router_id, p2p_network | 2u, 10u,
                                remote_stub_network, remote_stub_mask, 10u,
                                remote_body, sizeof(remote_body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(db, &root_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(db, &remote_lsa));
}

static libospf_err_t pop_route_for_prefix(libospf_spf_context_t *spf,
                                          uint32_t prefix,
                                          libospf_route_t *route)
{
    libospf_err_t err;

    while ((err = libospf_spf_pop_route(spf, route)) == LIBOSPF_OK) {
        if (route->prefix.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
            route->prefix.bytes.ipv4[0] == (uint8_t)(prefix >> 24) &&
            route->prefix.bytes.ipv4[1] == (uint8_t)(prefix >> 16) &&
            route->prefix.bytes.ipv4[2] == (uint8_t)(prefix >> 8) &&
            route->prefix.bytes.ipv4[3] == (uint8_t)prefix)
            return LIBOSPF_OK;
    }

    return err;
}

static void test_spf_lifecycle_empty_routes_not_found(void)
{
    libospf_spf_context_t spf = {0};
    libospf_route_t route;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_spf_destroy(&spf);
}

static void test_spf_pop_route_rejects_null_route(void)
{
    libospf_spf_context_t spf = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_pop_route(&spf, NULL));

    libospf_spf_destroy(&spf);
}

static void test_spf_init_rejects_null_inputs_and_invalid_version(void)
{
    libospf_spf_context_t spf = {0};
    const libospf_spf_config_t invalid_cfg = {
        .version = 0,
        .router_id = 0x01010101u,
    };

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_init(NULL, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_spf_init(&spf, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_init(&spf, &invalid_cfg));
    TEST_ASSERT(spf.impl == NULL);
}

static void test_spf_destroy_allows_null_and_double_destroy(void)
{
    libospf_spf_context_t spf = {0};

    libospf_spf_destroy(NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    libospf_spf_destroy(&spf);
    TEST_ASSERT(spf.impl == NULL);
    libospf_spf_destroy(&spf);
    TEST_ASSERT(spf.impl == NULL);
}

static void test_spf_reinit_rejects_initialized_context(void)
{
    libospf_spf_context_t spf = {0};
    const libospf_spf_config_t other_cfg = {
        .version = LIBOSPF_VERSION_3,
        .router_id = 0x02020202u,
    };

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_spf_init(&spf, &other_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    libospf_spf_destroy(&spf);
}

static void test_spf_reinit_rejects_before_invalid_version_or_allocation(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_spf_context_t spf = {0};
    const libospf_spf_config_t invalid_cfg = {
        .version = 0,
        .router_id = 0x01010101u,
    };

    alloc_tracker_reset(&tracker);
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_spf_init(&spf, &invalid_cfg));
    TEST_ASSERT_EQ_INT(1, tracker.allocs);
    TEST_ASSERT_EQ_INT(0, tracker.frees);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    libospf_spf_destroy(&spf);
    TEST_ASSERT_EQ_INT(1, tracker.frees);
    libospf_allocator_reset();
}

static void test_spf_load_lsdb_snapshot_validates_context_and_snapshot(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsdb_snapshot_t snapshot = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_load_lsdb_snapshot(NULL, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_load_lsdb_snapshot(&spf, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));

    libospf_spf_destroy(&spf);
}

static void test_spf_run_validates_context(void)
{
    libospf_spf_context_t spf = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_spf_run(NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    libospf_spf_destroy(&spf);
}

static void test_spf_pop_route_validates_context(void)
{
    libospf_spf_context_t spf = {0};
    libospf_route_t route;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_pop_route(NULL, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_spf_pop_route(&spf, &route));
}

static void test_spf_init_reports_allocation_failure(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_spf_context_t spf = {0};

    alloc_tracker_reset(&tracker);
    tracker.allocs = 1;
    tracker.fail_after = 1;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT(spf.impl == NULL);
    libospf_allocator_reset();
}

static void test_spf_v2_router_lsa_stub_network_route(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t lsa;
    uint8_t body[16];
    const libospf_lsa_t *items[1];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route;

    make_router_lsa_with_stub(&lsa, valid_cfg.router_id, 0xc0a80100u,
                              0xffffff00u, 10u, body, sizeof(body));
    items[0] = &lsa;
    snapshot.items = items;
    snapshot.count = 1u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.prefix.family);
    TEST_ASSERT_EQ_INT(192, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(168, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(1, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.mask.family);
    TEST_ASSERT_EQ_INT(255, route.mask.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(255, route.mask.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(255, route.mask.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.mask.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(24, route.prefix_len);
    TEST_ASSERT_EQ_INT(10, route.metric);
    TEST_ASSERT_EQ_INT(valid_cfg.router_id, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_INTRA_AREA, route.path_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_root_transit_link_installs_network_lsa_route(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t router_lsa;
    libospf_lsa_t network_lsa;
    uint8_t router_body[16];
    uint8_t network_body[8];
    const uint32_t attached[] = {valid_cfg.router_id};
    const libospf_lsa_t *items[2];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route;

    make_router_lsa_with_transit(&router_lsa, valid_cfg.router_id,
                                 0x0a000001u, 0x0a000002u, 7u,
                                 router_body, sizeof(router_body));
    make_network_lsa(&network_lsa, 0x0a000001u, 0x02020202u,
                     0xffffff00u, attached,
                     sizeof(attached) / sizeof(attached[0]), network_body,
                     sizeof(network_body));
    items[0] = &router_lsa;
    items[1] = &network_lsa;
    snapshot.items = items;
    snapshot.count = 2u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.prefix.family);
    TEST_ASSERT_EQ_INT(10, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.mask.family);
    TEST_ASSERT_EQ_INT(255, route.mask.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(255, route.mask.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(255, route.mask.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.mask.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(24, route.prefix_len);
    TEST_ASSERT_EQ_INT(7, route.metric);
    TEST_ASSERT_EQ_INT(network_lsa.adv_router, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_INTRA_AREA, route.path_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hop.family);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_router_lsa_tos_metrics_do_not_shift_links(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t lsa;
    uint8_t body[32];
    const libospf_lsa_t *items[1];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route;

    make_router_lsa_with_tos_and_stub(&lsa, valid_cfg.router_id, body,
                                      sizeof(body));
    items[0] = &lsa;
    snapshot.items = items;
    snapshot.count = 1u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.prefix.family);
    TEST_ASSERT_EQ_INT(192, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(168, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(2, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(24, route.prefix_len);
    TEST_ASSERT_EQ_INT(12, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_installs_remote_router_stub_route(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t remote_lsa;
    uint8_t root_body[28];
    uint8_t remote_body[28];
    const libospf_lsa_t *items[2];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route;

    make_router_lsa_p2p_to_stub(&root_lsa, valid_cfg.router_id, 0x02020202u,
                                0x0a000001u, 10u, 0xc0a80100u,
                                0xffffff00u, 100u, root_body,
                                sizeof(root_body));
    make_router_lsa_p2p_to_stub(&remote_lsa, 0x02020202u,
                                valid_cfg.router_id, 0x0a000002u, 10u,
                                0xac100000u, 0xffff0000u, 5u, remote_body,
                                sizeof(remote_body));
    items[0] = &root_lsa;
    items[1] = &remote_lsa;
    snapshot.items = items;
    snapshot.count = 2u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.prefix.family);
    TEST_ASSERT_EQ_INT(172, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(16, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(16, route.prefix_len);
    TEST_ASSERT_EQ_INT(15, route.metric);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_reaches_remote_router_through_network_vertex(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t network_lsa;
    libospf_lsa_t remote_lsa;
    uint8_t root_body[16];
    uint8_t network_body[12];
    uint8_t remote_body[28];
    const uint32_t attached[] = {valid_cfg.router_id, 0x02020202u};
    const libospf_lsa_t *items[3];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route;

    make_router_lsa_with_transit(&root_lsa, valid_cfg.router_id,
                                 0x0a000001u, 0x0a000002u, 7u,
                                 root_body, sizeof(root_body));
    make_network_lsa(&network_lsa, 0x0a000001u, 0x02020202u,
                     0xffffff00u, attached,
                     sizeof(attached) / sizeof(attached[0]), network_body,
                     sizeof(network_body));
    make_router_lsa_transit_to_stub(&remote_lsa, 0x02020202u, 0x0a000001u,
                                    0x0a000003u, 3u, 0xac100000u,
                                    0xffff0000u, 5u, remote_body,
                                    sizeof(remote_body));
    items[0] = &root_lsa;
    items[1] = &network_lsa;
    items[2] = &remote_lsa;
    snapshot.items = items;
    snapshot.count = 3u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(10, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(24, route.prefix_len);
    TEST_ASSERT_EQ_INT(7, route.metric);
    TEST_ASSERT_EQ_INT(network_lsa.adv_router, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hop.family);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[3]);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.prefix.family);
    TEST_ASSERT_EQ_INT(172, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(16, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(16, route.prefix_len);
    TEST_ASSERT_EQ_INT(12, route.metric);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hop.family);
    TEST_ASSERT_EQ_INT(10, route.next_hop.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(3, route.next_hop.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_remote_stub_route_has_neighbor_next_hop(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsdb_t db = {0};
    libospf_lsdb_snapshot_t snapshot = {0};
    libospf_route_t route;

    build_two_router_p2p_lsdb(&db, 0x02020202u, 0x01010101u, 0x0a000000u,
                              0xfffffffcu, 0xc0a80100u, 0xffffff00u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_snapshot(&db, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xc0a80100u, &route));
    TEST_ASSERT_EQ_INT(20, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hop.family);
    TEST_ASSERT_EQ_INT(10, route.next_hop.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(2, route.next_hop.bytes.ipv4[3]);

    libospf_spf_destroy(&spf);
    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_lsdb_destroy(&db);
}

static void test_spf_v2_installs_summary_after_intra_area_routes(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t router_lsa;
    libospf_lsa_t summary_lsa;
    uint8_t router_body[16];
    uint8_t summary_body[8];
    const libospf_lsa_t *items[2];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route;

    make_router_lsa_with_stub(&router_lsa, valid_cfg.router_id, 0xc0a80100u,
                              0xffffff00u, 10u, router_body,
                              sizeof(router_body));
    make_summary_lsa(&summary_lsa, 0xac100001u, 0x02020202u, 0xffff0000u,
                     0x00010203u, summary_body, sizeof(summary_body));
    items[0] = &summary_lsa;
    items[1] = &router_lsa;
    snapshot.items = items;
    snapshot.count = 2u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(192, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(168, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(1, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(24, route.prefix_len);
    TEST_ASSERT_EQ_INT(10, route.metric);
    TEST_ASSERT_EQ_INT(valid_cfg.router_id, route.adv_router);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.prefix.family);
    TEST_ASSERT_EQ_INT(172, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(16, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(16, route.prefix_len);
    TEST_ASSERT_EQ_INT(0x00010203u, route.metric);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_INTER_AREA, route.path_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hop.family);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.next_hop.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_intra_area_route_wins_over_summary(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t router_lsa;
    libospf_lsa_t summary_lsa;
    uint8_t router_body[16];
    uint8_t summary_body[8];
    const libospf_lsa_t *items[2];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route;

    make_router_lsa_with_stub(&router_lsa, valid_cfg.router_id, 0xac100000u,
                              0xffff0000u, 100u, router_body,
                              sizeof(router_body));
    make_summary_lsa(&summary_lsa, 0xac100001u, 0x02020202u, 0xffff0000u,
                     1u, summary_body, sizeof(summary_body));
    items[0] = &summary_lsa;
    items[1] = &router_lsa;
    snapshot.items = items;
    snapshot.count = 2u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(172, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(16, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(16, route.prefix_len);
    TEST_ASSERT_EQ_INT(100, route.metric);
    TEST_ASSERT_EQ_INT(valid_cfg.router_id, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_INTRA_AREA, route.path_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_rejects_malformed_summary_lsa_body(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t router_lsa;
    libospf_lsa_t summary_lsa;
    uint8_t router_body[16];
    uint8_t summary_body[4];
    const libospf_lsa_t *items[2];
    libospf_lsdb_snapshot_t snapshot;

    make_router_lsa_with_stub(&router_lsa, valid_cfg.router_id, 0xc0a80100u,
                              0xffffff00u, 10u, router_body,
                              sizeof(router_body));
    libospf_lsa_init(&summary_lsa);
    memset(summary_body, 0, sizeof(summary_body));
    summary_lsa.version = LIBOSPF_VERSION_2;
    summary_lsa.type = LIBOSPF_LSA_SUMMARY;
    summary_lsa.raw_type = LIBOSPF_LSA_SUMMARY;
    summary_lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    summary_lsa.id = 0xac100000u;
    summary_lsa.adv_router = 0x02020202u;
    summary_lsa.sequence = 0x80000001u;
    summary_lsa.length = 24u;
    summary_lsa.body = summary_body;
    summary_lsa.body_len = sizeof(summary_body);

    items[0] = &router_lsa;
    items[1] = &summary_lsa;
    snapshot.items = items;
    snapshot.count = 2u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN, libospf_spf_run(&spf));

    libospf_spf_destroy(&spf);
}

int main(void)
{
    const test_case_t tests[] = {
        {"spf lifecycle empty routes not found",
         test_spf_lifecycle_empty_routes_not_found},
        {"spf pop route rejects null route",
         test_spf_pop_route_rejects_null_route},
        {"spf init rejects null inputs and invalid version",
         test_spf_init_rejects_null_inputs_and_invalid_version},
        {"spf destroy allows null and double destroy",
         test_spf_destroy_allows_null_and_double_destroy},
        {"spf reinit rejects initialized context",
         test_spf_reinit_rejects_initialized_context},
        {"spf load lsdb snapshot validates context and snapshot",
         test_spf_load_lsdb_snapshot_validates_context_and_snapshot},
        {"spf run validates context", test_spf_run_validates_context},
        {"spf pop route validates context",
         test_spf_pop_route_validates_context},
        {"spf init reports allocation failure",
         test_spf_init_reports_allocation_failure},
        {"spf reinit rejects before invalid version or allocation",
         test_spf_reinit_rejects_before_invalid_version_or_allocation},
        {"spf v2 router lsa stub network route",
         test_spf_v2_router_lsa_stub_network_route},
        {"spf v2 root transit link installs network lsa route",
         test_spf_v2_root_transit_link_installs_network_lsa_route},
        {"spf v2 router lsa TOS metrics do not shift links",
         test_spf_v2_router_lsa_tos_metrics_do_not_shift_links},
        {"spf v2 installs remote router stub route",
         test_spf_v2_installs_remote_router_stub_route},
        {"spf v2 reaches remote router through network vertex",
         test_spf_v2_reaches_remote_router_through_network_vertex},
        {"spf v2 remote stub route has neighbor next hop",
         test_spf_v2_remote_stub_route_has_neighbor_next_hop},
        {"spf v2 installs summary after intra area routes",
         test_spf_v2_installs_summary_after_intra_area_routes},
        {"spf v2 intra area route wins over summary",
         test_spf_v2_intra_area_route_wins_over_summary},
        {"spf v2 rejects malformed summary lsa body",
         test_spf_v2_rejects_malformed_summary_lsa_body},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
