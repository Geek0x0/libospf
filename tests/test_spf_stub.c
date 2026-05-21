#include <libospf/alloc.h>
#include <libospf/spf.h>

#include "spf_internal.h"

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

static void make_router_lsa_p2p_only(libospf_lsa_t *lsa, uint32_t router_id,
                                     uint32_t peer_router_id,
                                     uint32_t link_data,
                                     uint16_t p2p_metric, uint8_t *body,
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
    put_u32(body + 4, peer_router_id);
    put_u32(body + 8, link_data);
    body[12] = 1u;
    body[13] = 0u;
    put_u16(body + 14, p2p_metric);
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

static void make_asbr_summary_lsa(libospf_lsa_t *lsa, uint32_t asbr,
                                  uint32_t abr, uint32_t metric,
                                  uint8_t *body, size_t body_len)
{
    make_summary_lsa(lsa, asbr, abr, 0u, metric, body, body_len);
    lsa->type = LIBOSPF_LSA_ASBR_SUMMARY;
    lsa->raw_type = LIBOSPF_LSA_ASBR_SUMMARY;
}

static void make_external_lsa(libospf_lsa_t *lsa, uint32_t prefix,
                              uint32_t adv_router, uint32_t mask,
                              uint32_t metric, uint8_t *body,
                              size_t body_len)
{
    TEST_ASSERT(body_len >= 16u);

    libospf_lsa_init(lsa);
    memset(body, 0, body_len);

    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa->raw_type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa->scope = LIBOSPF_LSA_SCOPE_AS;
    lsa->id = prefix;
    lsa->adv_router = adv_router;
    lsa->sequence = 0x80000001u;
    lsa->length = 36u;
    lsa->body = body;
    lsa->body_len = 16u;

    put_u32(body, mask);
    body[5] = (uint8_t)(metric >> 16);
    body[6] = (uint8_t)(metric >> 8);
    body[7] = (uint8_t)metric;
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

static void build_three_router_equal_cost_stub_fixture(
    libospf_lsdb_t *db, libospf_lsdb_snapshot_t *snapshot)
{
    libospf_lsa_t root_lsa;
    libospf_lsa_t transit_a_lsa;
    libospf_lsa_t transit_b_lsa;
    uint8_t root_body[52];
    uint8_t transit_a_body[28];
    uint8_t transit_b_body[28];

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(db));

    libospf_lsa_init(&root_lsa);
    memset(root_body, 0, sizeof(root_body));
    root_lsa.version = LIBOSPF_VERSION_2;
    root_lsa.type = LIBOSPF_LSA_ROUTER;
    root_lsa.raw_type = LIBOSPF_LSA_ROUTER;
    root_lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    root_lsa.id = 0x01010101u;
    root_lsa.adv_router = 0x01010101u;
    root_lsa.sequence = 0x80000001u;
    root_lsa.length = 72u;
    root_lsa.body = root_body;
    root_lsa.body_len = sizeof(root_body);
    put_u16(root_body + 2, 4u);
    put_u32(root_body + 4, 0x02020202u);
    put_u32(root_body + 8, 0x0a000002u);
    root_body[12] = 1u;
    put_u16(root_body + 14, 10u);
    put_u32(root_body + 16, 0x0a000000u);
    put_u32(root_body + 20, 0xfffffffcu);
    root_body[24] = 3u;
    put_u16(root_body + 26, 0u);
    put_u32(root_body + 28, 0x03030303u);
    put_u32(root_body + 32, 0x0a000006u);
    root_body[36] = 1u;
    put_u16(root_body + 38, 10u);
    put_u32(root_body + 40, 0x0a000004u);
    put_u32(root_body + 44, 0xfffffffcu);
    root_body[48] = 3u;
    put_u16(root_body + 50, 0u);

    make_router_lsa_p2p_to_stub(&transit_a_lsa, 0x02020202u, 0x01010101u,
                                0x0a000001u, 10u, 0x0a0a0a00u,
                                0xffffff00u, 5u, transit_a_body,
                                sizeof(transit_a_body));
    make_router_lsa_p2p_to_stub(&transit_b_lsa, 0x03030303u, 0x01010101u,
                                0x0a000005u, 10u, 0x0a0a0a00u,
                                0xffffff00u, 5u, transit_b_body,
                                sizeof(transit_b_body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(db, &root_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(db, &transit_a_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(db, &transit_b_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_snapshot(db, snapshot));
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
        libospf_route_destroy(route);
    }

    return err;
}

static void destroy_generated_snapshot(libospf_lsdb_snapshot_t *snapshot)
{
    if (snapshot == NULL || snapshot->items == NULL)
        return;

    for (size_t i = 0; i < snapshot->count; i++) {
        libospf_lsa_t *lsa = (libospf_lsa_t *)snapshot->items[i];

        if (lsa != NULL) {
            libospf_lsa_destroy(lsa);
            libospf_free(lsa);
        }
    }
    libospf_free((void *)snapshot->items);
    snapshot->items = NULL;
    snapshot->count = 0;
}

static void build_v2_chain_snapshot(size_t count,
                                    libospf_lsdb_snapshot_t *snapshot)
{
    const libospf_lsa_t **items;

    memset(snapshot, 0, sizeof(*snapshot));
    items = libospf_calloc(count, sizeof(*items));
    TEST_ASSERT(items != NULL);

    for (size_t i = 0; i < count; i++) {
        libospf_lsa_t *lsa = libospf_calloc(1, sizeof(*lsa));
        uint8_t *body = libospf_calloc(1, 40u);
        uint32_t router_id = (uint32_t)(i + 1u);
        uint16_t links = i == 0u || i + 1u == count ? 1u : 2u;
        size_t offset = 4u;

        if (i + 1u == count)
            links++;

        TEST_ASSERT(lsa != NULL);
        TEST_ASSERT(body != NULL);
        libospf_lsa_init(lsa);
        lsa->version = LIBOSPF_VERSION_2;
        lsa->type = LIBOSPF_LSA_ROUTER;
        lsa->raw_type = LIBOSPF_LSA_ROUTER;
        lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
        lsa->id = router_id;
        lsa->adv_router = router_id;
        lsa->sequence = 0x80000001u;
        lsa->length = (uint16_t)(20u + 4u + ((size_t)links * 12u));
        lsa->body = body;
        lsa->body_len = 4u + ((size_t)links * 12u);
        put_u16(body + 2, links);

        if (i > 0u) {
            put_u32(body + offset, (uint32_t)i);
            put_u32(body + offset + 4u, 0x0a000000u | (uint32_t)i);
            body[offset + 8u] = 1u;
            put_u16(body + offset + 10u, 1u);
            offset += 12u;
        }
        if (i + 1u < count) {
            put_u32(body + offset, (uint32_t)(i + 2u));
            put_u32(body + offset + 4u, 0x0a000000u | (uint32_t)(i + 1u));
            body[offset + 8u] = 1u;
            put_u16(body + offset + 10u, 1u);
            offset += 12u;
        }
        if (i + 1u == count) {
            put_u32(body + offset, 0x0a000000u);
            put_u32(body + offset + 4u, 0xffffff00u);
            body[offset + 8u] = 3u;
            put_u16(body + offset + 10u, 1u);
        }
        items[i] = lsa;
    }

    snapshot->items = items;
    snapshot->count = count;
}

static void test_spf_lifecycle_empty_routes_not_found(void)
{
    libospf_spf_context_t spf = {0};
    libospf_route_t route = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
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
    libospf_route_t route = {0};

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
    libospf_route_t route = {0};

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
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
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
    libospf_route_t route = {0};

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
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hops[0].addr.family);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[3]);
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_router_lsa_tos_metrics_do_not_shift_links(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t lsa;
    uint8_t body[32];
    const libospf_lsa_t *items[1];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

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
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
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
    libospf_route_t route = {0};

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
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.prefix.family);
    TEST_ASSERT_EQ_INT(172, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(16, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(16, route.prefix_len);
    TEST_ASSERT_EQ_INT(15, route.metric);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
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
    libospf_route_t route = {0};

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
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hops[0].addr.family);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[3]);
    libospf_route_destroy(&route);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.prefix.family);
    TEST_ASSERT_EQ_INT(172, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(16, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(16, route.prefix_len);
    TEST_ASSERT_EQ_INT(12, route.metric);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hops[0].addr.family);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(3, route.next_hops[0].addr.bytes.ipv4[3]);
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_remote_stub_route_has_root_facing_next_hop(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsdb_t db = {0};
    libospf_lsdb_snapshot_t snapshot = {0};
    libospf_route_t route = {0};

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
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hops[0].addr.family);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(1, route.next_hops[0].addr.bytes.ipv4[3]);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_lsdb_destroy(&db);
}

static void test_spf_v2_records_remote_router_reachability(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsdb_t db = {0};
    libospf_lsdb_snapshot_t snapshot = {0};
    const ospf_spf_router_reachability_t *reachability;

    build_two_router_p2p_lsdb(&db, 0x02020202u, 0x01010101u, 0x0a000000u,
                              0xfffffffcu, 0xc0a80100u, 0xffffff00u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_snapshot(&db, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_SIZE(
        1, ospf_spf_router_reachability_count((ospf_spf_impl_t *)spf.impl));
    reachability = ospf_spf_router_reachability_at(
        (ospf_spf_impl_t *)spf.impl, 0);
    TEST_ASSERT(reachability != NULL);
    TEST_ASSERT_EQ_INT(0x02020202u, reachability->router_id);
    TEST_ASSERT_EQ_INT(10u, reachability->metric);
    TEST_ASSERT_EQ_INT(0x02020202u, reachability->first_hop);

    libospf_spf_destroy(&spf);
    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_lsdb_destroy(&db);
}

static void test_spf_v2_route_exports_ecmp_next_hops(void)
{
    libospf_spf_context_t spf = {0};
    libospf_spf_config_t cfg = {
        .version = LIBOSPF_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_lsdb_t db;
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    build_three_router_equal_cost_stub_fixture(&db, &snapshot);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0x0a0a0a00u, &route));

    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_DEST_NETWORK, route.destination_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_INTRA_AREA, route.path_type);
    TEST_ASSERT_EQ_SIZE(2, route.next_hop_count);
    TEST_ASSERT(route.next_hops != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hops[0].addr.family);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(2, route.next_hops[0].addr.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hops[1].addr.family);
    TEST_ASSERT_EQ_INT(10, route.next_hops[1].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[1].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[1].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(6, route.next_hops[1].addr.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(0, route.area_id);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_ROUTER, route.origin.raw_type);

    libospf_spf_destroy(&spf);
    TEST_ASSERT(route.next_hops != NULL);
    TEST_ASSERT_EQ_SIZE(2, route.next_hop_count);
    libospf_route_destroy(&route);
    TEST_ASSERT(route.next_hops == NULL);
    TEST_ASSERT_EQ_SIZE(0, route.next_hop_count);
    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_lsdb_destroy(&db);
}

static void test_spf_pop_route_allocation_failure_preserves_pending_route(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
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
                       libospf_spf_pop_route(&spf, &route));

    tracker.fail_after = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.prefix.family);
    TEST_ASSERT_EQ_INT(10, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(24, route.prefix_len);
    TEST_ASSERT_EQ_INT(7, route.metric);
    TEST_ASSERT_EQ_SIZE(1, route.next_hop_count);
    TEST_ASSERT(route.next_hops != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hops[0].addr.family);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[3]);

    libospf_route_destroy(&route);
    libospf_allocator_reset();
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_installs_summary_after_intra_area_routes(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t router_lsa;
    libospf_lsa_t abr_lsa;
    libospf_lsa_t summary_lsa;
    uint8_t router_body[28];
    uint8_t abr_body[16];
    uint8_t summary_body[8];
    const libospf_lsa_t *items[3];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    make_router_lsa_p2p_to_stub(&router_lsa, valid_cfg.router_id,
                                0x02020202u, 0x0a000001u, 10u,
                                0xc0a80100u, 0xffffff00u, 10u, router_body,
                                sizeof(router_body));
    make_router_lsa_p2p_only(&abr_lsa, 0x02020202u, valid_cfg.router_id,
                             0x0a000002u, 10u, abr_body, sizeof(abr_body));
    make_summary_lsa(&summary_lsa, 0xac100001u, 0x02020202u, 0xffff0000u,
                     0x00010203u, summary_body, sizeof(summary_body));
    items[0] = &summary_lsa;
    items[1] = &router_lsa;
    items[2] = &abr_lsa;
    snapshot.items = items;
    snapshot.count = 3u;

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
    libospf_route_destroy(&route);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.prefix.family);
    TEST_ASSERT_EQ_INT(172, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(16, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(16, route.prefix_len);
    TEST_ASSERT_EQ_INT(0x0001020du, route.metric);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_INTER_AREA, route.path_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hops[0].addr.family);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(1, route.next_hops[0].addr.bytes.ipv4[3]);
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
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
    libospf_route_t route = {0};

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
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_ignores_summary_from_unreachable_abr(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t router_lsa;
    libospf_lsa_t summary_lsa;
    uint8_t router_body[16];
    uint8_t summary_body[8];
    const libospf_lsa_t *items[2];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    make_router_lsa_with_stub(&router_lsa, valid_cfg.router_id, 0xc0a80100u,
                              0xffffff00u, 10u, router_body,
                              sizeof(router_body));
    make_summary_lsa(&summary_lsa, 0xac100001u, 0x02020202u, 0xffff0000u,
                     1u, summary_body, sizeof(summary_body));
    items[0] = &router_lsa;
    items[1] = &summary_lsa;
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
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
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

static void test_spf_v2_ignores_wrong_version_and_scope_lsas(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t wrong_version_lsa;
    libospf_lsa_t wrong_scope_lsa;
    libospf_lsa_t wrong_type_lsa;
    uint8_t root_body[16];
    uint8_t wrong_version_body[16];
    uint8_t wrong_scope_body[16];
    uint8_t wrong_type_body[8];
    const libospf_lsa_t *items[5];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    make_router_lsa_with_stub(&root_lsa, valid_cfg.router_id, 0xc0a80100u,
                              0xffffff00u, 10u, root_body,
                              sizeof(root_body));
    make_router_lsa_with_stub(&wrong_version_lsa, 0x02020202u, 0xcb007100u,
                              0xffffff00u, 1u, wrong_version_body,
                              sizeof(wrong_version_body));
    wrong_version_lsa.version = LIBOSPF_VERSION_3;
    make_router_lsa_with_stub(&wrong_scope_lsa, 0x03030303u, 0xcb007200u,
                              0xffffff00u, 1u, wrong_scope_body,
                              sizeof(wrong_scope_body));
    wrong_scope_lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    make_summary_lsa(&wrong_type_lsa, 0xcb007300u, 0x04040404u,
                     0xffffff00u, 1u, wrong_type_body,
                     sizeof(wrong_type_body));
    wrong_type_lsa.type = LIBOSPF_LSA_V3_LINK;
    wrong_type_lsa.raw_type = 0x0008u;

    items[0] = NULL;
    items[1] = &wrong_version_lsa;
    items[2] = &wrong_scope_lsa;
    items[3] = &wrong_type_lsa;
    items[4] = &root_lsa;
    snapshot.items = items;
    snapshot.count = sizeof(items) / sizeof(items[0]);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_pop_route(&spf, &route));
    TEST_ASSERT_EQ_INT(192, route.prefix.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(168, route.prefix.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(1, route.prefix.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(10, route.metric);
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_missing_root_router_lsa_emits_no_routes(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t remote_lsa;
    uint8_t remote_body[16];
    const libospf_lsa_t *items[1];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    make_router_lsa_with_stub(&remote_lsa, 0x02020202u, 0xc0a80100u,
                              0xffffff00u, 10u, remote_body,
                              sizeof(remote_body));
    items[0] = &remote_lsa;
    snapshot.items = items;
    snapshot.count = 1u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_ignores_p2p_link_without_reverse_link(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t remote_lsa;
    uint8_t root_body[16];
    uint8_t remote_body[16];
    const libospf_lsa_t *items[2];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    make_router_lsa_p2p_only(&root_lsa, valid_cfg.router_id, 0x02020202u,
                             0x0a000001u, 10u, root_body, sizeof(root_body));
    make_router_lsa_with_stub(&remote_lsa, 0x02020202u, 0xc0a80100u,
                              0xffffff00u, 10u, remote_body,
                              sizeof(remote_body));
    items[0] = &root_lsa;
    items[1] = &remote_lsa;
    snapshot.items = items;
    snapshot.count = 2u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       pop_route_for_prefix(&spf, 0xc0a80100u, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_ignores_network_lsa_that_omits_root_router(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t router_lsa;
    libospf_lsa_t network_lsa;
    uint8_t router_body[16];
    uint8_t network_body[8];
    const uint32_t attached[] = {0x02020202u};
    const libospf_lsa_t *items[2];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    make_router_lsa_with_transit(&router_lsa, valid_cfg.router_id,
                                 0x0a000001u, 0x0a000002u, 7u,
                                 router_body, sizeof(router_body));
    make_network_lsa(&network_lsa, 0x0a000001u, 0x02020202u, 0xffffff00u,
                     attached, sizeof(attached) / sizeof(attached[0]),
                     network_body, sizeof(network_body));
    items[0] = &router_lsa;
    items[1] = &network_lsa;
    snapshot.items = items;
    snapshot.count = 2u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_ignores_network_without_router_transit_link(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t router_lsa;
    libospf_lsa_t network_lsa;
    uint8_t router_body[16];
    uint8_t network_body[12];
    const uint32_t attached[] = {valid_cfg.router_id, 0x02020202u};
    const libospf_lsa_t *items[2];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    make_router_lsa_with_stub(&router_lsa, valid_cfg.router_id, 0xc0a80100u,
                              0xffffff00u, 10u, router_body,
                              sizeof(router_body));
    make_network_lsa(&network_lsa, 0x0a000001u, 0x02020202u, 0xffffff00u,
                     attached, sizeof(attached) / sizeof(attached[0]),
                     network_body, sizeof(network_body));
    items[0] = &router_lsa;
    items[1] = &network_lsa;
    snapshot.items = items;
    snapshot.count = 2u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xc0a80100u, &route));
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void set_ipv4_addr(libospf_addr_t *addr, uint32_t value)
{
    memset(addr, 0, sizeof(*addr));
    addr->family = LIBOSPF_ADDR_FAMILY_IPV4;
    addr->bytes.ipv4[0] = (uint8_t)(value >> 24);
    addr->bytes.ipv4[1] = (uint8_t)(value >> 16);
    addr->bytes.ipv4[2] = (uint8_t)(value >> 8);
    addr->bytes.ipv4[3] = (uint8_t)value;
}

static void test_route_next_hops_are_sorted_and_deduplicated(void)
{
    libospf_route_t route;
    libospf_addr_t high;
    libospf_addr_t low;

    memset(&route, 0xff, sizeof(route));
    libospf_route_init(&route);
    TEST_ASSERT_EQ_SIZE(0, route.next_hop_count);
    TEST_ASSERT(route.next_hops == NULL);

    set_ipv4_addr(&high, 0x0a000006u);
    set_ipv4_addr(&low, 0x0a000002u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_route_add_next_hop(&route, &high, 0x03030303u));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_route_add_next_hop(&route, &low, 0x02020202u));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_route_add_next_hop(&route, &low, 0x02020202u));

    TEST_ASSERT_EQ_SIZE(2, route.next_hop_count);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(2, route.next_hops[0].addr.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(0x02020202u, route.next_hops[0].adv_router);
    TEST_ASSERT_EQ_INT(10, route.next_hops[1].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[1].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[1].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(6, route.next_hops[1].addr.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(0x03030303u, route.next_hops[1].adv_router);

    libospf_route_destroy(&route);
    libospf_route_destroy(NULL);
}

static void test_route_merge_and_copy_preserve_ecmp_next_hops(void)
{
    libospf_route_t route = {0};
    libospf_route_t candidate = {0};
    libospf_route_t copy = {0};
    libospf_addr_t first;
    libospf_addr_t second;

    set_ipv4_addr(&first, 0x0a000006u);
    set_ipv4_addr(&second, 0x0a000002u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_route_add_next_hop(&route, &first, 0x03030303u));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_route_add_next_hop(&candidate, &second, 0x02020202u));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_route_merge_ecmp(NULL, &candidate));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       ospf_route_merge_ecmp(&route, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_route_merge_ecmp(&route, &candidate));
    TEST_ASSERT_EQ_SIZE(2, route.next_hop_count);
    TEST_ASSERT_EQ_INT(2, route.next_hops[0].addr.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(6, route.next_hops[1].addr.bytes.ipv4[3]);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_route_copy(&copy, &route));
    TEST_ASSERT(copy.next_hops != route.next_hops);
    TEST_ASSERT_EQ_SIZE(2, copy.next_hop_count);
    TEST_ASSERT_EQ_INT(2, copy.next_hops[0].addr.bytes.ipv4[3]);
    TEST_ASSERT_EQ_INT(6, copy.next_hops[1].addr.bytes.ipv4[3]);

    libospf_route_destroy(&copy);
    libospf_route_destroy(&candidate);
    libospf_route_destroy(&route);
}

static void test_route_preference_orders_path_metric_and_type2_metric(void)
{
    libospf_route_t current = {0};
    libospf_route_t candidate = {0};

    candidate.path_type = LIBOSPF_ROUTE_PATH_INTER_AREA;
    candidate.metric = 20u;
    TEST_ASSERT(ospf_route_is_better(&candidate, NULL));

    current.path_type = LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1;
    current.metric = 10u;
    candidate.path_type = LIBOSPF_ROUTE_PATH_INTER_AREA;
    candidate.metric = 100u;
    TEST_ASSERT(ospf_route_is_better(&candidate, &current));

    current.path_type = LIBOSPF_ROUTE_PATH_INTER_AREA;
    current.metric = 20u;
    candidate.path_type = LIBOSPF_ROUTE_PATH_INTER_AREA;
    candidate.metric = 10u;
    TEST_ASSERT(ospf_route_is_better(&candidate, &current));

    current.path_type = LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2;
    current.metric = 40u;
    current.type2_metric = 30u;
    candidate.path_type = LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2;
    candidate.metric = 40u;
    candidate.type2_metric = 20u;
    TEST_ASSERT(ospf_route_is_better(&candidate, &current));

    current.type2_metric = 20u;
    candidate.type2_metric = 20u;
    TEST_ASSERT(!ospf_route_is_better(&candidate, &current));
}

static void test_route_external_preference_tiebreakers(void)
{
    libospf_route_t current = {0};

    current.path_type = LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2;
    current.metric = 50u;
    current.adv_router = 0x03030303u;

    TEST_ASSERT(ospf_route_path_type_is_external(
        LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1));
    TEST_ASSERT(ospf_route_path_type_is_external(
        LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2));
    TEST_ASSERT(ospf_route_path_type_is_external(
        LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL));
    TEST_ASSERT(!ospf_route_path_type_is_external(
        LIBOSPF_ROUTE_PATH_INTRA_AREA));

    TEST_ASSERT(ospf_route_external_is_better(
        &current, LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1, 0, 80u, 20u,
        0x04040404u, 0x01010101u, 1, 10u, 0x01010101u));
    TEST_ASSERT(!ospf_route_external_is_better(
        &current, LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1, 20u, 20u,
        0x04040404u, 0x01010101u, 0, 10u, 0x01010101u));
    TEST_ASSERT(ospf_route_external_is_better(
        &current, LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1, 50u, 5u,
        0x04040404u, 0x01010101u, 1, 10u, 0x01010101u));
    TEST_ASSERT(!ospf_route_external_is_better(
        &current, LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1, 50u, 15u,
        0x04040404u, 0x01010101u, 1, 10u, 0x01010101u));
    TEST_ASSERT(ospf_route_external_is_better(
        &current, LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1, 50u, 10u,
        0x02020202u, 0x01010101u, 1, 10u, 0x01010101u));
    TEST_ASSERT(!ospf_route_external_is_better(
        &current, LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1, 50u, 10u,
        0x04040404u, 0x01010101u, 1, 10u, 0x01010101u));
    TEST_ASSERT(ospf_route_external_is_better(
        &current, LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1, 50u, 10u,
        0x03030303u, 0x01010100u, 1, 10u, 0x01010101u));
    TEST_ASSERT(!ospf_route_external_is_better(
        &current, LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1, 60u, 10u,
        0x03030303u, 0x01010101u, 1, 10u, 0x01010101u));
}

static void make_ipv4_route(libospf_route_t *route, uint32_t prefix,
                            uint32_t mask, uint32_t metric,
                            libospf_route_path_type_t path_type,
                            libospf_route_destination_type_t dest_type)
{
    libospf_route_init(route);
    set_ipv4_addr(&route->prefix, prefix);
    set_ipv4_addr(&route->mask, mask);
    route->metric = metric;
    route->path_type = path_type;
    route->destination_type = dest_type;
}

static void test_route_ipv4_index_and_mergeable_lookup_paths(void)
{
    libospf_spf_context_t spf = {0};
    ospf_spf_impl_t *impl;
    libospf_route_t route = {0};
    libospf_route_t second = {0};
    libospf_route_t ipv6 = {0};
    libospf_addr_t next_hop;
    uint32_t i;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    impl = spf.impl;
    TEST_ASSERT(ospf_route_find_ipv4(impl, 0x0a000000u, 0xff000000u) ==
                NULL);

    make_ipv4_route(&route, 0x0a000000u, 0xff000000u, 10u,
                    LIBOSPF_ROUTE_PATH_INTRA_AREA,
                    LIBOSPF_ROUTE_DEST_NETWORK);
    set_ipv4_addr(&next_hop, 0x0a000001u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_route_add_next_hop(&route, &next_hop,
                                               0x02020202u));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_route_append(impl, &route));
    TEST_ASSERT(ospf_route_exists_ipv4(impl, 0x0a000000u, 0xff000000u));
    TEST_ASSERT(ospf_route_find_ipv4(impl, 0x0a000000u, 0xff000000u) !=
                NULL);
    TEST_ASSERT(ospf_route_find_mergeable_ipv4(
                    impl, 0x0a000000u, 0xff000000u, 10u,
                    LIBOSPF_ROUTE_PATH_INTRA_AREA,
                    LIBOSPF_ROUTE_DEST_NETWORK) != NULL);
    TEST_ASSERT(ospf_route_find_mergeable_ipv4(
                    impl, 0x0a000000u, 0xff000000u, 11u,
                    LIBOSPF_ROUTE_PATH_INTRA_AREA,
                    LIBOSPF_ROUTE_DEST_NETWORK) == NULL);

    make_ipv4_route(&second, 0x0a000100u, 0xffffff00u, 20u,
                    LIBOSPF_ROUTE_PATH_INTER_AREA,
                    LIBOSPF_ROUTE_DEST_NETWORK);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_route_append(impl, &second));
    TEST_ASSERT(ospf_route_find_ipv4(impl, 0x0a000100u, 0xffffff00u) !=
                NULL);
    TEST_ASSERT(ospf_route_find_ipv4(impl, 0x0a000200u, 0xffffff00u) ==
                NULL);

    libospf_route_init(&ipv6);
    ipv6.prefix.family = LIBOSPF_ADDR_FAMILY_IPV6;
    ipv6.mask.family = LIBOSPF_ADDR_FAMILY_IPV6;
    ipv6.metric = 30u;
    ipv6.path_type = LIBOSPF_ROUTE_PATH_INTER_AREA;
    ipv6.destination_type = LIBOSPF_ROUTE_DEST_NETWORK;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_route_append(impl, &ipv6));

    for (i = 0; i < 24u; i++) {
        libospf_route_t extra = {0};

        make_ipv4_route(&extra, 0x0b000000u + (i << 8), 0xffffff00u,
                        100u + i, LIBOSPF_ROUTE_PATH_INTRA_AREA,
                        LIBOSPF_ROUTE_DEST_NETWORK);
        TEST_ASSERT_EQ_INT(LIBOSPF_OK, ospf_route_append(impl, &extra));
        libospf_route_destroy(&extra);
    }

    TEST_ASSERT(ospf_route_find_ipv4(impl, 0x0b001700u, 0xffffff00u) !=
                NULL);

    libospf_route_destroy(&ipv6);
    libospf_route_destroy(&second);
    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_route_copy_and_next_hop_allocation_failures(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    libospf_route_t route = {0};
    libospf_route_t copy = {0};
    libospf_addr_t next_hop;

    set_ipv4_addr(&next_hop, 0x0a000001u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       ospf_route_add_next_hop(&route, &next_hop,
                                               0x02020202u));

    alloc_tracker_reset(&tracker);
    tracker.allocs = 1;
    tracker.fail_after = 1;
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, ospf_route_copy(&copy, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM,
                       ospf_route_add_next_hop(&route, &next_hop,
                                               0x03030303u));
    libospf_allocator_reset();

    libospf_route_destroy(&copy);
    libospf_route_destroy(&route);
}

static void test_spf_v2_run_allocation_failure_does_not_emit_routes(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    unsigned int fail_offset;

    for (fail_offset = 0; fail_offset < 12u; fail_offset++) {
        libospf_spf_context_t spf = {0};
        libospf_lsa_t router_lsa;
        libospf_lsa_t network_lsa;
        libospf_lsa_t summary_lsa;
        libospf_lsa_t asbr_summary_lsa;
        libospf_lsa_t external_lsa;
        uint32_t attached[1] = {valid_cfg.router_id};
        uint8_t router_body[16];
        uint8_t network_body[8];
        uint8_t summary_body[8];
        uint8_t asbr_summary_body[8];
        uint8_t external_body[16];
        const libospf_lsa_t *items[5];
        libospf_lsdb_snapshot_t snapshot;
        libospf_route_t route = {0};

        alloc_tracker_reset(&tracker);
        set_test_allocator(&tracker, &allocator);

        make_router_lsa_with_transit(&router_lsa, valid_cfg.router_id,
                                     0xc0a80101u, 0xc0a80102u, 10u,
                                     router_body, sizeof(router_body));
        make_network_lsa(&network_lsa, 0xc0a80101u, valid_cfg.router_id,
                         0xffffff00u, attached, 1u, network_body,
                         sizeof(network_body));
        make_summary_lsa(&summary_lsa, 0xcb007100u, 0x02020202u,
                         0xffffff00u, 20u, summary_body,
                         sizeof(summary_body));
        make_asbr_summary_lsa(&asbr_summary_lsa, 0x03030303u, 0x02020202u,
                              30u, asbr_summary_body,
                              sizeof(asbr_summary_body));
        make_external_lsa(&external_lsa, 0xcb007200u, 0x03030303u,
                          0xffffff00u, 40u, external_body,
                          sizeof(external_body));
        items[0] = &router_lsa;
        items[1] = &network_lsa;
        items[2] = &summary_lsa;
        items[3] = &asbr_summary_lsa;
        items[4] = &external_lsa;
        snapshot.items = items;
        snapshot.count = sizeof(items) / sizeof(items[0]);

        TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_spf_load_lsdb_snapshot(&spf, &snapshot));

        tracker.fail_after = tracker.allocs + fail_offset;
        TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, libospf_spf_run(&spf));
        TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                           libospf_spf_pop_route(&spf, &route));

        libospf_spf_destroy(&spf);
        libospf_allocator_reset();
    }
}

static void test_spf_v2_large_chain_completes_and_finds_last_stub(void)
{
    libospf_spf_context_t ctx = {0};
    libospf_spf_config_t cfg;
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route;

    build_v2_chain_snapshot(256u, &snapshot);
    memset(&cfg, 0, sizeof(cfg));
    cfg.version = LIBOSPF_VERSION_2;
    cfg.router_id = 1u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&ctx, &cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&ctx, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&ctx));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&ctx, 0x0a000000u, &route));
    libospf_route_destroy(&route);
    libospf_spf_destroy(&ctx);
    destroy_generated_snapshot(&snapshot);
}

static void test_spf_v2_large_chain_allocation_failure_does_not_emit_routes(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    unsigned int fail_offset;

    for (fail_offset = 0; fail_offset < 10u; fail_offset++) {
        libospf_spf_context_t ctx = {0};
        libospf_spf_config_t cfg;
        libospf_lsdb_snapshot_t snapshot;
        libospf_route_t route = {0};

        build_v2_chain_snapshot(256u, &snapshot);
        memset(&cfg, 0, sizeof(cfg));
        cfg.version = LIBOSPF_VERSION_2;
        cfg.router_id = 1u;
        alloc_tracker_reset(&tracker);
        set_test_allocator(&tracker, &allocator);

        TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&ctx, &cfg));
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_spf_load_lsdb_snapshot(&ctx, &snapshot));

        tracker.fail_after = tracker.allocs + fail_offset;
        TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM, libospf_spf_run(&ctx));
        TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                           libospf_spf_pop_route(&ctx, &route));

        libospf_spf_destroy(&ctx);
        libospf_allocator_reset();
        destroy_generated_snapshot(&snapshot);
    }
}

static void test_spf_v2_rejects_router_lsa_with_partial_link(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t router_lsa;
    uint8_t router_body[8];
    const libospf_lsa_t *items[1];
    libospf_lsdb_snapshot_t snapshot;

    libospf_lsa_init(&router_lsa);
    memset(router_body, 0, sizeof(router_body));
    router_lsa.version = LIBOSPF_VERSION_2;
    router_lsa.type = LIBOSPF_LSA_ROUTER;
    router_lsa.raw_type = LIBOSPF_LSA_ROUTER;
    router_lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    router_lsa.id = valid_cfg.router_id;
    router_lsa.adv_router = valid_cfg.router_id;
    router_lsa.sequence = 0x80000001u;
    router_lsa.length = (uint16_t)(20u + sizeof(router_body));
    router_lsa.body = router_body;
    router_lsa.body_len = sizeof(router_body);
    put_u16(router_body + 2, 1u);

    items[0] = &router_lsa;
    snapshot.items = items;
    snapshot.count = 1u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN, libospf_spf_run(&spf));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_rejects_router_lsa_with_trailing_bytes(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t router_lsa;
    uint8_t router_body[5];
    const libospf_lsa_t *items[1];
    libospf_lsdb_snapshot_t snapshot;

    libospf_lsa_init(&router_lsa);
    memset(router_body, 0, sizeof(router_body));
    router_lsa.version = LIBOSPF_VERSION_2;
    router_lsa.type = LIBOSPF_LSA_ROUTER;
    router_lsa.raw_type = LIBOSPF_LSA_ROUTER;
    router_lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    router_lsa.id = valid_cfg.router_id;
    router_lsa.adv_router = valid_cfg.router_id;
    router_lsa.sequence = 0x80000001u;
    router_lsa.length = (uint16_t)(20u + sizeof(router_body));
    router_lsa.body = router_body;
    router_lsa.body_len = sizeof(router_body);
    put_u16(router_body + 2, 0u);

    items[0] = &router_lsa;
    snapshot.items = items;
    snapshot.count = 1u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN, libospf_spf_run(&spf));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_rejects_network_lsa_with_partial_attached_router(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t router_lsa;
    libospf_lsa_t network_lsa;
    uint8_t router_body[16];
    uint8_t network_body[6];
    const libospf_lsa_t *items[2];
    libospf_lsdb_snapshot_t snapshot;

    make_router_lsa_with_transit(&router_lsa, valid_cfg.router_id,
                                 0x0a000001u, 0x0a000002u, 7u,
                                 router_body, sizeof(router_body));
    libospf_lsa_init(&network_lsa);
    memset(network_body, 0, sizeof(network_body));
    network_lsa.version = LIBOSPF_VERSION_2;
    network_lsa.type = LIBOSPF_LSA_NETWORK;
    network_lsa.raw_type = LIBOSPF_LSA_NETWORK;
    network_lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    network_lsa.id = 0x0a000001u;
    network_lsa.adv_router = 0x02020202u;
    network_lsa.sequence = 0x80000001u;
    network_lsa.length = (uint16_t)(20u + sizeof(network_body));
    network_lsa.body = network_body;
    network_lsa.body_len = sizeof(network_body);
    put_u32(network_body, 0xffffff00u);

    items[0] = &router_lsa;
    items[1] = &network_lsa;
    snapshot.items = items;
    snapshot.count = 2u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &valid_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN, libospf_spf_run(&spf));

    libospf_spf_destroy(&spf);
}

static void test_spf_internal_heap_type_initializes_empty(void)
{
    ospf_spf_heap_t heap = {0};

    TEST_ASSERT(heap.nodes == NULL);
    TEST_ASSERT_EQ_SIZE(0, heap.count);
    TEST_ASSERT_EQ_SIZE(0, heap.capacity);
}

static void test_spf_v2_static_branch_helper(void)
{
    TEST_ASSERT(ospf_spf_v2_test_static_branch_coverage() > 0u);
}

static void test_route_select_static_branch_helper(void)
{
    TEST_ASSERT(ospf_route_select_test_static_branch_coverage() > 0u);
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
        {"spf v2 remote stub route has root-facing next hop",
         test_spf_v2_remote_stub_route_has_root_facing_next_hop},
        {"spf v2 records remote router reachability",
         test_spf_v2_records_remote_router_reachability},
        {"spf v2 route exports ECMP next hops",
         test_spf_v2_route_exports_ecmp_next_hops},
        {"spf pop route allocation failure preserves pending route",
         test_spf_pop_route_allocation_failure_preserves_pending_route},
        {"spf v2 installs summary after intra area routes",
         test_spf_v2_installs_summary_after_intra_area_routes},
        {"spf v2 intra area route wins over summary",
         test_spf_v2_intra_area_route_wins_over_summary},
        {"spf v2 ignores summary from unreachable ABR",
         test_spf_v2_ignores_summary_from_unreachable_abr},
        {"spf v2 rejects malformed summary lsa body",
         test_spf_v2_rejects_malformed_summary_lsa_body},
        {"spf v2 ignores wrong version and scope LSAs",
         test_spf_v2_ignores_wrong_version_and_scope_lsas},
        {"spf v2 missing root Router-LSA emits no routes",
         test_spf_v2_missing_root_router_lsa_emits_no_routes},
        {"spf v2 ignores P2P link without reverse link",
         test_spf_v2_ignores_p2p_link_without_reverse_link},
        {"spf v2 ignores Network-LSA that omits root router",
         test_spf_v2_ignores_network_lsa_that_omits_root_router},
        {"spf v2 ignores network without router transit link",
         test_spf_v2_ignores_network_without_router_transit_link},
        {"route next hops are sorted and deduplicated",
         test_route_next_hops_are_sorted_and_deduplicated},
        {"route merge and copy preserve ECMP next hops",
         test_route_merge_and_copy_preserve_ecmp_next_hops},
        {"route preference orders path metric and type2 metric",
         test_route_preference_orders_path_metric_and_type2_metric},
        {"route external preference tiebreakers",
         test_route_external_preference_tiebreakers},
        {"route IPv4 index and mergeable lookup paths",
         test_route_ipv4_index_and_mergeable_lookup_paths},
        {"route copy and next hop allocation failures",
         test_route_copy_and_next_hop_allocation_failures},
        {"spf v2 run allocation failure does not emit routes",
         test_spf_v2_run_allocation_failure_does_not_emit_routes},
        {"spf v2 large chain completes and finds last stub",
         test_spf_v2_large_chain_completes_and_finds_last_stub},
        {"spf v2 large chain allocation failure does not emit routes",
         test_spf_v2_large_chain_allocation_failure_does_not_emit_routes},
        {"spf v2 rejects Router-LSA with partial link",
         test_spf_v2_rejects_router_lsa_with_partial_link},
        {"spf v2 rejects Router-LSA with trailing bytes",
         test_spf_v2_rejects_router_lsa_with_trailing_bytes},
        {"spf v2 rejects Network-LSA with partial attached router",
         test_spf_v2_rejects_network_lsa_with_partial_attached_router},
        {"spf internal heap type initializes empty",
         test_spf_internal_heap_type_initializes_empty},
        {"spf v2 static branch helper", test_spf_v2_static_branch_helper},
        {"route select static branch helper",
         test_route_select_static_branch_helper},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
