#include <libospf/alloc.h>
#include <libospf/spf.h>

#include "spf_internal.h"

#include "fixtures/alloc_tracker.h"
#include "test_main.h"

#define OSPF_V3_AREA_SCOPE_BITS 0x2000u
#define OSPF_V3_AS_SCOPE_BITS 0x4000u
#define OSPF_V3_ROUTER_LSA_RAW_TYPE                                           \
    (OSPF_V3_AREA_SCOPE_BITS | LIBOSPF_LSA_ROUTER)
#define OSPF_V3_NETWORK_LSA_RAW_TYPE                                          \
    (OSPF_V3_AREA_SCOPE_BITS | LIBOSPF_LSA_NETWORK)
#define OSPF_V3_INTER_AREA_PREFIX_LSA_RAW_TYPE                                \
    (OSPF_V3_AREA_SCOPE_BITS | LIBOSPF_LSA_V3_INTER_AREA_PREFIX)
#define OSPF_V3_INTER_AREA_ROUTER_LSA_RAW_TYPE                                \
    (OSPF_V3_AREA_SCOPE_BITS | LIBOSPF_LSA_V3_INTER_AREA_ROUTER)
#define OSPF_V3_AS_EXTERNAL_LSA_RAW_TYPE                                      \
    (OSPF_V3_AS_SCOPE_BITS | LIBOSPF_LSA_V3_AS_EXTERNAL)
#define OSPF_V3_NSSA_LSA_RAW_TYPE                                             \
    (OSPF_V3_AREA_SCOPE_BITS | LIBOSPF_LSA_V3_NSSA)
#define OSPF_V3_LINK_LSA_RAW_TYPE 0x0008u
#define OSPF_V3_INTRA_AREA_PREFIX_LSA_RAW_TYPE 0x2009u

#define OSPF_V3_ROUTER_LINK_P2P 1u
#define OSPF_V3_ROUTER_LINK_TRANSIT 2u
#define OSPF_V3_EXTERNAL_TYPE2_FLAG 0x40u
#define OSPF_V3_EXTERNAL_FORWARDING_ADDR_FLAG 0x20u
#define OSPF_V3_EXTERNAL_TAG_FLAG 0x10u

static const libospf_spf_config_t v3_cfg = {
    .version = LIBOSPF_VERSION_3,
    .router_id = 0x01010101u,
};

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_u24(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void set_v6(uint8_t *p, uint16_t a, uint16_t b, uint16_t c,
                   uint16_t d, uint16_t e, uint16_t f, uint16_t g,
                   uint16_t h)
{
    put_u16(p, a);
    put_u16(p + 2, b);
    put_u16(p + 4, c);
    put_u16(p + 6, d);
    put_u16(p + 8, e);
    put_u16(p + 10, f);
    put_u16(p + 12, g);
    put_u16(p + 14, h);
}

static void init_v3_lsa(libospf_lsa_t *lsa, libospf_lsa_type_t type,
                        libospf_lsa_scope_t scope, uint16_t raw_type,
                        uint32_t id, uint32_t adv_router, uint8_t *body,
                        size_t body_len)
{
    libospf_lsa_init(lsa);
    memset(body, 0, body_len);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = type;
    lsa->raw_type = raw_type;
    lsa->scope = scope;
    lsa->id = id;
    lsa->adv_router = adv_router;
    lsa->sequence = 0x80000001u;
    lsa->length = (uint16_t)(20u + body_len);
    lsa->body = body;
    lsa->body_len = body_len;
}

static void put_router_link(uint8_t *link, uint8_t type, uint32_t interface_id,
                            uint32_t neighbor_interface_id,
                            uint32_t neighbor_router_id, uint16_t metric)
{
    link[0] = type;
    put_u16(link + 2, metric);
    put_u32(link + 4, interface_id);
    put_u32(link + 8, neighbor_interface_id);
    put_u32(link + 12, neighbor_router_id);
}

static void make_router_lsa(libospf_lsa_t *lsa, uint32_t router_id,
                            const uint8_t *links, size_t links_len,
                            uint8_t *body, size_t body_len)
{
    TEST_ASSERT(body_len >= 4u + links_len);
    init_v3_lsa(lsa, LIBOSPF_LSA_ROUTER, LIBOSPF_LSA_SCOPE_AREA,
                OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u, router_id, body, body_len);
    if (links_len != 0u)
        memcpy(body + 4, links, links_len);
}

static void make_network_lsa(libospf_lsa_t *lsa, uint32_t link_state_id,
                             uint32_t adv_router,
                             const uint32_t *attached_routers,
                             size_t attached_router_count, uint8_t *body,
                             size_t body_len)
{
    size_t i;

    TEST_ASSERT(body_len >= 4u + (attached_router_count * 4u));
    init_v3_lsa(lsa, LIBOSPF_LSA_NETWORK, LIBOSPF_LSA_SCOPE_AREA,
                OSPF_V3_NETWORK_LSA_RAW_TYPE, link_state_id, adv_router, body,
                body_len);

    for (i = 0; i < attached_router_count; i++)
        put_u32(body + 4u + (i * 4u), attached_routers[i]);
}

static size_t put_prefix_entry(uint8_t *p, uint8_t prefix_len,
                               uint16_t metric, const uint8_t prefix[16])
{
    size_t prefix_bytes = ((size_t)prefix_len + 31u) / 32u * 4u;

    p[0] = prefix_len;
    p[1] = 0u;
    put_u16(p + 2, metric);
    memcpy(p + 4, prefix, prefix_bytes);
    return 4u + prefix_bytes;
}

static size_t put_inter_area_prefix_body(uint8_t *body, uint32_t metric,
                                         uint8_t prefix_len,
                                         const uint8_t prefix[16])
{
    size_t prefix_bytes = ((size_t)prefix_len + 31u) / 32u * 4u;

    body[0] = 0u;
    put_u24(body + 1, metric);
    body[4] = prefix_len;
    body[5] = 0u;
    put_u16(body + 6, 0u);
    memcpy(body + 8, prefix, prefix_bytes);
    return 8u + prefix_bytes;
}

static size_t put_external_prefix_body(uint8_t *body, uint32_t metric,
                                       int type2, uint8_t prefix_len,
                                       const uint8_t prefix[16])
{
    size_t prefix_bytes = ((size_t)prefix_len + 31u) / 32u * 4u;

    body[0] = type2 ? OSPF_V3_EXTERNAL_TYPE2_FLAG : 0u;
    put_u24(body + 1, metric);
    body[4] = prefix_len;
    body[5] = 0u;
    put_u16(body + 6, 0u);
    memcpy(body + 8, prefix, prefix_bytes);
    return 8u + prefix_bytes;
}

static void make_link_lsa(libospf_lsa_t *lsa, uint32_t interface_id,
                          uint32_t adv_router,
                          const uint8_t link_local[16],
                          const uint8_t *prefix_entries,
                          size_t prefix_entries_len, uint32_t prefix_count,
                          uint8_t *body, size_t body_len)
{
    TEST_ASSERT(body_len >= 24u + prefix_entries_len);
    init_v3_lsa(lsa, LIBOSPF_LSA_V3_LINK, LIBOSPF_LSA_SCOPE_LINK,
                OSPF_V3_LINK_LSA_RAW_TYPE, interface_id, adv_router, body,
                body_len);
    memcpy(body + 4, link_local, 16u);
    put_u32(body + 20, prefix_count);
    if (prefix_entries_len != 0u)
        memcpy(body + 24, prefix_entries, prefix_entries_len);
}

static void make_intra_area_prefix_lsa(libospf_lsa_t *lsa, uint32_t id,
                                       uint32_t adv_router,
                                       uint16_t ref_raw_type,
                                       uint32_t ref_id,
                                       uint32_t ref_adv_router,
                                       const uint8_t *prefix_entries,
                                       size_t prefix_entries_len,
                                       uint16_t prefix_count, uint8_t *body,
                                       size_t body_len)
{
    TEST_ASSERT(body_len >= 12u + prefix_entries_len);
    init_v3_lsa(lsa, LIBOSPF_LSA_V3_INTRA_AREA_PREFIX,
                LIBOSPF_LSA_SCOPE_AREA,
                OSPF_V3_INTRA_AREA_PREFIX_LSA_RAW_TYPE, id, adv_router, body,
                body_len);
    put_u16(body, prefix_count);
    put_u16(body + 2, ref_raw_type);
    put_u32(body + 4, ref_id);
    put_u32(body + 8, ref_adv_router);
    memcpy(body + 12, prefix_entries, prefix_entries_len);
}

static void make_inter_area_prefix_lsa(libospf_lsa_t *lsa, uint32_t id,
                                       uint32_t abr, const uint8_t *prefix_body,
                                       size_t prefix_body_len, uint8_t *body,
                                       size_t body_len)
{
    TEST_ASSERT(body_len >= prefix_body_len);
    init_v3_lsa(lsa, LIBOSPF_LSA_V3_INTER_AREA_PREFIX,
                LIBOSPF_LSA_SCOPE_AREA, OSPF_V3_INTER_AREA_PREFIX_LSA_RAW_TYPE,
                id, abr, body, body_len);
    memcpy(body, prefix_body, prefix_body_len);
}

static void make_inter_area_router_lsa(libospf_lsa_t *lsa, uint32_t asbr,
                                       uint32_t abr, uint32_t metric,
                                       uint8_t *body, size_t body_len)
{
    TEST_ASSERT(body_len >= 12u);
    init_v3_lsa(lsa, LIBOSPF_LSA_V3_INTER_AREA_ROUTER,
                LIBOSPF_LSA_SCOPE_AREA, OSPF_V3_INTER_AREA_ROUTER_LSA_RAW_TYPE,
                asbr, abr, body, body_len);
    put_u24(body + 5, metric);
    put_u32(body + 8, asbr);
}

static void make_external_prefix_lsa(libospf_lsa_t *lsa,
                                     libospf_lsa_type_t type,
                                     uint16_t raw_type, libospf_lsa_scope_t scope,
                                     uint32_t id, uint32_t asbr,
                                     const uint8_t *external_body,
                                     size_t external_body_len, uint8_t *body,
                                     size_t body_len)
{
    TEST_ASSERT(body_len >= external_body_len);
    init_v3_lsa(lsa, type, scope, raw_type, id, asbr, body, body_len);
    memcpy(body, external_body, external_body_len);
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

static int v6_equals(const libospf_addr_t *addr, const uint8_t expected[16])
{
    return addr->family == LIBOSPF_ADDR_FAMILY_IPV6 &&
           memcmp(addr->bytes.ipv6, expected, 16u) == 0;
}

static libospf_err_t pop_route_for_v6(libospf_spf_context_t *spf,
                                      const uint8_t prefix[16],
                                      libospf_route_t *route)
{
    libospf_err_t err;

    while ((err = libospf_spf_pop_route(spf, route)) == LIBOSPF_OK) {
        if (v6_equals(&route->prefix, prefix))
            return LIBOSPF_OK;
        libospf_route_destroy(route);
    }

    return err;
}

static void run_snapshot(const libospf_lsa_t **items, size_t count,
                         libospf_spf_context_t *spf)
{
    libospf_lsdb_snapshot_t snapshot;

    snapshot.items = items;
    snapshot.count = count;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(spf, &v3_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(spf));
}

static void expect_snapshot_run_error(const libospf_lsa_t **items,
                                      size_t count, libospf_err_t expected)
{
    libospf_spf_context_t spf = {0};
    libospf_lsdb_snapshot_t snapshot;

    snapshot.items = items;
    snapshot.count = count;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &v3_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(expected, libospf_spf_run(&spf));

    libospf_spf_destroy(&spf);
}

static void test_spf_v3_router_lsa_graph_installs_remote_prefix(void)
{
    const uint32_t remote_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t remote_lsa;
    libospf_lsa_t remote_link_lsa;
    libospf_lsa_t prefix_lsa;
    uint8_t root_links[16];
    uint8_t remote_links[16];
    uint8_t root_body[20];
    uint8_t remote_body[20];
    uint8_t link_prefix[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t next_hop[16] = {0};
    uint8_t link_prefix_entry[12];
    uint8_t route_prefix_entry[12];
    uint8_t link_body[36];
    uint8_t prefix_body[24];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};

    set_v6(link_prefix, 0x2001u, 0x0db8u, 0xfeedu, 0u, 0u, 0u, 0u, 0u);
    set_v6(route_prefix, 0x2001u, 0x0db8u, 1u, 0u, 0u, 0u, 0u, 0u);
    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 2u);
    put_prefix_entry(link_prefix_entry, 64u, 0u, link_prefix);
    put_prefix_entry(route_prefix_entry, 64u, 7u, route_prefix);

    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 200u,
                    remote_router, 10u);
    put_router_link(remote_links, OSPF_V3_ROUTER_LINK_P2P, 200u, 100u,
                    v3_cfg.router_id, 10u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&remote_lsa, remote_router, remote_links,
                    sizeof(remote_links), remote_body, sizeof(remote_body));
    make_link_lsa(&remote_link_lsa, 200u, remote_router, next_hop,
                  link_prefix_entry, sizeof(link_prefix_entry), 1u, link_body,
                  sizeof(link_body));
    make_intra_area_prefix_lsa(
        &prefix_lsa, 1u, remote_router, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        remote_router, route_prefix_entry, sizeof(route_prefix_entry), 1u,
        prefix_body, sizeof(prefix_body));

    items[0] = &root_lsa;
    items[1] = &remote_lsa;
    items[2] = &remote_link_lsa;
    items[3] = &prefix_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(64, route.prefix_len);
    TEST_ASSERT_EQ_INT(17, route.metric);
    TEST_ASSERT_EQ_INT(remote_router, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_INTRA_AREA, route.path_type);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_missing_link_lsa_does_not_emit_remote_prefix(void)
{
    const uint32_t remote_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t remote_lsa;
    libospf_lsa_t prefix_lsa;
    uint8_t root_links[16];
    uint8_t remote_links[16];
    uint8_t root_body[20];
    uint8_t remote_body[20];
    uint8_t route_prefix[16] = {0};
    uint8_t route_prefix_entry[12];
    uint8_t prefix_body[24];
    const libospf_lsa_t *items[3];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x10u, 0u, 0u, 0u, 0u, 0u);
    put_prefix_entry(route_prefix_entry, 64u, 7u, route_prefix);

    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 200u,
                    remote_router, 10u);
    put_router_link(remote_links, OSPF_V3_ROUTER_LINK_P2P, 200u, 100u,
                    v3_cfg.router_id, 10u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&remote_lsa, remote_router, remote_links,
                    sizeof(remote_links), remote_body, sizeof(remote_body));
    make_intra_area_prefix_lsa(
        &prefix_lsa, 10u, remote_router, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        remote_router, route_prefix_entry, sizeof(route_prefix_entry), 1u,
        prefix_body, sizeof(prefix_body));

    items[0] = &root_lsa;
    items[1] = &remote_lsa;
    items[2] = &prefix_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       pop_route_for_v6(&spf, route_prefix, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_network_lsa_graph_reaches_remote_router(void)
{
    const uint32_t remote_router = 0x02020202u;
    const uint32_t attached[] = {0x01010101u, 0x02020202u};
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t network_lsa;
    libospf_lsa_t remote_lsa;
    libospf_lsa_t remote_link_lsa;
    libospf_lsa_t prefix_lsa;
    uint8_t root_links[16];
    uint8_t remote_links[16];
    uint8_t root_body[20];
    uint8_t network_body[12];
    uint8_t remote_body[20];
    uint8_t route_prefix[16] = {0};
    uint8_t next_hop[16] = {0};
    uint8_t route_prefix_entry[12];
    uint8_t link_body[24];
    uint8_t prefix_body[24];
    const libospf_lsa_t *items[5];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 2u, 0u, 0u, 0u, 0u, 0u);
    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 2u);
    put_prefix_entry(route_prefix_entry, 64u, 3u, route_prefix);

    put_router_link(root_links, OSPF_V3_ROUTER_LINK_TRANSIT, 100u, 300u,
                    remote_router, 5u);
    put_router_link(remote_links, OSPF_V3_ROUTER_LINK_TRANSIT, 200u, 300u,
                    remote_router, 4u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_network_lsa(&network_lsa, 300u, remote_router, attached,
                     sizeof(attached) / sizeof(attached[0]), network_body,
                     sizeof(network_body));
    make_router_lsa(&remote_lsa, remote_router, remote_links,
                    sizeof(remote_links), remote_body, sizeof(remote_body));
    make_link_lsa(&remote_link_lsa, 200u, remote_router, next_hop, NULL, 0u,
                  0u, link_body, sizeof(link_body));
    make_intra_area_prefix_lsa(
        &prefix_lsa, 2u, remote_router, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        remote_router, route_prefix_entry, sizeof(route_prefix_entry), 1u,
        prefix_body, sizeof(prefix_body));

    items[0] = &root_lsa;
    items[1] = &network_lsa;
    items[2] = &remote_lsa;
    items[3] = &remote_link_lsa;
    items[4] = &prefix_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(64, route.prefix_len);
    TEST_ASSERT_EQ_INT(8, route.metric);
    TEST_ASSERT_EQ_INT(remote_router, route.adv_router);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_link_lsa_prefix_data_accepts_multiple_lengths(void)
{
    const uint32_t remote_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t remote_lsa;
    libospf_lsa_t remote_link_lsa;
    libospf_lsa_t prefix_lsa;
    uint8_t root_links[16];
    uint8_t remote_links[16];
    uint8_t root_body[20];
    uint8_t remote_body[20];
    uint8_t link_prefix_a[16] = {0};
    uint8_t link_prefix_b[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t next_hop[16] = {0};
    uint8_t link_prefix_entries[24];
    uint8_t route_prefix_entry[12];
    uint8_t link_body[48];
    uint8_t prefix_body[24];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};
    size_t offset = 0u;

    set_v6(link_prefix_a, 0x2001u, 0x0db8u, 0x1000u, 0u, 0u, 0u, 0u, 0u);
    set_v6(link_prefix_b, 0x2001u, 0x0db8u, 0x2000u, 0u, 0u, 0u, 0u, 0u);
    set_v6(route_prefix, 0x2001u, 0x0db8u, 4u, 0u, 0u, 0u, 0u, 0u);
    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 4u);
    offset += put_prefix_entry(link_prefix_entries + offset, 48u, 0u,
                               link_prefix_a);
    offset += put_prefix_entry(link_prefix_entries + offset, 64u, 0u,
                               link_prefix_b);
    put_prefix_entry(route_prefix_entry, 64u, 1u, route_prefix);

    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 400u,
                    remote_router, 2u);
    put_router_link(remote_links, OSPF_V3_ROUTER_LINK_P2P, 400u, 100u,
                    v3_cfg.router_id, 2u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&remote_lsa, remote_router, remote_links,
                    sizeof(remote_links), remote_body, sizeof(remote_body));
    make_link_lsa(&remote_link_lsa, 400u, remote_router, next_hop,
                  link_prefix_entries, offset, 2u, link_body, 24u + offset);
    make_intra_area_prefix_lsa(
        &prefix_lsa, 4u, remote_router, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        remote_router, route_prefix_entry, sizeof(route_prefix_entry), 1u,
        prefix_body, sizeof(prefix_body));

    items[0] = &root_lsa;
    items[1] = &remote_lsa;
    items[2] = &remote_link_lsa;
    items[3] = &prefix_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(3, route.metric);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_intra_area_prefix_lsa_referencing_network_lsa(void)
{
    const uint32_t attached[] = {0x01010101u};
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t network_lsa;
    libospf_lsa_t prefix_lsa;
    uint8_t root_links[16];
    uint8_t root_body[20];
    uint8_t network_body[8];
    uint8_t route_prefix[16] = {0};
    uint8_t zero_next_hop[16] = {0};
    uint8_t route_prefix_entry[12];
    uint8_t prefix_body[24];
    const libospf_lsa_t *items[3];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 3u, 0u, 0u, 0u, 0u, 0u);
    put_prefix_entry(route_prefix_entry, 64u, 2u, route_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_TRANSIT, 100u, 300u,
                    v3_cfg.router_id, 5u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_network_lsa(&network_lsa, 300u, v3_cfg.router_id, attached,
                     sizeof(attached) / sizeof(attached[0]), network_body,
                     sizeof(network_body));
    make_intra_area_prefix_lsa(
        &prefix_lsa, 3u, v3_cfg.router_id, OSPF_V3_NETWORK_LSA_RAW_TYPE, 300u,
        v3_cfg.router_id, route_prefix_entry, sizeof(route_prefix_entry), 1u,
        prefix_body, sizeof(prefix_body));

    items[0] = &root_lsa;
    items[1] = &network_lsa;
    items[2] = &prefix_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(64, route.prefix_len);
    TEST_ASSERT_EQ_INT(7, route.metric);
    TEST_ASSERT_EQ_INT(v3_cfg.router_id, route.adv_router);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, zero_next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_inter_area_prefix_via_reachable_abr(void)
{
    const uint32_t abr_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t abr_lsa;
    libospf_lsa_t abr_link_lsa;
    libospf_lsa_t inter_area_lsa;
    uint8_t root_links[16];
    uint8_t abr_links[16];
    uint8_t root_body[20];
    uint8_t abr_body[20];
    uint8_t link_body[24];
    uint8_t next_hop[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t inter_area_data[16];
    uint8_t inter_area_body[16];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x60u, 0u, 0u, 0u, 0u, 0u);
    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x60u);
    put_inter_area_prefix_body(inter_area_data, 13u, 64u, route_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 260u,
                    abr_router, 8u);
    put_router_link(abr_links, OSPF_V3_ROUTER_LINK_P2P, 260u, 100u,
                    v3_cfg.router_id, 8u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&abr_lsa, abr_router, abr_links, sizeof(abr_links),
                    abr_body, sizeof(abr_body));
    make_link_lsa(&abr_link_lsa, 260u, abr_router, next_hop, NULL, 0u, 0u,
                  link_body, sizeof(link_body));
    make_inter_area_prefix_lsa(&inter_area_lsa, 60u, abr_router,
                               inter_area_data, sizeof(inter_area_data),
                               inter_area_body, sizeof(inter_area_body));

    items[0] = &root_lsa;
    items[1] = &abr_lsa;
    items[2] = &abr_link_lsa;
    items[3] = &inter_area_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(64, route.prefix_len);
    TEST_ASSERT_EQ_INT(21, route.metric);
    TEST_ASSERT_EQ_INT(abr_router, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_INTER_AREA, route.path_type);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_as_external_via_reachable_asbr(void)
{
    const uint32_t abr_router = 0x02020202u;
    const uint32_t asbr_router = 0x03030303u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t abr_lsa;
    libospf_lsa_t abr_link_lsa;
    libospf_lsa_t inter_area_router_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_links[16];
    uint8_t abr_links[16];
    uint8_t root_body[20];
    uint8_t abr_body[20];
    uint8_t link_body[24];
    uint8_t router_summary_body[12];
    uint8_t next_hop[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t external_data[16];
    uint8_t external_body[16];
    const libospf_lsa_t *items[5];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x61u, 0u, 0u, 0u, 0u, 0u);
    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x61u);
    put_external_prefix_body(external_data, 6u, 0, 64u, route_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 261u,
                    abr_router, 9u);
    put_router_link(abr_links, OSPF_V3_ROUTER_LINK_P2P, 261u, 100u,
                    v3_cfg.router_id, 9u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&abr_lsa, abr_router, abr_links, sizeof(abr_links),
                    abr_body, sizeof(abr_body));
    make_link_lsa(&abr_link_lsa, 261u, abr_router, next_hop, NULL, 0u, 0u,
                  link_body, sizeof(link_body));
    make_inter_area_router_lsa(&inter_area_router_lsa, asbr_router,
                               abr_router, 5u, router_summary_body,
                               sizeof(router_summary_body));
    make_external_prefix_lsa(&external_lsa, LIBOSPF_LSA_AS_EXTERNAL,
                             OSPF_V3_AS_EXTERNAL_LSA_RAW_TYPE,
                             LIBOSPF_LSA_SCOPE_AS, 61u, asbr_router,
                             external_data, sizeof(external_data),
                             external_body, sizeof(external_body));

    items[0] = &root_lsa;
    items[1] = &abr_lsa;
    items[2] = &abr_link_lsa;
    items[3] = &inter_area_router_lsa;
    items[4] = &external_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(64, route.prefix_len);
    TEST_ASSERT_EQ_INT(20, route.metric);
    TEST_ASSERT_EQ_INT(asbr_router, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1, route.path_type);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_type7_nssa_external_via_reachable_asbr(void)
{
    const uint32_t asbr_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t asbr_link_lsa;
    libospf_lsa_t nssa_lsa;
    uint8_t root_links[16];
    uint8_t asbr_links[16];
    uint8_t root_body[20];
    uint8_t asbr_body[20];
    uint8_t link_body[24];
    uint8_t next_hop[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t external_data[16];
    uint8_t external_body[16];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x62u, 0u, 0u, 0u, 0u, 0u);
    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x62u);
    put_external_prefix_body(external_data, 17u, 1, 64u, route_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 262u,
                    asbr_router, 4u);
    put_router_link(asbr_links, OSPF_V3_ROUTER_LINK_P2P, 262u, 100u,
                    v3_cfg.router_id, 4u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&asbr_lsa, asbr_router, asbr_links, sizeof(asbr_links),
                    asbr_body, sizeof(asbr_body));
    make_link_lsa(&asbr_link_lsa, 262u, asbr_router, next_hop, NULL, 0u, 0u,
                  link_body, sizeof(link_body));
    make_external_prefix_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA,
                             OSPF_V3_NSSA_LSA_RAW_TYPE,
                             LIBOSPF_LSA_SCOPE_AREA, 62u, asbr_router,
                             external_data, sizeof(external_data),
                             external_body, sizeof(external_body));

    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &asbr_link_lsa;
    items[3] = &nssa_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(64, route.prefix_len);
    TEST_ASSERT_EQ_INT(17, route.metric);
    TEST_ASSERT_EQ_INT(asbr_router, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL, route.path_type);
    TEST_ASSERT_EQ_INT(17, route.type2_metric);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_external_accepts_optional_fields_and_unset_raw_type(void)
{
    const uint32_t asbr_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t asbr_link_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_links[16];
    uint8_t asbr_links[16];
    uint8_t root_body[20];
    uint8_t asbr_body[20];
    uint8_t link_body[24];
    uint8_t next_hop[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t external_data[40];
    uint8_t external_body[40];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x63u, 0u, 0u, 0u, 0u, 0u);
    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x63u);
    put_external_prefix_body(external_data, 11u, 0, 64u, route_prefix);
    external_data[0] |=
        OSPF_V3_EXTERNAL_FORWARDING_ADDR_FLAG | OSPF_V3_EXTERNAL_TAG_FLAG;
    put_u16(external_data + 6, OSPF_V3_LINK_LSA_RAW_TYPE);
    memcpy(external_data + 16, next_hop, 16u);
    put_u32(external_data + 32, 0x12345678u);
    put_u32(external_data + 36, 0x01020304u);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 263u,
                    asbr_router, 4u);
    put_router_link(asbr_links, OSPF_V3_ROUTER_LINK_P2P, 263u, 100u,
                    v3_cfg.router_id, 4u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&asbr_lsa, asbr_router, asbr_links, sizeof(asbr_links),
                    asbr_body, sizeof(asbr_body));
    make_link_lsa(&asbr_link_lsa, 263u, asbr_router, next_hop, NULL, 0u, 0u,
                  link_body, sizeof(link_body));
    make_external_prefix_lsa(&external_lsa, LIBOSPF_LSA_V3_AS_EXTERNAL, 0u,
                             LIBOSPF_LSA_SCOPE_AS, 63u, asbr_router,
                             external_data, sizeof(external_data),
                             external_body, sizeof(external_body));

    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &asbr_link_lsa;
    items[3] = &external_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(15, route.metric);
    TEST_ASSERT_EQ_INT(asbr_router, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1, route.path_type);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_intra_area_route_beats_external_same_prefix(void)
{
    const uint32_t asbr_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t asbr_link_lsa;
    libospf_lsa_t prefix_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_links[16];
    uint8_t asbr_links[16];
    uint8_t root_body[20];
    uint8_t asbr_body[20];
    uint8_t link_body[24];
    uint8_t next_hop[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t route_prefix_entry[12];
    uint8_t prefix_body[24];
    uint8_t external_data[16];
    uint8_t external_body[16];
    const libospf_lsa_t *items[5];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x65u, 0u, 0u, 0u, 0u, 0u);
    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x65u);
    put_prefix_entry(route_prefix_entry, 64u, 30u, route_prefix);
    put_external_prefix_body(external_data, 1u, 0, 64u, route_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 265u,
                    asbr_router, 5u);
    put_router_link(asbr_links, OSPF_V3_ROUTER_LINK_P2P, 265u, 100u,
                    v3_cfg.router_id, 5u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&asbr_lsa, asbr_router, asbr_links, sizeof(asbr_links),
                    asbr_body, sizeof(asbr_body));
    make_link_lsa(&asbr_link_lsa, 265u, asbr_router, next_hop, NULL, 0u, 0u,
                  link_body, sizeof(link_body));
    make_intra_area_prefix_lsa(
        &prefix_lsa, 65u, asbr_router, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        asbr_router, route_prefix_entry, sizeof(route_prefix_entry), 1u,
        prefix_body, sizeof(prefix_body));
    make_external_prefix_lsa(&external_lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                             OSPF_V3_AS_EXTERNAL_LSA_RAW_TYPE,
                             LIBOSPF_LSA_SCOPE_AS, 65u, asbr_router,
                             external_data, sizeof(external_data),
                             external_body, sizeof(external_body));

    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &asbr_link_lsa;
    items[3] = &prefix_lsa;
    items[4] = &external_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(64, route.prefix_len);
    TEST_ASSERT_EQ_INT(35, route.metric);
    TEST_ASSERT_EQ_INT(asbr_router, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_INTRA_AREA, route.path_type);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_external_summary_tie_chooses_lowest_abr_router_id(void)
{
    const uint32_t high_abr = 0x03030303u;
    const uint32_t low_abr = 0x02020202u;
    const uint32_t asbr_router = 0x04040404u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t high_abr_lsa;
    libospf_lsa_t low_abr_lsa;
    libospf_lsa_t high_link_lsa;
    libospf_lsa_t low_link_lsa;
    libospf_lsa_t high_summary_lsa;
    libospf_lsa_t low_summary_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_links[32];
    uint8_t high_links[16];
    uint8_t low_links[16];
    uint8_t root_body[36];
    uint8_t high_body[20];
    uint8_t low_body[20];
    uint8_t high_link_body[24];
    uint8_t low_link_body[24];
    uint8_t high_summary_body[12];
    uint8_t low_summary_body[12];
    uint8_t high_next_hop[16] = {0};
    uint8_t low_next_hop[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t external_data[16];
    uint8_t external_body[16];
    const libospf_lsa_t *items[8];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x66u, 0u, 0u, 0u, 0u, 0u);
    set_v6(high_next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x66u);
    set_v6(low_next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x67u);
    put_external_prefix_body(external_data, 6u, 0, 64u, route_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 266u,
                    high_abr, 10u);
    put_router_link(root_links + 16, OSPF_V3_ROUTER_LINK_P2P, 101u, 267u,
                    low_abr, 5u);
    put_router_link(high_links, OSPF_V3_ROUTER_LINK_P2P, 266u, 100u,
                    v3_cfg.router_id, 10u);
    put_router_link(low_links, OSPF_V3_ROUTER_LINK_P2P, 267u, 101u,
                    v3_cfg.router_id, 5u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&high_abr_lsa, high_abr, high_links, sizeof(high_links),
                    high_body, sizeof(high_body));
    make_router_lsa(&low_abr_lsa, low_abr, low_links, sizeof(low_links),
                    low_body, sizeof(low_body));
    make_link_lsa(&high_link_lsa, 266u, high_abr, high_next_hop, NULL, 0u, 0u,
                  high_link_body, sizeof(high_link_body));
    make_link_lsa(&low_link_lsa, 267u, low_abr, low_next_hop, NULL, 0u, 0u,
                  low_link_body, sizeof(low_link_body));
    make_inter_area_router_lsa(&high_summary_lsa, asbr_router, high_abr, 5u,
                               high_summary_body, sizeof(high_summary_body));
    make_inter_area_router_lsa(&low_summary_lsa, asbr_router, low_abr, 10u,
                               low_summary_body, sizeof(low_summary_body));
    make_external_prefix_lsa(&external_lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                             OSPF_V3_AS_EXTERNAL_LSA_RAW_TYPE,
                             LIBOSPF_LSA_SCOPE_AS, 66u, asbr_router,
                             external_data, sizeof(external_data),
                             external_body, sizeof(external_body));

    items[0] = &root_lsa;
    items[1] = &high_abr_lsa;
    items[2] = &low_abr_lsa;
    items[3] = &high_link_lsa;
    items[4] = &low_link_lsa;
    items[5] = &high_summary_lsa;
    items[6] = &low_summary_lsa;
    items[7] = &external_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(64, route.prefix_len);
    TEST_ASSERT_EQ_INT(21, route.metric);
    TEST_ASSERT_EQ_INT(asbr_router, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1, route.path_type);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, low_next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_external_type2_ties_on_asbr_cost(void)
{
    const uint32_t near_asbr = 0x02020202u;
    const uint32_t far_asbr = 0x03030303u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t near_lsa;
    libospf_lsa_t far_lsa;
    libospf_lsa_t near_link_lsa;
    libospf_lsa_t far_link_lsa;
    libospf_lsa_t near_external_lsa;
    libospf_lsa_t far_external_lsa;
    uint8_t root_links[32];
    uint8_t near_links[16];
    uint8_t far_links[16];
    uint8_t root_body[36];
    uint8_t near_body[20];
    uint8_t far_body[20];
    uint8_t near_link_body[24];
    uint8_t far_link_body[24];
    uint8_t near_next_hop[16] = {0};
    uint8_t far_next_hop[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t near_external_data[16];
    uint8_t far_external_data[16];
    uint8_t near_external_body[16];
    uint8_t far_external_body[16];
    const libospf_lsa_t *items[7];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x64u, 0u, 0u, 0u, 0u, 0u);
    set_v6(near_next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x64u);
    set_v6(far_next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x65u);
    put_external_prefix_body(near_external_data, 40u, 1, 64u, route_prefix);
    put_external_prefix_body(far_external_data, 40u, 1, 64u, route_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 264u,
                    near_asbr, 5u);
    put_router_link(root_links + 16, OSPF_V3_ROUTER_LINK_P2P, 101u, 265u,
                    far_asbr, 20u);
    put_router_link(near_links, OSPF_V3_ROUTER_LINK_P2P, 264u, 100u,
                    v3_cfg.router_id, 5u);
    put_router_link(far_links, OSPF_V3_ROUTER_LINK_P2P, 265u, 101u,
                    v3_cfg.router_id, 20u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&near_lsa, near_asbr, near_links, sizeof(near_links),
                    near_body, sizeof(near_body));
    make_router_lsa(&far_lsa, far_asbr, far_links, sizeof(far_links),
                    far_body, sizeof(far_body));
    make_link_lsa(&near_link_lsa, 264u, near_asbr, near_next_hop, NULL, 0u, 0u,
                  near_link_body, sizeof(near_link_body));
    make_link_lsa(&far_link_lsa, 265u, far_asbr, far_next_hop, NULL, 0u, 0u,
                  far_link_body, sizeof(far_link_body));
    make_external_prefix_lsa(&far_external_lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                             OSPF_V3_AS_EXTERNAL_LSA_RAW_TYPE,
                             LIBOSPF_LSA_SCOPE_AS, 64u, far_asbr,
                             far_external_data, sizeof(far_external_data),
                             far_external_body, sizeof(far_external_body));
    make_external_prefix_lsa(&near_external_lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                             OSPF_V3_AS_EXTERNAL_LSA_RAW_TYPE,
                             LIBOSPF_LSA_SCOPE_AS, 64u, near_asbr,
                             near_external_data, sizeof(near_external_data),
                             near_external_body, sizeof(near_external_body));

    items[0] = &root_lsa;
    items[1] = &near_lsa;
    items[2] = &far_lsa;
    items[3] = &near_link_lsa;
    items[4] = &far_link_lsa;
    items[5] = &far_external_lsa;
    items[6] = &near_external_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(40, route.metric);
    TEST_ASSERT_EQ_INT(near_asbr, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, route.path_type);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, near_next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_nssa_type1_beats_existing_type2(void)
{
    const uint32_t asbr_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t asbr_link_lsa;
    libospf_lsa_t type2_lsa;
    libospf_lsa_t type1_lsa;
    uint8_t root_links[16];
    uint8_t asbr_links[16];
    uint8_t root_body[20];
    uint8_t asbr_body[20];
    uint8_t link_body[24];
    uint8_t next_hop[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t type2_data[16];
    uint8_t type1_data[16];
    uint8_t type2_body[16];
    uint8_t type1_body[16];
    const libospf_lsa_t *items[5];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x66u, 0u, 0u, 0u, 0u, 0u);
    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x66u);
    put_external_prefix_body(type2_data, 1u, 1, 64u, route_prefix);
    put_external_prefix_body(type1_data, 100u, 0, 64u, route_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 266u,
                    asbr_router, 4u);
    put_router_link(asbr_links, OSPF_V3_ROUTER_LINK_P2P, 266u, 100u,
                    v3_cfg.router_id, 4u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&asbr_lsa, asbr_router, asbr_links, sizeof(asbr_links),
                    asbr_body, sizeof(asbr_body));
    make_link_lsa(&asbr_link_lsa, 266u, asbr_router, next_hop, NULL, 0u, 0u,
                  link_body, sizeof(link_body));
    make_external_prefix_lsa(&type2_lsa, LIBOSPF_LSA_V3_NSSA,
                             OSPF_V3_NSSA_LSA_RAW_TYPE,
                             LIBOSPF_LSA_SCOPE_AREA, 66u, asbr_router,
                             type2_data, sizeof(type2_data), type2_body,
                             sizeof(type2_body));
    make_external_prefix_lsa(&type1_lsa, LIBOSPF_LSA_V3_NSSA,
                             OSPF_V3_NSSA_LSA_RAW_TYPE,
                             LIBOSPF_LSA_SCOPE_AREA, 66u, asbr_router,
                             type1_data, sizeof(type1_data), type1_body,
                             sizeof(type1_body));

    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &asbr_link_lsa;
    items[3] = &type2_lsa;
    items[4] = &type1_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(104, route.metric);
    TEST_ASSERT_EQ_INT(0, route.type2_metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL, route.path_type);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_rejects_unrelated_malformed_link_lsa(void)
{
    libospf_lsa_t root_lsa;
    libospf_lsa_t link_lsa;
    uint8_t root_body[4];
    uint8_t link_body[25];
    uint8_t link_local[16] = {0};
    const libospf_lsa_t *items[2];

    make_router_lsa(&root_lsa, v3_cfg.router_id, NULL, 0u, root_body,
                    sizeof(root_body));
    make_link_lsa(&link_lsa, 77u, 0x02020202u, link_local, NULL, 0u, 0u,
                  link_body, sizeof(link_body));

    items[0] = &root_lsa;
    items[1] = &link_lsa;

    expect_snapshot_run_error(items, sizeof(items) / sizeof(items[0]),
                              LIBOSPF_ERR_BAD_LEN);
}

static void test_spf_v3_rejects_routerless_malformed_link_lsa(void)
{
    libospf_lsa_t link_lsa;
    uint8_t link_body[25];
    uint8_t link_local[16] = {0};
    const libospf_lsa_t *items[1];

    make_link_lsa(&link_lsa, 77u, 0x02020202u, link_local, NULL, 0u, 0u,
                  link_body, sizeof(link_body));

    items[0] = &link_lsa;

    expect_snapshot_run_error(items, sizeof(items) / sizeof(items[0]),
                              LIBOSPF_ERR_BAD_LEN);
}

static void test_spf_v3_rejects_unreachable_malformed_intra_prefix_lsa(void)
{
    libospf_lsa_t root_lsa;
    libospf_lsa_t prefix_lsa;
    uint8_t root_body[4];
    uint8_t prefix_fragment[3] = {0};
    uint8_t prefix_body[15];
    const libospf_lsa_t *items[2];

    make_router_lsa(&root_lsa, v3_cfg.router_id, NULL, 0u, root_body,
                    sizeof(root_body));
    make_intra_area_prefix_lsa(
        &prefix_lsa, 99u, 0x03030303u, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        0x03030303u, prefix_fragment, sizeof(prefix_fragment), 1u,
        prefix_body, sizeof(prefix_body));

    items[0] = &root_lsa;
    items[1] = &prefix_lsa;

    expect_snapshot_run_error(items, sizeof(items) / sizeof(items[0]),
                              LIBOSPF_ERR_BAD_LEN);
}

static void
test_spf_v3_rejects_routerless_malformed_intra_prefix_lsa(void)
{
    libospf_lsa_t prefix_lsa;
    uint8_t prefix_fragment[3] = {0};
    uint8_t prefix_body[15];
    const libospf_lsa_t *items[1];

    make_intra_area_prefix_lsa(
        &prefix_lsa, 99u, 0x03030303u, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        0x03030303u, prefix_fragment, sizeof(prefix_fragment), 1u,
        prefix_body, sizeof(prefix_body));

    items[0] = &prefix_lsa;

    expect_snapshot_run_error(items, sizeof(items) / sizeof(items[0]),
                              LIBOSPF_ERR_BAD_LEN);
}

static void test_spf_v3_rejects_invalid_intra_prefix_ref_type(void)
{
    libospf_lsa_t prefix_lsa;
    uint8_t route_prefix[16] = {0};
    uint8_t route_prefix_entry[12];
    uint8_t prefix_body[24];
    const libospf_lsa_t *items[1];

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x23u, 0u, 0u, 0u, 0u, 0u);
    put_prefix_entry(route_prefix_entry, 64u, 1u, route_prefix);
    make_intra_area_prefix_lsa(
        &prefix_lsa, 99u, 0x03030303u, 0x0001u, 0u, 0x03030303u,
        route_prefix_entry, sizeof(route_prefix_entry), 1u, prefix_body,
        sizeof(prefix_body));

    items[0] = &prefix_lsa;

    expect_snapshot_run_error(items, sizeof(items) / sizeof(items[0]),
                              LIBOSPF_ERR_BAD_LEN);
}

static void test_spf_v3_ignores_wrong_version_and_scope_lsas(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t wrong_version_lsa;
    libospf_lsa_t wrong_scope_lsa;
    libospf_lsa_t wrong_type_lsa;
    uint8_t root_body[4];
    uint8_t wrong_version_body[4];
    uint8_t wrong_scope_body[4];
    uint8_t wrong_type_body[24];
    const libospf_lsa_t *items[5];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    make_router_lsa(&root_lsa, v3_cfg.router_id, NULL, 0u, root_body,
                    sizeof(root_body));
    make_router_lsa(&wrong_version_lsa, 0x02020202u, NULL, 0u,
                    wrong_version_body, sizeof(wrong_version_body));
    wrong_version_lsa.version = LIBOSPF_VERSION_2;
    make_router_lsa(&wrong_scope_lsa, 0x03030303u, NULL, 0u,
                    wrong_scope_body, sizeof(wrong_scope_body));
    wrong_scope_lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    make_link_lsa(&wrong_type_lsa, 7u, 0x04040404u, wrong_type_body + 4,
                  NULL, 0u, 0u, wrong_type_body, sizeof(wrong_type_body));
    wrong_type_lsa.type = LIBOSPF_LSA_V3_AS_EXTERNAL;
    wrong_type_lsa.raw_type = OSPF_V3_AS_EXTERNAL_LSA_RAW_TYPE;

    items[0] = NULL;
    items[1] = &wrong_version_lsa;
    items[2] = &wrong_scope_lsa;
    items[3] = &wrong_type_lsa;
    items[4] = &root_lsa;
    snapshot.items = items;
    snapshot.count = sizeof(items) / sizeof(items[0]);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &v3_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_spf_pop_route(&spf, &route));

    libospf_spf_destroy(&spf);
}

static void test_spf_v3_missing_root_router_lsa_emits_no_routes(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t remote_lsa;
    libospf_lsa_t prefix_lsa;
    uint8_t remote_body[4];
    uint8_t route_prefix[16] = {0};
    uint8_t route_prefix_entry[12];
    uint8_t prefix_body[24];
    const libospf_lsa_t *items[2];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x90u, 0u, 0u, 0u, 0u, 0u);
    put_prefix_entry(route_prefix_entry, 64u, 1u, route_prefix);
    make_router_lsa(&remote_lsa, 0x02020202u, NULL, 0u, remote_body,
                    sizeof(remote_body));
    make_intra_area_prefix_lsa(
        &prefix_lsa, 90u, 0x02020202u, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        0x02020202u, route_prefix_entry, sizeof(route_prefix_entry), 1u,
        prefix_body, sizeof(prefix_body));
    items[0] = &remote_lsa;
    items[1] = &prefix_lsa;
    snapshot.items = items;
    snapshot.count = 2u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &v3_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       pop_route_for_v6(&spf, route_prefix, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_ignores_p2p_link_without_reverse_link(void)
{
    const uint32_t remote_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t remote_lsa;
    libospf_lsa_t prefix_lsa;
    uint8_t root_links[16];
    uint8_t root_body[20];
    uint8_t remote_body[4];
    uint8_t route_prefix[16] = {0};
    uint8_t route_prefix_entry[12];
    uint8_t prefix_body[24];
    const libospf_lsa_t *items[3];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x91u, 0u, 0u, 0u, 0u, 0u);
    put_prefix_entry(route_prefix_entry, 64u, 7u, route_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 200u,
                    remote_router, 10u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&remote_lsa, remote_router, NULL, 0u, remote_body,
                    sizeof(remote_body));
    make_intra_area_prefix_lsa(
        &prefix_lsa, 91u, remote_router, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        remote_router, route_prefix_entry, sizeof(route_prefix_entry), 1u,
        prefix_body, sizeof(prefix_body));
    items[0] = &root_lsa;
    items[1] = &remote_lsa;
    items[2] = &prefix_lsa;
    snapshot.items = items;
    snapshot.count = 3u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &v3_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       pop_route_for_v6(&spf, route_prefix, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_ignores_p2p_link_with_interface_id_mismatch(void)
{
    const uint32_t remote_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t remote_lsa;
    libospf_lsa_t prefix_lsa;
    uint8_t root_links[16];
    uint8_t remote_links[16];
    uint8_t root_body[20];
    uint8_t remote_body[20];
    uint8_t route_prefix[16] = {0};
    uint8_t route_prefix_entry[12];
    uint8_t prefix_body[24];
    const libospf_lsa_t *items[3];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x92u, 0u, 0u, 0u, 0u, 0u);
    put_prefix_entry(route_prefix_entry, 64u, 7u, route_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 200u,
                    remote_router, 10u);
    put_router_link(remote_links, OSPF_V3_ROUTER_LINK_P2P, 200u, 999u,
                    v3_cfg.router_id, 10u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&remote_lsa, remote_router, remote_links,
                    sizeof(remote_links), remote_body, sizeof(remote_body));
    make_intra_area_prefix_lsa(
        &prefix_lsa, 92u, remote_router, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        remote_router, route_prefix_entry, sizeof(route_prefix_entry), 1u,
        prefix_body, sizeof(prefix_body));
    items[0] = &root_lsa;
    items[1] = &remote_lsa;
    items[2] = &prefix_lsa;
    snapshot.items = items;
    snapshot.count = 3u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &v3_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       pop_route_for_v6(&spf, route_prefix, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_ignores_prefix_for_unreachable_router(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t remote_lsa;
    libospf_lsa_t prefix_lsa;
    uint8_t root_body[4];
    uint8_t remote_body[4];
    uint8_t route_prefix[16] = {0};
    uint8_t route_prefix_entry[12];
    uint8_t prefix_body[24];
    const libospf_lsa_t *items[3];
    libospf_lsdb_snapshot_t snapshot;
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x93u, 0u, 0u, 0u, 0u, 0u);
    put_prefix_entry(route_prefix_entry, 64u, 7u, route_prefix);
    make_router_lsa(&root_lsa, v3_cfg.router_id, NULL, 0u, root_body,
                    sizeof(root_body));
    make_router_lsa(&remote_lsa, 0x02020202u, NULL, 0u, remote_body,
                    sizeof(remote_body));
    make_intra_area_prefix_lsa(
        &prefix_lsa, 93u, 0x02020202u, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        0x02020202u, route_prefix_entry, sizeof(route_prefix_entry), 1u,
        prefix_body, sizeof(prefix_body));
    items[0] = &root_lsa;
    items[1] = &remote_lsa;
    items[2] = &prefix_lsa;
    snapshot.items = items;
    snapshot.count = 3u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &v3_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_spf_load_lsdb_snapshot(&spf, &snapshot));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_run(&spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       pop_route_for_v6(&spf, route_prefix, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_inter_area_prefix_accepts_host_route(void)
{
    const uint32_t abr_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t abr_lsa;
    libospf_lsa_t abr_link_lsa;
    libospf_lsa_t inter_area_lsa;
    uint8_t root_links[16];
    uint8_t abr_links[16];
    uint8_t root_body[20];
    uint8_t abr_body[20];
    uint8_t link_body[24];
    uint8_t next_hop[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t inter_area_data[24];
    uint8_t inter_area_body[24];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x94u, 0u, 0u, 0u, 0u, 1u);
    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x94u);
    put_inter_area_prefix_body(inter_area_data, 3u, 128u, route_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 294u,
                    abr_router, 8u);
    put_router_link(abr_links, OSPF_V3_ROUTER_LINK_P2P, 294u, 100u,
                    v3_cfg.router_id, 8u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&abr_lsa, abr_router, abr_links, sizeof(abr_links),
                    abr_body, sizeof(abr_body));
    make_link_lsa(&abr_link_lsa, 294u, abr_router, next_hop, NULL, 0u, 0u,
                  link_body, sizeof(link_body));
    make_inter_area_prefix_lsa(&inter_area_lsa, 94u, abr_router,
                               inter_area_data, sizeof(inter_area_data),
                               inter_area_body, sizeof(inter_area_body));

    items[0] = &root_lsa;
    items[1] = &abr_lsa;
    items[2] = &abr_link_lsa;
    items[3] = &inter_area_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(128, route.prefix_len);
    TEST_ASSERT_EQ_INT(11, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_INTER_AREA, route.path_type);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_external_accepts_forwarding_tag_and_ref_type(void)
{
    const uint32_t asbr_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t asbr_link_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_links[16];
    uint8_t asbr_links[16];
    uint8_t root_body[20];
    uint8_t asbr_body[20];
    uint8_t link_body[24];
    uint8_t next_hop[16] = {0};
    uint8_t route_prefix[16] = {0};
    uint8_t forwarding_addr[16] = {0};
    uint8_t external_data[40];
    uint8_t external_body[40];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};

    set_v6(route_prefix, 0x2001u, 0x0db8u, 0x95u, 0u, 0u, 0u, 0u, 0u);
    set_v6(forwarding_addr, 0x2001u, 0x0db8u, 0xfdddu, 0u, 0u, 0u, 0u, 1u);
    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x95u);
    put_external_prefix_body(external_data, 9u, 0, 64u, route_prefix);
    external_data[0] |= OSPF_V3_EXTERNAL_FORWARDING_ADDR_FLAG |
                        OSPF_V3_EXTERNAL_TAG_FLAG;
    put_u16(external_data + 6, OSPF_V3_LINK_LSA_RAW_TYPE);
    memcpy(external_data + 16, forwarding_addr, sizeof(forwarding_addr));
    put_u32(external_data + 32, 0x12345678u);
    put_u32(external_data + 36, 0x00000007u);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 295u,
                    asbr_router, 6u);
    put_router_link(asbr_links, OSPF_V3_ROUTER_LINK_P2P, 295u, 100u,
                    v3_cfg.router_id, 6u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&asbr_lsa, asbr_router, asbr_links, sizeof(asbr_links),
                    asbr_body, sizeof(asbr_body));
    make_link_lsa(&asbr_link_lsa, 295u, asbr_router, next_hop, NULL, 0u, 0u,
                  link_body, sizeof(link_body));
    make_external_prefix_lsa(&external_lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                             OSPF_V3_AS_EXTERNAL_LSA_RAW_TYPE,
                             LIBOSPF_LSA_SCOPE_AS, 95u, asbr_router,
                             external_data, sizeof(external_data),
                             external_body, sizeof(external_body));

    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &asbr_link_lsa;
    items[3] = &external_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, route_prefix, &route));
    TEST_ASSERT_EQ_INT(64, route.prefix_len);
    TEST_ASSERT_EQ_INT(15, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1, route.path_type);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, next_hop));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_intra_prefix_accepts_default_and_partial_prefix(void)
{
    const uint32_t remote_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t remote_lsa;
    libospf_lsa_t remote_link_lsa;
    libospf_lsa_t prefix_lsa;
    uint8_t root_links[16];
    uint8_t remote_links[16];
    uint8_t root_body[20];
    uint8_t remote_body[20];
    uint8_t next_hop[16] = {0};
    uint8_t default_prefix[16] = {0};
    uint8_t partial_prefix[16] = {0};
    uint8_t prefix_entries[20];
    uint8_t link_body[24];
    uint8_t prefix_body[32];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};
    size_t offset = 0u;

    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x96u);
    set_v6(partial_prefix, 0x2001u, 0x0db8u, 0x9600u, 0u, 0u, 0u, 0u,
           0u);
    partial_prefix[6] = 0xaau;
    offset += put_prefix_entry(prefix_entries + offset, 0u, 1u,
                               default_prefix);
    offset += put_prefix_entry(prefix_entries + offset, 65u, 2u,
                               partial_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 296u,
                    remote_router, 5u);
    put_router_link(remote_links, OSPF_V3_ROUTER_LINK_P2P, 296u, 100u,
                    v3_cfg.router_id, 5u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&remote_lsa, remote_router, remote_links,
                    sizeof(remote_links), remote_body, sizeof(remote_body));
    make_link_lsa(&remote_link_lsa, 296u, remote_router, next_hop, NULL, 0u,
                  0u, link_body, sizeof(link_body));
    make_intra_area_prefix_lsa(
        &prefix_lsa, 96u, remote_router, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        remote_router, prefix_entries, offset, 2u, prefix_body,
        sizeof(prefix_body));

    items[0] = &root_lsa;
    items[1] = &remote_lsa;
    items[2] = &remote_link_lsa;
    items[3] = &prefix_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, default_prefix, &route));
    TEST_ASSERT_EQ_INT(0, route.prefix_len);
    TEST_ASSERT_EQ_INT(6, route.metric);
    TEST_ASSERT(v6_equals(&route.next_hops[0].addr, next_hop));
    libospf_route_destroy(&route);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, partial_prefix, &route));
    TEST_ASSERT_EQ_INT(65, route.prefix_len);
    TEST_ASSERT_EQ_INT(7, route.metric);
    TEST_ASSERT_EQ_INT(0x80, route.mask.bytes.ipv6[8]);
    TEST_ASSERT_EQ_INT(0, route.prefix.bytes.ipv6[8]);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_inter_area_and_external_accept_large_metrics(void)
{
    const uint32_t abr_router = 0x02020202u;
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t abr_lsa;
    libospf_lsa_t abr_link_lsa;
    libospf_lsa_t inter_area_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_links[16];
    uint8_t abr_links[16];
    uint8_t root_body[20];
    uint8_t abr_body[20];
    uint8_t link_body[24];
    uint8_t next_hop[16] = {0};
    uint8_t inter_prefix[16] = {0};
    uint8_t external_prefix[16] = {0};
    uint8_t inter_area_data[16];
    uint8_t inter_area_body[16];
    uint8_t external_data[16];
    uint8_t external_body[16];
    const libospf_lsa_t *items[5];
    libospf_route_t route = {0};

    set_v6(next_hop, 0xfe80u, 0u, 0u, 0u, 0u, 0u, 0u, 0x97u);
    set_v6(inter_prefix, 0x2001u, 0x0db8u, 0x97u, 0u, 0u, 0u, 0u, 0u);
    set_v6(external_prefix, 0x2001u, 0x0db8u, 0x98u, 0u, 0u, 0u, 0u,
           0u);
    put_inter_area_prefix_body(inter_area_data, 0xffffffu, 64u,
                               inter_prefix);
    put_external_prefix_body(external_data, 0xffffffu, 0, 64u,
                             external_prefix);
    put_router_link(root_links, OSPF_V3_ROUTER_LINK_P2P, 100u, 297u,
                    abr_router, UINT16_MAX);
    put_router_link(abr_links, OSPF_V3_ROUTER_LINK_P2P, 297u, 100u,
                    v3_cfg.router_id, UINT16_MAX);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    make_router_lsa(&abr_lsa, abr_router, abr_links, sizeof(abr_links),
                    abr_body, sizeof(abr_body));
    make_link_lsa(&abr_link_lsa, 297u, abr_router, next_hop, NULL, 0u, 0u,
                  link_body, sizeof(link_body));
    make_inter_area_prefix_lsa(&inter_area_lsa, 97u, abr_router,
                               inter_area_data, sizeof(inter_area_data),
                               inter_area_body, sizeof(inter_area_body));
    make_external_prefix_lsa(&external_lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                             OSPF_V3_AS_EXTERNAL_LSA_RAW_TYPE,
                             LIBOSPF_LSA_SCOPE_AS, 98u, abr_router,
                             external_data, sizeof(external_data),
                             external_body, sizeof(external_body));

    items[0] = &root_lsa;
    items[1] = &abr_lsa;
    items[2] = &abr_link_lsa;
    items[3] = &inter_area_lsa;
    items[4] = &external_lsa;
    run_snapshot(items, sizeof(items) / sizeof(items[0]), &spf);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, inter_prefix, &route));
    TEST_ASSERT_EQ_INT(0x100fffeu, route.metric);
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_v6(&spf, external_prefix, &route));
    TEST_ASSERT_EQ_INT(0x100fffeu, route.metric);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v3_rejects_router_lsa_with_trailing_bytes(void)
{
    libospf_lsa_t router_lsa;
    uint8_t router_body[5];
    const libospf_lsa_t *items[1];

    make_router_lsa(&router_lsa, v3_cfg.router_id, NULL, 0u, router_body,
                    sizeof(router_body));

    items[0] = &router_lsa;

    expect_snapshot_run_error(items, sizeof(items) / sizeof(items[0]),
                              LIBOSPF_ERR_BAD_LEN);
}

static void test_spf_v3_rejects_network_lsa_with_partial_attached_router(void)
{
    libospf_lsa_t root_lsa;
    libospf_lsa_t network_lsa;
    uint8_t root_links[16];
    uint8_t root_body[20];
    uint8_t network_body[6];
    const libospf_lsa_t *items[2];

    put_router_link(root_links, OSPF_V3_ROUTER_LINK_TRANSIT, 77u, 0x0a000001u,
                    0x02020202u, 7u);
    make_router_lsa(&root_lsa, v3_cfg.router_id, root_links,
                    sizeof(root_links), root_body, sizeof(root_body));
    libospf_lsa_init(&network_lsa);
    memset(network_body, 0, sizeof(network_body));
    network_lsa.version = LIBOSPF_VERSION_3;
    network_lsa.type = LIBOSPF_LSA_NETWORK;
    network_lsa.raw_type = OSPF_V3_NETWORK_LSA_RAW_TYPE;
    network_lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    network_lsa.id = 0x0a000001u;
    network_lsa.adv_router = 0x02020202u;
    network_lsa.sequence = 0x80000001u;
    network_lsa.length = (uint16_t)(20u + sizeof(network_body));
    network_lsa.body = network_body;
    network_lsa.body_len = sizeof(network_body);

    items[0] = &root_lsa;
    items[1] = &network_lsa;

    expect_snapshot_run_error(items, sizeof(items) / sizeof(items[0]),
                              LIBOSPF_ERR_BAD_LEN);
}

static void test_spf_v3_rejects_intra_prefix_with_extra_bytes(void)
{
    libospf_lsa_t prefix_lsa;
    uint8_t prefix_body[13];
    const libospf_lsa_t *items[1];

    make_intra_area_prefix_lsa(
        &prefix_lsa, 99u, v3_cfg.router_id, OSPF_V3_ROUTER_LSA_RAW_TYPE, 0u,
        v3_cfg.router_id, NULL, 0u, 0u, prefix_body, sizeof(prefix_body));

    items[0] = &prefix_lsa;

    expect_snapshot_run_error(items, sizeof(items) / sizeof(items[0]),
                              LIBOSPF_ERR_BAD_LEN);
}

static void test_spf_v3_rejects_inter_area_router_lsa_id_mismatch(void)
{
    libospf_lsa_t summary_lsa;
    uint8_t summary_body[12];
    const libospf_lsa_t *items[1];

    make_inter_area_router_lsa(&summary_lsa, 0x02020202u, v3_cfg.router_id,
                               5u, summary_body, sizeof(summary_body));
    put_u32(summary_body + 8, 0x03030303u);

    items[0] = &summary_lsa;

    expect_snapshot_run_error(items, sizeof(items) / sizeof(items[0]),
                              LIBOSPF_ERR_BAD_LEN);
}

static void test_spf_v3_rejects_external_lsa_with_extra_bytes(void)
{
    libospf_lsa_t external_lsa;
    uint8_t prefix[16] = {0};
    uint8_t external_body[17] = {0};
    const libospf_lsa_t *items[1];

    set_v6(prefix, 0x2001u, 0x0db8u, 0x99u, 0u, 0u, 0u, 0u, 0u);
    put_external_prefix_body(external_body, 10u, 0, 64u, prefix);
    make_external_prefix_lsa(&external_lsa, LIBOSPF_LSA_V3_AS_EXTERNAL,
                             OSPF_V3_AS_EXTERNAL_LSA_RAW_TYPE,
                             LIBOSPF_LSA_SCOPE_AS, 99u, 0x02020202u,
                             external_body, sizeof(external_body),
                             external_body, sizeof(external_body));

    items[0] = &external_lsa;

    expect_snapshot_run_error(items, sizeof(items) / sizeof(items[0]),
                              LIBOSPF_ERR_BAD_LEN);
}

static void test_spf_v3_run_allocation_failure_does_not_emit_routes(void)
{
    alloc_tracker_t tracker;
    libospf_allocator_t allocator;
    unsigned int fail_offset;

    for (fail_offset = 0; fail_offset < 12u; fail_offset++) {
        libospf_spf_context_t spf = {0};
        libospf_lsa_t router_lsa;
        libospf_lsa_t network_lsa;
        libospf_lsa_t link_lsa;
        libospf_lsa_t prefix_lsa;
        uint32_t attached[1] = {v3_cfg.router_id};
        uint8_t router_body[4];
        uint8_t network_body[8];
        uint8_t link_local[16];
        uint8_t link_body[24];
        uint8_t route_prefix[16];
        uint8_t route_prefix_entry[12];
        uint8_t prefix_body[24];
        const libospf_lsa_t *items[4];
        libospf_lsdb_snapshot_t snapshot;
        libospf_route_t route = {0};

        alloc_tracker_reset(&tracker);
        set_test_allocator(&tracker, &allocator);

        memset(link_local, 0, sizeof(link_local));
        link_local[0] = 0xfeu;
        link_local[1] = 0x80u;
        link_local[15] = 1u;
        set_v6(route_prefix, 0x2001u, 0x0db8u, 0x77u, 0u, 0u, 0u, 0u,
               0u);
        put_prefix_entry(route_prefix_entry, 64u, 5u, route_prefix);

        make_router_lsa(&router_lsa, v3_cfg.router_id, NULL, 0u,
                        router_body, sizeof(router_body));
        make_network_lsa(&network_lsa, 7u, v3_cfg.router_id, attached, 1u,
                         network_body, sizeof(network_body));
        make_link_lsa(&link_lsa, 7u, v3_cfg.router_id, link_local, NULL, 0u,
                      0u, link_body, sizeof(link_body));
        make_intra_area_prefix_lsa(
            &prefix_lsa, 99u, v3_cfg.router_id, OSPF_V3_ROUTER_LSA_RAW_TYPE,
            0u, v3_cfg.router_id, route_prefix_entry,
            sizeof(route_prefix_entry), 1u, prefix_body,
            sizeof(prefix_body));

        items[0] = &router_lsa;
        items[1] = &network_lsa;
        items[2] = &link_lsa;
        items[3] = &prefix_lsa;
        snapshot.items = items;
        snapshot.count = sizeof(items) / sizeof(items[0]);

        TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_spf_init(&spf, &v3_cfg));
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

static void test_spf_v3_static_branch_helper(void)
{
    TEST_ASSERT(ospf_spf_v3_test_static_branch_coverage() > 0u);
}

int main(void)
{
    const test_case_t tests[] = {
        {"spf v3 Router-LSA graph installs remote prefix",
         test_spf_v3_router_lsa_graph_installs_remote_prefix},
        {"spf v3 missing Link-LSA does not emit remote prefix",
         test_spf_v3_missing_link_lsa_does_not_emit_remote_prefix},
        {"spf v3 Network-LSA graph reaches remote router",
         test_spf_v3_network_lsa_graph_reaches_remote_router},
        {"spf v3 Link-LSA prefix data accepts multiple lengths",
         test_spf_v3_link_lsa_prefix_data_accepts_multiple_lengths},
        {"spf v3 Intra-Area-Prefix-LSA referencing Network-LSA",
         test_spf_v3_intra_area_prefix_lsa_referencing_network_lsa},
        {"spf v3 inter-area prefix via reachable ABR",
         test_spf_v3_inter_area_prefix_via_reachable_abr},
        {"spf v3 AS-external via reachable ASBR",
         test_spf_v3_as_external_via_reachable_asbr},
        {"spf v3 Type-7 NSSA external via reachable ASBR",
         test_spf_v3_type7_nssa_external_via_reachable_asbr},
        {"spf v3 external accepts optional fields and unset raw type",
         test_spf_v3_external_accepts_optional_fields_and_unset_raw_type},
        {"spf v3 intra-area route beats external same prefix",
         test_spf_v3_intra_area_route_beats_external_same_prefix},
        {"spf v3 external summary tie chooses lowest ABR router ID",
         test_spf_v3_external_summary_tie_chooses_lowest_abr_router_id},
        {"spf v3 external Type-2 ties on ASBR cost",
         test_spf_v3_external_type2_ties_on_asbr_cost},
        {"spf v3 NSSA Type-1 beats existing Type-2",
         test_spf_v3_nssa_type1_beats_existing_type2},
        {"spf v3 rejects unrelated malformed Link-LSA",
         test_spf_v3_rejects_unrelated_malformed_link_lsa},
        {"spf v3 rejects routerless malformed Link-LSA",
         test_spf_v3_rejects_routerless_malformed_link_lsa},
        {"spf v3 rejects unreachable malformed Intra-Area-Prefix-LSA",
         test_spf_v3_rejects_unreachable_malformed_intra_prefix_lsa},
        {"spf v3 rejects routerless malformed Intra-Area-Prefix-LSA",
         test_spf_v3_rejects_routerless_malformed_intra_prefix_lsa},
        {"spf v3 rejects invalid Intra-Area-Prefix-LSA ref type",
         test_spf_v3_rejects_invalid_intra_prefix_ref_type},
        {"spf v3 ignores wrong version and scope LSAs",
         test_spf_v3_ignores_wrong_version_and_scope_lsas},
        {"spf v3 missing root Router-LSA emits no routes",
         test_spf_v3_missing_root_router_lsa_emits_no_routes},
        {"spf v3 ignores P2P link without reverse link",
         test_spf_v3_ignores_p2p_link_without_reverse_link},
        {"spf v3 ignores P2P link with interface ID mismatch",
         test_spf_v3_ignores_p2p_link_with_interface_id_mismatch},
        {"spf v3 ignores prefix for unreachable router",
         test_spf_v3_ignores_prefix_for_unreachable_router},
        {"spf v3 inter-area prefix accepts host route",
         test_spf_v3_inter_area_prefix_accepts_host_route},
        {"spf v3 external accepts forwarding tag and ref type",
         test_spf_v3_external_accepts_forwarding_tag_and_ref_type},
        {"spf v3 intra prefix accepts default and partial prefix",
         test_spf_v3_intra_prefix_accepts_default_and_partial_prefix},
        {"spf v3 inter-area and external accept large metrics",
         test_spf_v3_inter_area_and_external_accept_large_metrics},
        {"spf v3 rejects Router-LSA with trailing bytes",
         test_spf_v3_rejects_router_lsa_with_trailing_bytes},
        {"spf v3 rejects Network-LSA with partial attached router",
         test_spf_v3_rejects_network_lsa_with_partial_attached_router},
        {"spf v3 rejects Intra-Area-Prefix-LSA with extra bytes",
         test_spf_v3_rejects_intra_prefix_with_extra_bytes},
        {"spf v3 rejects Inter-Area-Router-LSA ID mismatch",
         test_spf_v3_rejects_inter_area_router_lsa_id_mismatch},
        {"spf v3 rejects external LSA with extra bytes",
         test_spf_v3_rejects_external_lsa_with_extra_bytes},
        {"spf v3 run allocation failure does not emit routes",
         test_spf_v3_run_allocation_failure_does_not_emit_routes},
        {"spf v3 static branch helper", test_spf_v3_static_branch_helper},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
