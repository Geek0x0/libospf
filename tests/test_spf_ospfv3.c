#include <libospf/spf.h>

#include "test_main.h"

#define OSPF_V3_ROUTER_LSA_RAW_TYPE 0x2001u
#define OSPF_V3_NETWORK_LSA_RAW_TYPE 0x2002u
#define OSPF_V3_LINK_LSA_RAW_TYPE 0x0008u
#define OSPF_V3_INTRA_AREA_PREFIX_LSA_RAW_TYPE 0x2009u

#define OSPF_V3_ROUTER_LINK_P2P 1u
#define OSPF_V3_ROUTER_LINK_TRANSIT 2u

static const libospf_spf_config_t v3_cfg = {
    .version = LIBOSPF_VERSION_3,
    .router_id = 0x01010101u,
};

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
    libospf_route_t route;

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
    TEST_ASSERT(v6_equals(&route.next_hop, next_hop));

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
    libospf_route_t route;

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
    libospf_route_t route;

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
    TEST_ASSERT(v6_equals(&route.next_hop, next_hop));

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
    libospf_route_t route;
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
    TEST_ASSERT(v6_equals(&route.next_hop, next_hop));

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
    libospf_route_t route;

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
    TEST_ASSERT(v6_equals(&route.next_hop, zero_next_hop));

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
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
