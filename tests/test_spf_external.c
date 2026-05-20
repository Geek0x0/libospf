#include <libospf/alloc.h>
#include <libospf/route.h>
#include <libospf/spf.h>

#include "test_main.h"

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

static const libospf_spf_config_t valid_cfg = {
    .version = LIBOSPF_VERSION_2,
    .router_id = 0x01010101u,
};

static void make_router_lsa_p2p(libospf_lsa_t *lsa, uint32_t router_id,
                                uint32_t peer_router_id, uint32_t link_data,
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
    put_u32(body + 4, peer_router_id);
    put_u32(body + 8, link_data);
    body[12] = 1u;
    put_u16(body + 14, metric);
}

static void make_external_lsa(libospf_lsa_t *lsa, uint32_t prefix,
                              uint32_t adv_router, uint32_t mask,
                              uint32_t metric, int type2, uint8_t *body,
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
    body[4] = type2 ? 0x80u : 0u;
    put_u24(body + 5, metric);
}

static void make_nssa_lsa(libospf_lsa_t *lsa, uint32_t prefix,
                          uint32_t adv_router, uint32_t mask,
                          uint32_t metric, int type2, uint8_t *body,
                          size_t body_len)
{
    make_external_lsa(lsa, prefix, adv_router, mask, metric, type2, body,
                      body_len);
    lsa->type = LIBOSPF_LSA_NSSA;
    lsa->raw_type = LIBOSPF_LSA_NSSA;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
}

static void make_asbr_summary_lsa(libospf_lsa_t *lsa, uint32_t asbr,
                                  uint32_t abr, uint32_t metric,
                                  uint8_t *body, size_t body_len)
{
    TEST_ASSERT(body_len >= 8u);

    libospf_lsa_init(lsa);
    memset(body, 0, body_len);

    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ASBR_SUMMARY;
    lsa->raw_type = LIBOSPF_LSA_ASBR_SUMMARY;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->id = asbr;
    lsa->adv_router = abr;
    lsa->sequence = 0x80000001u;
    lsa->length = 28u;
    lsa->body = body;
    lsa->body_len = 8u;

    put_u32(body, 0u);
    put_u24(body + 5, metric);
}

static libospf_err_t run_snapshot(const libospf_lsa_t **items, size_t count,
                                  libospf_spf_context_t *spf)
{
    libospf_lsdb_snapshot_t snapshot;
    libospf_err_t err;

    snapshot.items = items;
    snapshot.count = count;

    err = libospf_spf_init(spf, &valid_cfg);
    if (err != LIBOSPF_OK)
        return err;
    err = libospf_spf_load_lsdb_snapshot(spf, &snapshot);
    if (err != LIBOSPF_OK)
        return err;
    return libospf_spf_run(spf);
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

static void build_reachable_asbr(libospf_lsa_t *root_lsa,
                                 libospf_lsa_t *asbr_lsa,
                                 uint8_t *root_body,
                                 uint8_t *asbr_body)
{
    make_router_lsa_p2p(root_lsa, valid_cfg.router_id, 0x02020202u,
                        0x0a000001u, 7u, root_body, 16u);
    make_router_lsa_p2p(asbr_lsa, 0x02020202u, valid_cfg.router_id,
                        0x0a000002u, 7u, asbr_body, 16u);
}

static void test_spf_v2_external_type1_adds_cost_to_asbr(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_body[16];
    uint8_t asbr_body[16];
    uint8_t external_body[16];
    const libospf_lsa_t *items[3];
    libospf_route_t route = {0};

    build_reachable_asbr(&root_lsa, &asbr_lsa, root_body, asbr_body);
    make_external_lsa(&external_lsa, 0xcb007100u, 0x02020202u, 0xffffff00u,
                      20u, 0, external_body, sizeof(external_body));
    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 3u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007100u, &route));
    TEST_ASSERT_EQ_INT(27, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1, route.path_type);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hops[0].addr.family);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(1, route.next_hops[0].addr.bytes.ipv4[3]);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_external_type2_uses_external_metric(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_body[16];
    uint8_t asbr_body[16];
    uint8_t external_body[16];
    const libospf_lsa_t *items[3];
    libospf_route_t route = {0};

    build_reachable_asbr(&root_lsa, &asbr_lsa, root_body, asbr_body);
    make_external_lsa(&external_lsa, 0xcb007200u, 0x02020202u, 0xffffff00u,
                      30u, 1, external_body, sizeof(external_body));
    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 3u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007200u, &route));
    TEST_ASSERT_EQ_INT(30, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, route.path_type);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_external_type2_selects_lower_metric(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t worse_external_lsa;
    libospf_lsa_t better_external_lsa;
    uint8_t root_body[16];
    uint8_t asbr_body[16];
    uint8_t worse_external_body[16];
    uint8_t better_external_body[16];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};

    build_reachable_asbr(&root_lsa, &asbr_lsa, root_body, asbr_body);
    make_external_lsa(&worse_external_lsa, 0xcb007300u, 0x02020202u,
                      0xffffff00u, 50u, 1, worse_external_body,
                      sizeof(worse_external_body));
    make_external_lsa(&better_external_lsa, 0xcb007300u, 0x02020202u,
                      0xffffff00u, 40u, 1, better_external_body,
                      sizeof(better_external_body));
    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &worse_external_lsa;
    items[3] = &better_external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 4u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007300u, &route));
    TEST_ASSERT_EQ_INT(40, route.metric);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       pop_route_for_prefix(&spf, 0xcb007300u, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_external_type2_ties_on_asbr_cost(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t near_asbr_lsa;
    libospf_lsa_t far_asbr_lsa;
    libospf_lsa_t far_external_lsa;
    libospf_lsa_t near_external_lsa;
    uint8_t root_body[28];
    uint8_t near_asbr_body[16];
    uint8_t far_asbr_body[16];
    uint8_t far_external_body[16];
    uint8_t near_external_body[16];
    const libospf_lsa_t *items[5];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_cfg.router_id, 0x02020202u,
                        0x0a000001u, 5u, root_body, sizeof(root_body));
    root_lsa.body_len = 28u;
    root_lsa.length = 48u;
    put_u16(root_body + 2, 2u);
    put_u32(root_body + 16, 0x03030303u);
    put_u32(root_body + 20, 0x0a000005u);
    root_body[24] = 1u;
    put_u16(root_body + 26, 20u);
    make_router_lsa_p2p(&near_asbr_lsa, 0x02020202u, valid_cfg.router_id,
                        0x0a000002u, 5u, near_asbr_body,
                        sizeof(near_asbr_body));
    make_router_lsa_p2p(&far_asbr_lsa, 0x03030303u, valid_cfg.router_id,
                        0x0a000006u, 20u, far_asbr_body,
                        sizeof(far_asbr_body));
    make_external_lsa(&far_external_lsa, 0xcb007600u, 0x03030303u,
                      0xffffff00u, 40u, 1, far_external_body,
                      sizeof(far_external_body));
    make_external_lsa(&near_external_lsa, 0xcb007600u, 0x02020202u,
                      0xffffff00u, 40u, 1, near_external_body,
                      sizeof(near_external_body));
    items[0] = &root_lsa;
    items[1] = &near_asbr_lsa;
    items[2] = &far_asbr_lsa;
    items[3] = &far_external_lsa;
    items[4] = &near_external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 5u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007600u, &route));
    TEST_ASSERT_EQ_INT(40, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, route.path_type);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(1, route.next_hops[0].addr.bytes.ipv4[3]);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_external_resolves_asbr_summary_through_abr(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t abr_lsa;
    libospf_lsa_t summary_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_body[16];
    uint8_t abr_body[16];
    uint8_t summary_body[8];
    uint8_t external_body[16];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_cfg.router_id, 0x03030303u,
                        0x0a000001u, 11u, root_body, sizeof(root_body));
    make_router_lsa_p2p(&abr_lsa, 0x03030303u, valid_cfg.router_id,
                        0x0a000002u, 11u, abr_body, sizeof(abr_body));
    make_asbr_summary_lsa(&summary_lsa, 0x04040404u, 0x03030303u, 9u,
                          summary_body, sizeof(summary_body));
    make_external_lsa(&external_lsa, 0xcb007400u, 0x04040404u, 0xffffff00u,
                      6u, 0, external_body, sizeof(external_body));
    items[0] = &root_lsa;
    items[1] = &abr_lsa;
    items[2] = &summary_lsa;
    items[3] = &external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 4u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007400u, &route));
    TEST_ASSERT_EQ_INT(26, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1, route.path_type);
    TEST_ASSERT_EQ_INT(0x04040404u, route.adv_router);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(1, route.next_hops[0].addr.bytes.ipv4[3]);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_external_prefers_lower_cost_asbr_summary(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t far_abr_lsa;
    libospf_lsa_t near_abr_lsa;
    libospf_lsa_t worse_summary_lsa;
    libospf_lsa_t better_summary_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_body[28];
    uint8_t far_abr_body[16];
    uint8_t near_abr_body[16];
    uint8_t worse_summary_body[8];
    uint8_t better_summary_body[8];
    uint8_t external_body[16];
    const libospf_lsa_t *items[6];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_cfg.router_id, 0x03030303u,
                        0x0a000001u, 20u, root_body, sizeof(root_body));
    root_lsa.body_len = 28u;
    root_lsa.length = 48u;
    put_u16(root_body + 2, 2u);
    put_u32(root_body + 16, 0x05050505u);
    put_u32(root_body + 20, 0x0a000005u);
    root_body[24] = 1u;
    put_u16(root_body + 26, 5u);
    make_router_lsa_p2p(&far_abr_lsa, 0x03030303u, valid_cfg.router_id,
                        0x0a000002u, 20u, far_abr_body,
                        sizeof(far_abr_body));
    make_router_lsa_p2p(&near_abr_lsa, 0x05050505u, valid_cfg.router_id,
                        0x0a000006u, 5u, near_abr_body,
                        sizeof(near_abr_body));
    make_asbr_summary_lsa(&worse_summary_lsa, 0x04040404u, 0x03030303u, 30u,
                          worse_summary_body, sizeof(worse_summary_body));
    make_asbr_summary_lsa(&better_summary_lsa, 0x04040404u, 0x05050505u, 4u,
                          better_summary_body, sizeof(better_summary_body));
    make_external_lsa(&external_lsa, 0xcb007900u, 0x04040404u, 0xffffff00u,
                      6u, 0, external_body, sizeof(external_body));
    items[0] = &root_lsa;
    items[1] = &far_abr_lsa;
    items[2] = &near_abr_lsa;
    items[3] = &worse_summary_lsa;
    items[4] = &better_summary_lsa;
    items[5] = &external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 6u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007900u, &route));
    TEST_ASSERT_EQ_INT(15, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1, route.path_type);
    TEST_ASSERT_EQ_INT(0x04040404u, route.adv_router);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(5, route.next_hops[0].addr.bytes.ipv4[3]);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_external_equal_asbr_summaries_are_stable(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t higher_abr_lsa;
    libospf_lsa_t lower_abr_lsa;
    libospf_lsa_t higher_summary_lsa;
    libospf_lsa_t lower_summary_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_body[28];
    uint8_t higher_abr_body[16];
    uint8_t lower_abr_body[16];
    uint8_t higher_summary_body[8];
    uint8_t lower_summary_body[8];
    uint8_t external_body[16];
    const libospf_lsa_t *items[6];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_cfg.router_id, 0x05050505u,
                        0x0a000005u, 5u, root_body, sizeof(root_body));
    root_lsa.body_len = 28u;
    root_lsa.length = 48u;
    put_u16(root_body + 2, 2u);
    put_u32(root_body + 16, 0x03030303u);
    put_u32(root_body + 20, 0x0a000009u);
    root_body[24] = 1u;
    put_u16(root_body + 26, 5u);
    make_router_lsa_p2p(&higher_abr_lsa, 0x05050505u, valid_cfg.router_id,
                        0x0a000006u, 5u, higher_abr_body,
                        sizeof(higher_abr_body));
    make_router_lsa_p2p(&lower_abr_lsa, 0x03030303u, valid_cfg.router_id,
                        0x0a00000au, 5u, lower_abr_body,
                        sizeof(lower_abr_body));
    make_asbr_summary_lsa(&higher_summary_lsa, 0x04040404u, 0x05050505u, 4u,
                          higher_summary_body, sizeof(higher_summary_body));
    make_asbr_summary_lsa(&lower_summary_lsa, 0x04040404u, 0x03030303u, 4u,
                          lower_summary_body, sizeof(lower_summary_body));
    make_external_lsa(&external_lsa, 0xcb007c00u, 0x04040404u, 0xffffff00u,
                      6u, 0, external_body, sizeof(external_body));
    items[0] = &root_lsa;
    items[1] = &higher_abr_lsa;
    items[2] = &lower_abr_lsa;
    items[3] = &higher_summary_lsa;
    items[4] = &lower_summary_lsa;
    items[5] = &external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 6u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007c00u, &route));
    TEST_ASSERT_EQ_INT(15, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1, route.path_type);
    TEST_ASSERT_EQ_INT(0x04040404u, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hops[0].addr.family);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(9, route.next_hops[0].addr.bytes.ipv4[3]);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_rejects_nonzero_mask_asbr_summary_lsa_body(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t abr_lsa;
    libospf_lsa_t summary_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_body[16];
    uint8_t abr_body[16];
    uint8_t summary_body[8];
    uint8_t external_body[16];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_cfg.router_id, 0x03030303u,
                        0x0a000001u, 11u, root_body, sizeof(root_body));
    make_router_lsa_p2p(&abr_lsa, 0x03030303u, valid_cfg.router_id,
                        0x0a000002u, 11u, abr_body, sizeof(abr_body));
    make_asbr_summary_lsa(&summary_lsa, 0x04040404u, 0x03030303u, 9u,
                          summary_body, sizeof(summary_body));
    put_u32(summary_body, 0xffffffffu);
    make_external_lsa(&external_lsa, 0xcb007a00u, 0x04040404u, 0xffffff00u,
                      6u, 0, external_body, sizeof(external_body));
    items[0] = &root_lsa;
    items[1] = &abr_lsa;
    items[2] = &summary_lsa;
    items[3] = &external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN, run_snapshot(items, 4u, &spf));
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       pop_route_for_prefix(&spf, 0xcb007a00u, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void assert_stable_external_tie_winner(libospf_route_t *route)
{
    TEST_ASSERT_EQ_INT(40, route->metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, route->path_type);
    TEST_ASSERT_EQ_INT(0x02020202u, route->adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route->next_hops[0].addr.family);
    TEST_ASSERT_EQ_INT(10, route->next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route->next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route->next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(1, route->next_hops[0].addr.bytes.ipv4[3]);
}

static void test_spf_v2_external_equal_candidates_are_stable(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t higher_asbr_lsa;
    libospf_lsa_t lower_asbr_lsa;
    libospf_lsa_t higher_external_lsa;
    libospf_lsa_t lower_external_lsa;
    uint8_t root_body[28];
    uint8_t higher_asbr_body[16];
    uint8_t lower_asbr_body[16];
    uint8_t higher_external_body[16];
    uint8_t lower_external_body[16];
    const libospf_lsa_t *worse_order[5];
    const libospf_lsa_t *better_order[5];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_cfg.router_id, 0x03030303u,
                        0x0a000005u, 7u, root_body, sizeof(root_body));
    root_lsa.body_len = 28u;
    root_lsa.length = 48u;
    put_u16(root_body + 2, 2u);
    put_u32(root_body + 16, 0x02020202u);
    put_u32(root_body + 20, 0x0a000001u);
    root_body[24] = 1u;
    put_u16(root_body + 26, 7u);
    make_router_lsa_p2p(&higher_asbr_lsa, 0x03030303u, valid_cfg.router_id,
                        0x0a000006u, 7u, higher_asbr_body,
                        sizeof(higher_asbr_body));
    make_router_lsa_p2p(&lower_asbr_lsa, 0x02020202u, valid_cfg.router_id,
                        0x0a000002u, 7u, lower_asbr_body,
                        sizeof(lower_asbr_body));
    make_external_lsa(&higher_external_lsa, 0xcb007b00u, 0x03030303u,
                      0xffffff00u, 40u, 1, higher_external_body,
                      sizeof(higher_external_body));
    make_external_lsa(&lower_external_lsa, 0xcb007b00u, 0x02020202u,
                      0xffffff00u, 40u, 1, lower_external_body,
                      sizeof(lower_external_body));

    worse_order[0] = &root_lsa;
    worse_order[1] = &higher_asbr_lsa;
    worse_order[2] = &lower_asbr_lsa;
    worse_order[3] = &higher_external_lsa;
    worse_order[4] = &lower_external_lsa;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(worse_order, 5u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007b00u, &route));
    assert_stable_external_tie_winner(&route);
    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);

    better_order[0] = &root_lsa;
    better_order[1] = &higher_asbr_lsa;
    better_order[2] = &lower_asbr_lsa;
    better_order[3] = &lower_external_lsa;
    better_order[4] = &higher_external_lsa;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(better_order, 5u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007b00u, &route));
    assert_stable_external_tie_winner(&route);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_external_type1_wins_over_type2(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t type2_asbr_lsa;
    libospf_lsa_t type1_asbr_lsa;
    libospf_lsa_t type2_external_lsa;
    libospf_lsa_t type1_external_lsa;
    uint8_t root_body[28];
    uint8_t type2_asbr_body[16];
    uint8_t type1_asbr_body[16];
    uint8_t type2_external_body[16];
    uint8_t type1_external_body[16];
    const libospf_lsa_t *items[5];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_cfg.router_id, 0x02020202u,
                        0x0a000001u, 5u, root_body, sizeof(root_body));
    root_lsa.body_len = 28u;
    root_lsa.length = 48u;
    put_u16(root_body + 2, 2u);
    put_u32(root_body + 16, 0x03030303u);
    put_u32(root_body + 20, 0x0a000005u);
    root_body[24] = 1u;
    put_u16(root_body + 26, 5u);
    make_router_lsa_p2p(&type2_asbr_lsa, 0x02020202u, valid_cfg.router_id,
                        0x0a000002u, 5u, type2_asbr_body,
                        sizeof(type2_asbr_body));
    make_router_lsa_p2p(&type1_asbr_lsa, 0x03030303u, valid_cfg.router_id,
                        0x0a000006u, 5u, type1_asbr_body,
                        sizeof(type1_asbr_body));
    make_external_lsa(&type2_external_lsa, 0xcb007d00u, 0x02020202u,
                      0xffffff00u, 1u, 1, type2_external_body,
                      sizeof(type2_external_body));
    make_external_lsa(&type1_external_lsa, 0xcb007d00u, 0x03030303u,
                      0xffffff00u, 100u, 0, type1_external_body,
                      sizeof(type1_external_body));
    items[0] = &root_lsa;
    items[1] = &type2_asbr_lsa;
    items[2] = &type1_asbr_lsa;
    items[3] = &type2_external_lsa;
    items[4] = &type1_external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 5u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007d00u, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1, route.path_type);
    TEST_ASSERT_EQ_INT(105, route.metric);
    TEST_ASSERT_EQ_INT(0x03030303u, route.adv_router);
    TEST_ASSERT_EQ_INT(LIBOSPF_ADDR_FAMILY_IPV4, route.next_hops[0].addr.family);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(5, route.next_hops[0].addr.bytes.ipv4[3]);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_external_type2_ties_on_advertising_router(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t higher_asbr_lsa;
    libospf_lsa_t lower_asbr_lsa;
    libospf_lsa_t higher_external_lsa;
    libospf_lsa_t lower_external_lsa;
    uint8_t root_body[28];
    uint8_t higher_asbr_body[16];
    uint8_t lower_asbr_body[16];
    uint8_t higher_external_body[16];
    uint8_t lower_external_body[16];
    const libospf_lsa_t *items[5];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_cfg.router_id, 0x03030303u,
                        0x0a000005u, 7u, root_body, sizeof(root_body));
    root_lsa.body_len = 28u;
    root_lsa.length = 48u;
    put_u16(root_body + 2, 2u);
    put_u32(root_body + 16, 0x02020202u);
    put_u32(root_body + 20, 0x0a000001u);
    root_body[24] = 1u;
    put_u16(root_body + 26, 7u);
    make_router_lsa_p2p(&higher_asbr_lsa, 0x03030303u, valid_cfg.router_id,
                        0x0a000006u, 7u, higher_asbr_body,
                        sizeof(higher_asbr_body));
    make_router_lsa_p2p(&lower_asbr_lsa, 0x02020202u, valid_cfg.router_id,
                        0x0a000002u, 7u, lower_asbr_body,
                        sizeof(lower_asbr_body));
    make_external_lsa(&higher_external_lsa, 0xcb007e00u, 0x03030303u,
                      0xffffff00u, 40u, 1, higher_external_body,
                      sizeof(higher_external_body));
    make_external_lsa(&lower_external_lsa, 0xcb007e00u, 0x02020202u,
                      0xffffff00u, 40u, 1, lower_external_body,
                      sizeof(lower_external_body));
    items[0] = &root_lsa;
    items[1] = &higher_asbr_lsa;
    items[2] = &lower_asbr_lsa;
    items[3] = &higher_external_lsa;
    items[4] = &lower_external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 5u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007e00u, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, route.path_type);
    TEST_ASSERT_EQ_INT(40, route.metric);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);
    TEST_ASSERT_EQ_INT(10, route.next_hops[0].addr.bytes.ipv4[0]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[1]);
    TEST_ASSERT_EQ_INT(0, route.next_hops[0].addr.bytes.ipv4[2]);
    TEST_ASSERT_EQ_INT(1, route.next_hops[0].addr.bytes.ipv4[3]);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_rejects_malformed_external_lsa_body(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_body[16];
    uint8_t external_body[12];
    const libospf_lsa_t *items[2];

    make_router_lsa_p2p(&root_lsa, valid_cfg.router_id, 0x02020202u,
                        0x0a000001u, 7u, root_body, sizeof(root_body));
    libospf_lsa_init(&external_lsa);
    memset(external_body, 0, sizeof(external_body));
    external_lsa.version = LIBOSPF_VERSION_2;
    external_lsa.type = LIBOSPF_LSA_AS_EXTERNAL;
    external_lsa.raw_type = LIBOSPF_LSA_AS_EXTERNAL;
    external_lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    external_lsa.id = 0xcb007500u;
    external_lsa.adv_router = 0x02020202u;
    external_lsa.sequence = 0x80000001u;
    external_lsa.length = 32u;
    external_lsa.body = external_body;
    external_lsa.body_len = sizeof(external_body);
    items[0] = &root_lsa;
    items[1] = &external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN, run_snapshot(items, 2u, &spf));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_rejects_partial_tos_external_lsa_body(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_body[16];
    uint8_t asbr_body[16];
    uint8_t external_body[20];
    const libospf_lsa_t *items[3];

    build_reachable_asbr(&root_lsa, &asbr_lsa, root_body, asbr_body);
    make_external_lsa(&external_lsa, 0xcb007700u, 0x02020202u, 0xffffff00u,
                      30u, 1, external_body, sizeof(external_body));
    external_lsa.length = 40u;
    external_lsa.body_len = sizeof(external_body);
    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN, run_snapshot(items, 3u, &spf));

    libospf_spf_destroy(&spf);
}

static void test_spf_v2_internal_route_wins_over_external(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t external_lsa;
    uint8_t root_body[28];
    uint8_t asbr_body[16];
    uint8_t external_body[16];
    const libospf_lsa_t *items[3];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_cfg.router_id, 0x02020202u,
                        0x0a000001u, 7u, root_body, sizeof(root_body));
    root_lsa.body_len = 28u;
    root_lsa.length = 48u;
    put_u16(root_body + 2, 2u);
    put_u32(root_body + 16, 0xcb007800u);
    put_u32(root_body + 20, 0xffffff00u);
    root_body[24] = 3u;
    put_u16(root_body + 26, 100u);
    make_router_lsa_p2p(&asbr_lsa, 0x02020202u, valid_cfg.router_id,
                        0x0a000002u, 7u, asbr_body, sizeof(asbr_body));
    make_external_lsa(&external_lsa, 0xcb007800u, 0x02020202u, 0xffffff00u,
                      1u, 1, external_body, sizeof(external_body));
    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &external_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 3u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007800u, &route));
    TEST_ASSERT_EQ_INT(100, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_INTRA_AREA, route.path_type);
    TEST_ASSERT_EQ_INT(valid_cfg.router_id, route.adv_router);
    libospf_route_destroy(&route);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       pop_route_for_prefix(&spf, 0xcb007800u, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_nssa_external_prefers_type1_over_type2(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t type2_lsa;
    libospf_lsa_t type1_lsa;
    uint8_t root_body[16];
    uint8_t asbr_body[16];
    uint8_t type2_body[16];
    uint8_t type1_body[16];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};

    build_reachable_asbr(&root_lsa, &asbr_lsa, root_body, asbr_body);
    make_nssa_lsa(&type2_lsa, 0xcb008500u, 0x02020202u, 0xffffff00u, 1u, 1,
                  type2_body, sizeof(type2_body));
    make_nssa_lsa(&type1_lsa, 0xcb008500u, 0x02020202u, 0xffffff00u, 100u, 0,
                  type1_body, sizeof(type1_body));
    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &type2_lsa;
    items[3] = &type1_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 4u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb008500u, &route));
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL, route.path_type);
    TEST_ASSERT_EQ_INT(107u, route.metric);
    TEST_ASSERT_EQ_INT(0u, route.type2_metric);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_rejects_malformed_asbr_summary_lsa_body(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t summary_lsa;
    uint8_t root_body[16];
    uint8_t summary_body[4];
    const libospf_lsa_t *items[2];

    make_router_lsa_p2p(&root_lsa, valid_cfg.router_id, 0x03030303u,
                        0x0a000001u, 7u, root_body, sizeof(root_body));
    libospf_lsa_init(&summary_lsa);
    memset(summary_body, 0, sizeof(summary_body));
    summary_lsa.version = LIBOSPF_VERSION_2;
    summary_lsa.type = LIBOSPF_LSA_ASBR_SUMMARY;
    summary_lsa.raw_type = LIBOSPF_LSA_ASBR_SUMMARY;
    summary_lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    summary_lsa.id = 0x04040404u;
    summary_lsa.adv_router = 0x03030303u;
    summary_lsa.sequence = 0x80000001u;
    summary_lsa.length = 24u;
    summary_lsa.body = summary_body;
    summary_lsa.body_len = sizeof(summary_body);
    items[0] = &root_lsa;
    items[1] = &summary_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_LEN, run_snapshot(items, 2u, &spf));

    libospf_spf_destroy(&spf);
}

int main(void)
{
    const test_case_t tests[] = {
        {"spf v2 external type1 adds cost to asbr",
         test_spf_v2_external_type1_adds_cost_to_asbr},
        {"spf v2 external type2 uses external metric",
         test_spf_v2_external_type2_uses_external_metric},
        {"spf v2 external type2 selects lower metric",
         test_spf_v2_external_type2_selects_lower_metric},
        {"spf v2 external type2 ties on asbr cost",
         test_spf_v2_external_type2_ties_on_asbr_cost},
        {"spf v2 external resolves asbr summary through abr",
         test_spf_v2_external_resolves_asbr_summary_through_abr},
        {"spf v2 external prefers lower cost asbr summary",
         test_spf_v2_external_prefers_lower_cost_asbr_summary},
        {"spf v2 external equal asbr summaries are stable",
         test_spf_v2_external_equal_asbr_summaries_are_stable},
        {"spf v2 rejects nonzero mask asbr summary lsa body",
         test_spf_v2_rejects_nonzero_mask_asbr_summary_lsa_body},
        {"spf v2 external equal candidates are stable",
         test_spf_v2_external_equal_candidates_are_stable},
        {"spf v2 external type1 wins over type2",
         test_spf_v2_external_type1_wins_over_type2},
        {"spf v2 NSSA external type1 wins over type2",
         test_spf_v2_nssa_external_prefers_type1_over_type2},
        {"spf v2 external type2 ties on advertising router",
         test_spf_v2_external_type2_ties_on_advertising_router},
        {"spf v2 rejects malformed external lsa body",
         test_spf_v2_rejects_malformed_external_lsa_body},
        {"spf v2 rejects partial tos external lsa body",
         test_spf_v2_rejects_partial_tos_external_lsa_body},
        {"spf v2 internal route wins over external",
         test_spf_v2_internal_route_wins_over_external},
        {"spf v2 rejects malformed asbr summary lsa body",
         test_spf_v2_rejects_malformed_asbr_summary_lsa_body},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
