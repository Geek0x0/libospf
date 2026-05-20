#include <libospf/libospf.h>
#include <libospf/route.h>
#include <libospf/spf.h>

#include "internal.h"
#include "test_main.h"

#include <string.h>

#define OSPF_V2_OPTION_NP 0x08u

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

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static const libospf_spf_config_t valid_spf_cfg = {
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

static void make_external_body(uint8_t *body, size_t body_len, uint32_t mask,
                               uint32_t metric, int type2)
{
    TEST_ASSERT(body_len >= 16u);

    memset(body, 0, body_len);
    put_u32(body, mask);
    body[4] = type2 ? 0x80u : 0u;
    put_u24(body + 5, metric);
}

static void make_external_lsa(libospf_lsa_t *lsa, libospf_lsa_type_t type,
                              uint32_t prefix, uint32_t adv_router,
                              uint32_t mask, uint32_t metric, int type2,
                              uint8_t *body, size_t body_len)
{
    libospf_lsa_init(lsa);
    make_external_body(body, body_len, mask, metric, type2);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = type;
    lsa->raw_type = (uint16_t)type;
    lsa->scope = type == LIBOSPF_LSA_NSSA ? LIBOSPF_LSA_SCOPE_AREA
                                          : LIBOSPF_LSA_SCOPE_AS;
    lsa->options = type == LIBOSPF_LSA_NSSA ? OSPF_V2_OPTION_NP : 0u;
    lsa->id = prefix;
    lsa->adv_router = adv_router;
    lsa->sequence = 0x80000001u;
    lsa->length = 36u;
    lsa->body = body;
    lsa->body_len = 16u;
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

static void finish_lsa_checksum(libospf_lsa_t *lsa)
{
    uint16_t checksum = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void build_ls_update(uint8_t *buf, size_t buf_len, size_t *written,
                            uint32_t area_id, uint32_t router_id,
                            const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    uint8_t raw_body[4u + 36u];
    size_t lsa_len = 0;

    memset(raw_body, 0, sizeof(raw_body));
    raw_body[3] = 1u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(lsa, raw_body + 4u,
                                         sizeof(raw_body) - 4u, &lsa_len));
    TEST_ASSERT_EQ_SIZE(36u, lsa_len);

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = router_id;
    pkt.header.area_id = area_id;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = 4u + lsa_len;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));
    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void build_ls_request(uint8_t *buf, size_t buf_len, size_t *written,
                             uint32_t area_id, uint32_t router_id,
                             const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    libospf_ls_request_entry_t request;

    memset(&request, 0, sizeof(request));
    request.type = lsa->raw_type;
    request.id = lsa->id;
    request.adv_router = lsa->adv_router;

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_REQ;
    pkt.raw_type = LIBOSPF_PACKET_LS_REQ;
    pkt.header.router_id = router_id;
    pkt.header.area_id = area_id;
    pkt.body.ls_req.request_count = 1;
    pkt.body.ls_req.requests = &request;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.body.ls_req.request_count = 0;
    pkt.body.ls_req.requests = NULL;
    libospf_packet_destroy(&pkt);
}

static void build_db_desc_with_lsa_header(uint8_t *buf, size_t buf_len,
                                          size_t *written, uint32_t area_id,
                                          uint32_t router_id,
                                          uint8_t flags, uint32_t sequence,
                                          const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    uint8_t header[20];

    memset(header, 0, sizeof(header));
    put_u16(header, lsa->age);
    header[2] = lsa->options;
    header[3] = (uint8_t)lsa->raw_type;
    put_u32(header + 4, lsa->id);
    put_u32(header + 8, lsa->adv_router);
    put_u32(header + 12, lsa->sequence);
    put_u16(header + 16, lsa->checksum);
    put_u16(header + 18, lsa->length);

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    pkt.raw_type = LIBOSPF_PACKET_DB_DESC;
    pkt.header.router_id = router_id;
    pkt.header.area_id = area_id;
    pkt.body.db_desc.interface_mtu = 1500u;
    pkt.body.db_desc.options = 0x02u;
    pkt.body.db_desc.flags = flags;
    pkt.body.db_desc.sequence = sequence;
    pkt.raw_body = header;
    pkt.raw_body_len = sizeof(header);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void set_neighbor_exchange_master(libospf_engine_t *engine,
                                         libospf_if_id_t if_id,
                                         uint32_t router_id,
                                         uint32_t sequence)
{
    ospf_engine_impl_t *impl = (ospf_engine_impl_t *)engine->impl;
    size_t i;

    for (i = 0; i < impl->neighbor_count; i++) {
        if (impl->neighbors[i].if_id == if_id &&
            impl->neighbors[i].router_id == router_id) {
            impl->neighbors[i].dd_master = 1;
            impl->neighbors[i].dd_sequence = sequence;
            impl->neighbors[i].dd_flags = 0x00u;
            return;
        }
    }

    TEST_ASSERT(0);
}

static libospf_interface_config_t make_p2p_ifcfg(uint32_t area_id)
{
    libospf_interface_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version = LIBOSPF_VERSION_2;
    cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    cfg.area_id = area_id;
    cfg.mtu = 1500u;
    cfg.hello_interval_ms = 10000u;
    cfg.dead_interval_ms = 40000u;
    cfg.rxmt_interval_ms = 5000u;
    return cfg;
}

static libospf_rx_meta_t make_meta(void)
{
    libospf_rx_meta_t meta;

    memset(&meta, 0, sizeof(meta));
    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.src.bytes.ipv4[0] = 192u;
    meta.src.bytes.ipv4[2] = 2u;
    meta.src.bytes.ipv4[3] = 1u;
    meta.dst.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.dst.bytes.ipv4[0] = 224u;
    meta.dst.bytes.ipv4[3] = 5u;
    meta.ttl = 1u;
    return meta;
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

static libospf_err_t run_snapshot(const libospf_lsa_t **items, size_t count,
                                  libospf_spf_context_t *spf)
{
    libospf_lsdb_snapshot_t snapshot;
    libospf_err_t err;

    snapshot.items = items;
    snapshot.count = count;
    err = libospf_spf_init(spf, &valid_spf_cfg);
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
            get_u32(route->prefix.bytes.ipv4) == prefix)
            return LIBOSPF_OK;
        libospf_route_destroy(route);
    }

    return err;
}

static void test_nssa_area_policy_blocks_type5_but_allows_type7(void)
{
    ospf_area_t nssa_area = {.id = 1u, .type = LIBOSPF_AREA_NSSA};
    ospf_area_t normal_area = {.id = 0u, .type = LIBOSPF_AREA_NORMAL};
    libospf_lsa_t type5;
    libospf_lsa_t type7;
    uint8_t type5_body[16];
    uint8_t type7_body[16];

    make_external_lsa(&type5, LIBOSPF_LSA_AS_EXTERNAL, 0xcb007100u,
                      0x02020202u, 0xffffff00u, 20u, 0, type5_body,
                      sizeof(type5_body));
    make_external_lsa(&type7, LIBOSPF_LSA_NSSA, 0xcb007200u, 0x02020202u,
                      0xffffff00u, 20u, 0, type7_body, sizeof(type7_body));

    TEST_ASSERT(!ospf_area_lsa_allowed(&nssa_area, &type5));
    TEST_ASSERT(ospf_area_lsa_allowed(&nssa_area, &type7));
    TEST_ASSERT(ospf_area_lsa_allowed(&normal_area, &type5));
    TEST_ASSERT(ospf_area_lsa_allowed(NULL, &type5));
}

static void test_nssa_ls_update_ignores_type5_on_interface_area(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t ifcfg = make_p2p_ifcfg(1u);
    libospf_if_id_t if_id = 0;
    libospf_lsa_t type5;
    uint8_t type5_body[16];
    uint8_t update[256];
    size_t update_len = 0;
    libospf_rx_meta_t meta = make_meta();
    libospf_event_t event;
    libospf_outgoing_t out;
    int saw_ignored = 0;
    int saw_installed = 0;

    make_external_lsa(&type5, LIBOSPF_LSA_AS_EXTERNAL, 0xcb007500u,
                      0x02020202u, 0xffffff00u, 20u, 0, type5_body,
                      sizeof(type5_body));
    finish_lsa_checksum(&type5);
    build_ls_update(update, sizeof(update), &update_len, 1u, 0x02020202u,
                    &type5);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x02020202u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_events(&engine);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   update, update_len));

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_LSA_IGNORED &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_AS_EXTERNAL &&
            event.data.lsa.lsa_id == type5.id &&
            event.data.lsa.advertising_router == type5.adv_router)
            saw_ignored = 1;
        if (event.type == LIBOSPF_EVENT_LSA_INSTALLED &&
            event.data.lsa.lsa_type == LIBOSPF_LSA_AS_EXTERNAL)
            saw_installed = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);

    TEST_ASSERT(saw_ignored);
    TEST_ASSERT(!saw_installed);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(if_id, out.if_id);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_nssa_ls_request_does_not_send_forbidden_type5(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t ifcfg = make_p2p_ifcfg(1u);
    libospf_if_id_t if_id = 0;
    libospf_lsa_t type5;
    libospf_lsa_t type7;
    uint8_t type5_body[16];
    uint8_t type7_body[16];
    uint8_t request[256];
    size_t request_len = 0;
    libospf_rx_meta_t meta = make_meta();
    libospf_outgoing_t out;
    libospf_packet_t packet;
    libospf_event_t event;
    size_t consumed = 0;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    int saw_rejected = 0;
    int saw_restart = 0;

    make_external_lsa(&type5, LIBOSPF_LSA_AS_EXTERNAL, 0xcb007a00u,
                      0x02020202u, 0xffffff00u, 20u, 0, type5_body,
                      sizeof(type5_body));
    make_external_lsa(&type7, LIBOSPF_LSA_NSSA, 0xcb007b00u, 0x02020202u,
                      0xffffff00u, 20u, 0, type7_body, sizeof(type7_body));
    finish_lsa_checksum(&type5);
    finish_lsa_checksum(&type7);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x02020202u,
                           LIBOSPF_NEIGHBOR_FULL));
    impl = (ospf_engine_impl_t *)engine.impl;
    area = ospf_area_find(impl, 1u);
    TEST_ASSERT(area != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(&impl->as_lsdb, &type5));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(&area->lsdb, &type7));
    drain_events(&engine);

    build_ls_request(request, sizeof(request), &request_len, 1u, 0x02020202u,
                     &type5);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));
    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        if (event.type == LIBOSPF_EVENT_PACKET_REJECTED &&
            event.if_id == if_id &&
            event.data.packet.packet_type == LIBOSPF_PACKET_LS_REQ)
            saw_rejected = 1;
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE &&
            event.if_id == if_id &&
            event.data.neighbor_state.router_id == 0x02020202u &&
            event.data.neighbor_state.old_state == LIBOSPF_NEIGHBOR_FULL &&
            event.data.neighbor_state.new_state == LIBOSPF_NEIGHBOR_EXSTART)
            saw_restart = 1;
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    TEST_ASSERT(saw_rejected);
    TEST_ASSERT(saw_restart);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x02020202u,
                           LIBOSPF_NEIGHBOR_FULL));

    build_ls_request(request, sizeof(request), &request_len, 1u, 0x02020202u,
                     &type7);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   request, request_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_UPDATE, packet.type);
    TEST_ASSERT_EQ_SIZE(1u, packet.body.ls_update.lsa_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NSSA,
                       packet.body.ls_update.lsas[0].type);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    type5.body = NULL;
    type5.body_len = 0;
    type7.body = NULL;
    type7.body_len = 0;
    libospf_engine_destroy(&engine);
}

static void test_nssa_db_desc_does_not_request_forbidden_type5(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t ifcfg = make_p2p_ifcfg(1u);
    libospf_if_id_t if_id = 0;
    libospf_lsa_t type5;
    libospf_lsa_t type7;
    uint8_t type5_body[16];
    uint8_t type7_body[16];
    uint8_t db_desc[256];
    size_t db_desc_len = 0;
    libospf_rx_meta_t meta = make_meta();
    libospf_outgoing_t out;
    libospf_packet_t packet;
    size_t consumed = 0;

    make_external_lsa(&type5, LIBOSPF_LSA_AS_EXTERNAL, 0xcb007c00u,
                      0x02020202u, 0xffffff00u, 20u, 0, type5_body,
                      sizeof(type5_body));
    make_external_lsa(&type7, LIBOSPF_LSA_NSSA, 0xcb007d00u, 0x02020202u,
                      0xffffff00u, 20u, 0, type7_body, sizeof(type7_body));
    finish_lsa_checksum(&type5);
    finish_lsa_checksum(&type7);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &engine, if_id, 0x02020202u,
                           LIBOSPF_NEIGHBOR_EXCHANGE));
    drain_events(&engine);

    set_neighbor_exchange_master(&engine, if_id, 0x02020202u, 0x12345678u);
    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len, 1u,
                                  0x02020202u, 0x02u, 0x12345678u, &type5);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_engine_pop_outgoing(&engine, &out));

    set_neighbor_exchange_master(&engine, if_id, 0x02020202u, 0x12345679u);
    build_db_desc_with_lsa_header(db_desc, sizeof(db_desc), &db_desc_len, 1u,
                                  0x02020202u, 0x02u, 0x12345679u, &type7);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(&engine, if_id, &meta,
                                                   db_desc, db_desc_len));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_LS_REQ, packet.type);
    TEST_ASSERT_EQ_SIZE(1u, packet.body.ls_req.request_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_NSSA, packet.body.ls_req.requests[0].type);
    TEST_ASSERT_EQ_INT(type7.id, packet.body.ls_req.requests[0].id);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_pop_outgoing(&engine, &out));
    libospf_packet_init(&packet);
    consumed = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                            out.data, out.len, &consumed));
    TEST_ASSERT_EQ_INT(LIBOSPF_PACKET_DB_DESC, packet.type);
    libospf_packet_destroy(&packet);
    libospf_outgoing_destroy(&out);

    libospf_engine_destroy(&engine);
}

static void test_spf_v2_nssa_type7_adds_nssa_external_route(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t asbr_lsa;
    libospf_lsa_t nssa_lsa;
    uint8_t root_body[16];
    uint8_t asbr_body[16];
    uint8_t nssa_body[16];
    const libospf_lsa_t *items[3];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_spf_cfg.router_id, 0x02020202u,
                        0x0a000001u, 7u, root_body, sizeof(root_body));
    make_router_lsa_p2p(&asbr_lsa, 0x02020202u, valid_spf_cfg.router_id,
                        0x0a000002u, 7u, asbr_body, sizeof(asbr_body));
    make_external_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007300u,
                      0x02020202u, 0xffffff00u, 20u, 0, nssa_body,
                      sizeof(nssa_body));
    items[0] = &root_lsa;
    items[1] = &asbr_lsa;
    items[2] = &nssa_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 3u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007300u, &route));
    TEST_ASSERT_EQ_INT(27, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL, route.path_type);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_nssa_type7_requires_area_reachable_asbr(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t abr_lsa;
    libospf_lsa_t asbr_summary_lsa;
    libospf_lsa_t nssa_lsa;
    uint8_t root_body[16];
    uint8_t abr_body[16];
    uint8_t asbr_summary_body[8];
    uint8_t nssa_body[16];
    const libospf_lsa_t *items[4];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_spf_cfg.router_id, 0x03030303u,
                        0x0a000001u, 7u, root_body, sizeof(root_body));
    make_router_lsa_p2p(&abr_lsa, 0x03030303u, valid_spf_cfg.router_id,
                        0x0a000003u, 7u, abr_body, sizeof(abr_body));
    make_asbr_summary_lsa(&asbr_summary_lsa, 0x02020202u, 0x03030303u, 9u,
                          asbr_summary_body, sizeof(asbr_summary_body));
    make_external_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007900u,
                      0x02020202u, 0xffffff00u, 20u, 0, nssa_body,
                      sizeof(nssa_body));
    items[0] = &root_lsa;
    items[1] = &abr_lsa;
    items[2] = &asbr_summary_lsa;
    items[3] = &nssa_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 4u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       pop_route_for_prefix(&spf, 0xcb007900u, &route));

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_spf_v2_nssa_type7_type1_beats_type2(void)
{
    libospf_spf_context_t spf = {0};
    libospf_lsa_t root_lsa;
    libospf_lsa_t e1_asbr_lsa;
    libospf_lsa_t e2_asbr_lsa;
    libospf_lsa_t e1_nssa_lsa;
    libospf_lsa_t e2_nssa_lsa;
    uint8_t root_body[28];
    uint8_t e1_asbr_body[16];
    uint8_t e2_asbr_body[16];
    uint8_t e1_nssa_body[16];
    uint8_t e2_nssa_body[16];
    const libospf_lsa_t *items[5];
    libospf_route_t route = {0};

    make_router_lsa_p2p(&root_lsa, valid_spf_cfg.router_id, 0x02020202u,
                        0x0a000001u, 7u, root_body, sizeof(root_body));
    root_lsa.body_len = 28u;
    root_lsa.length = 48u;
    put_u16(root_body + 2, 2u);
    put_u32(root_body + 16, 0x03030303u);
    put_u32(root_body + 20, 0x0a000003u);
    root_body[24] = 1u;
    put_u16(root_body + 26, 7u);
    make_router_lsa_p2p(&e1_asbr_lsa, 0x02020202u,
                        valid_spf_cfg.router_id, 0x0a000002u, 7u,
                        e1_asbr_body, sizeof(e1_asbr_body));
    make_router_lsa_p2p(&e2_asbr_lsa, 0x03030303u,
                        valid_spf_cfg.router_id, 0x0a000004u, 7u,
                        e2_asbr_body, sizeof(e2_asbr_body));
    make_external_lsa(&e1_nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007600u,
                      0x02020202u, 0xffffff00u, 100u, 0, e1_nssa_body,
                      sizeof(e1_nssa_body));
    make_external_lsa(&e2_nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007600u,
                      0x03030303u, 0xffffff00u, 20u, 1, e2_nssa_body,
                      sizeof(e2_nssa_body));
    items[0] = &root_lsa;
    items[1] = &e1_asbr_lsa;
    items[2] = &e2_asbr_lsa;
    items[3] = &e1_nssa_lsa;
    items[4] = &e2_nssa_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, run_snapshot(items, 5u, &spf));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       pop_route_for_prefix(&spf, 0xcb007600u, &route));
    TEST_ASSERT_EQ_INT(107, route.metric);
    TEST_ASSERT_EQ_INT(LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL, route.path_type);
    TEST_ASSERT_EQ_INT(0x02020202u, route.adv_router);

    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
}

static void test_nssa_translation_elects_highest_router_id(void)
{
    const uint32_t candidates[] = {0x01010101u, 0x04040404u, 0x03030303u};
    libospf_lsa_t nssa_lsa;
    libospf_lsa_t translated;
    uint8_t nssa_body[16];
    int did_translate = 1;

    make_external_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007400u,
                      0x02020202u, 0xffffff00u, 30u, 1, nssa_body,
                      sizeof(nssa_body));
    libospf_lsa_init(&translated);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_translate_v2_nssa_lsa(0x01010101u, candidates,
                                          sizeof(candidates) /
                                              sizeof(candidates[0]),
                                          &nssa_lsa, &translated,
                                          &did_translate));
    TEST_ASSERT_EQ_INT(0, did_translate);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        ospf_origin_translate_v2_nssa_lsa(0x04040404u, candidates,
                                          sizeof(candidates) /
                                              sizeof(candidates[0]),
                                          &nssa_lsa, &translated,
                                          &did_translate));
    TEST_ASSERT_EQ_INT(1, did_translate);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL, translated.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL, translated.raw_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, translated.scope);
    TEST_ASSERT_EQ_INT(0xcb007400u, translated.id);
    TEST_ASSERT_EQ_INT(0x04040404u, translated.adv_router);
    TEST_ASSERT_EQ_SIZE(nssa_lsa.body_len, translated.body_len);
    TEST_ASSERT_EQ_INT(0, memcmp(nssa_lsa.body, translated.body,
                                 nssa_lsa.body_len));

    libospf_lsa_destroy(&translated);
}

static void test_nssa_translator_candidate_requires_highest_router_id(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t ifcfg = make_p2p_ifcfg(1u);
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_lsa_t higher_router;
    libospf_lsa_t nssa_lsa;
    uint8_t higher_router_body[16];
    uint8_t nssa_body[16];
    const libospf_lsa_t *translated;

    make_router_lsa_p2p(&higher_router, 0x04040404u, 0x01010101u, 0x0a000006u,
                        10u, higher_router_body, sizeof(higher_router_body));
    make_external_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007400u,
                      0x02020202u, 0xffffff00u, 30u, 1, nssa_body,
                      sizeof(nssa_body));
    finish_lsa_checksum(&higher_router);
    finish_lsa_checksum(&nssa_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    impl = (ospf_engine_impl_t *)engine.impl;
    area = ospf_area_find(impl, 1u);
    TEST_ASSERT(area != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(&area->lsdb, &higher_router));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(&area->lsdb, &nssa_lsa));

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_engine_set_nssa_translator_role(
            &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_CANDIDATE));
    translated = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                     LIBOSPF_LSA_AS_EXTERNAL, 0xcb007400u,
                                     0x01010101u);
    TEST_ASSERT(translated == NULL);

    nssa_lsa.body = NULL;
    nssa_lsa.body_len = 0;
    higher_router.body = NULL;
    higher_router.body_len = 0;
    libospf_engine_destroy(&engine);
}

static void test_nssa_translator_always_overrides_higher_router_id(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t ifcfg = make_p2p_ifcfg(1u);
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_lsa_t higher_router;
    libospf_lsa_t nssa_lsa;
    uint8_t higher_router_body[16];
    uint8_t nssa_body[16];
    const libospf_lsa_t *translated;

    make_router_lsa_p2p(&higher_router, 0x04040404u, 0x01010101u, 0x0a000006u,
                        10u, higher_router_body, sizeof(higher_router_body));
    make_external_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007500u,
                      0x02020202u, 0xffffff00u, 30u, 1, nssa_body,
                      sizeof(nssa_body));
    finish_lsa_checksum(&higher_router);
    finish_lsa_checksum(&nssa_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    impl = (ospf_engine_impl_t *)engine.impl;
    area = ospf_area_find(impl, 1u);
    TEST_ASSERT(area != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(&area->lsdb, &higher_router));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(&area->lsdb, &nssa_lsa));

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_engine_set_nssa_translator_role(
            &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS));
    translated = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                     LIBOSPF_LSA_AS_EXTERNAL, 0xcb007500u,
                                     0x01010101u);
    TEST_ASSERT(translated != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL, translated->type);
    TEST_ASSERT_EQ_INT(0x02u, translated->options);
    TEST_ASSERT_EQ_SIZE(nssa_lsa.body_len, translated->body_len);
    TEST_ASSERT_EQ_INT(0, memcmp(nssa_lsa.body, translated->body,
                                 nssa_lsa.body_len));

    nssa_lsa.body = NULL;
    nssa_lsa.body_len = 0;
    higher_router.body = NULL;
    higher_router.body_len = 0;
    libospf_engine_destroy(&engine);
}

static void test_nssa_active_translator_translates_later_type7(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t ifcfg = make_p2p_ifcfg(1u);
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    libospf_lsa_t nssa_lsa;
    uint8_t nssa_body[16];
    const libospf_lsa_t *translated;

    make_external_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007700u,
                      0x02020202u, 0xffffff00u, 30u, 1, nssa_body,
                      sizeof(nssa_body));
    finish_lsa_checksum(&nssa_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_engine_set_nssa_translator_role(
            &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_install_lsa(&engine, if_id,
                                                       &nssa_lsa));

    impl = (ospf_engine_impl_t *)engine.impl;
    translated = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                     LIBOSPF_LSA_AS_EXTERNAL, 0xcb007700u,
                                     0x01010101u);
    TEST_ASSERT(translated != NULL);
    TEST_ASSERT_EQ_INT(0x02u, translated->options);

    nssa_lsa.body = NULL;
    nssa_lsa.body_len = 0;
    libospf_engine_destroy(&engine);
}

static void test_nssa_candidate_flushes_when_higher_router_arrives(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t ifcfg = make_p2p_ifcfg(1u);
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_lsa_t nssa_lsa;
    libospf_lsa_t higher_router;
    uint8_t nssa_body[16];
    uint8_t higher_router_body[16];
    const libospf_lsa_t *translated;

    make_external_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007800u,
                      0x02020202u, 0xffffff00u, 30u, 1, nssa_body,
                      sizeof(nssa_body));
    make_router_lsa_p2p(&higher_router, 0x04040404u, 0x01010101u,
                        0x0a000006u, 10u, higher_router_body,
                        sizeof(higher_router_body));
    finish_lsa_checksum(&nssa_lsa);
    finish_lsa_checksum(&higher_router);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    impl = (ospf_engine_impl_t *)engine.impl;
    area = ospf_area_find(impl, 1u);
    TEST_ASSERT(area != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(&area->lsdb, &nssa_lsa));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_engine_set_nssa_translator_role(
            &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_CANDIDATE));

    translated = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                     LIBOSPF_LSA_AS_EXTERNAL, 0xcb007800u,
                                     0x01010101u);
    TEST_ASSERT(translated != NULL);
    TEST_ASSERT(translated->age != 3600u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_install_lsa(&engine, if_id,
                                                       &higher_router));
    translated = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                     LIBOSPF_LSA_AS_EXTERNAL, 0xcb007800u,
                                     0x01010101u);
    TEST_ASSERT(translated != NULL);
    TEST_ASSERT_EQ_INT(3600u, translated->age);

    nssa_lsa.body = NULL;
    nssa_lsa.body_len = 0;
    higher_router.body = NULL;
    higher_router.body_len = 0;
    libospf_engine_destroy(&engine);
}

static void test_nssa_candidate_ignores_maxage_higher_router_lsa(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t ifcfg = make_p2p_ifcfg(1u);
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_lsa_t nssa_lsa;
    libospf_lsa_t higher_router;
    uint8_t nssa_body[16];
    uint8_t higher_router_body[16];
    const libospf_lsa_t *translated;

    make_external_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007a00u,
                      0x02020202u, 0xffffff00u, 30u, 1, nssa_body,
                      sizeof(nssa_body));
    make_router_lsa_p2p(&higher_router, 0x04040404u, 0x01010101u,
                        0x0a000006u, 10u, higher_router_body,
                        sizeof(higher_router_body));
    higher_router.age = 3600u;
    finish_lsa_checksum(&nssa_lsa);
    finish_lsa_checksum(&higher_router);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    impl = (ospf_engine_impl_t *)engine.impl;
    area = ospf_area_find(impl, 1u);
    TEST_ASSERT(area != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(&area->lsdb, &higher_router));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(&area->lsdb, &nssa_lsa));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_engine_set_nssa_translator_role(
            &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_CANDIDATE));

    translated = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                     LIBOSPF_LSA_AS_EXTERNAL, 0xcb007a00u,
                                     0x01010101u);
    TEST_ASSERT(translated != NULL);
    TEST_ASSERT(translated->age != 3600u);

    nssa_lsa.body = NULL;
    nssa_lsa.body_len = 0;
    higher_router.body = NULL;
    higher_router.body_len = 0;
    libospf_engine_destroy(&engine);
}

static void test_nssa_translator_disable_flushes_translated_type5(void)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t engine_cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x01010101u,
    };
    libospf_interface_config_t ifcfg = make_p2p_ifcfg(1u);
    libospf_if_id_t if_id = 0;
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_lsa_t nssa_lsa;
    uint8_t nssa_body[16];
    const libospf_lsa_t *translated;

    make_external_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007600u,
                      0x02020202u, 0xffffff00u, 30u, 1, nssa_body,
                      sizeof(nssa_body));
    finish_lsa_checksum(&nssa_lsa);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_engine_init(&engine, &engine_cfg));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&engine, 1u,
                                               LIBOSPF_AREA_NSSA));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&engine, &ifcfg, &if_id));
    impl = (ospf_engine_impl_t *)engine.impl;
    area = ospf_area_find(impl, 1u);
    TEST_ASSERT(area != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_install(&area->lsdb, &nssa_lsa));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_engine_set_nssa_translator_role(
            &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_engine_set_nssa_translator_role(
            &engine, 1u, LIBOSPF_NSSA_TRANSLATOR_DISABLED));

    translated = libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                     LIBOSPF_LSA_AS_EXTERNAL, 0xcb007600u,
                                     0x01010101u);
    TEST_ASSERT(translated != NULL);
    TEST_ASSERT_EQ_INT(3600u, translated->age);

    nssa_lsa.body = NULL;
    nssa_lsa.body_len = 0;
    libospf_engine_destroy(&engine);
}

static void test_nssa_translation_rejects_short_type7_body(void)
{
    const uint32_t candidates[] = {0x04040404u};
    libospf_lsa_t nssa_lsa;
    libospf_lsa_t translated;
    uint8_t nssa_body[16];
    int did_translate = 1;

    make_external_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007700u,
                      0x02020202u, 0xffffff00u, 30u, 1, nssa_body,
                      sizeof(nssa_body));
    nssa_lsa.body_len = 12u;
    nssa_lsa.length = 32u;
    libospf_lsa_init(&translated);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_BAD_LEN,
        ospf_origin_translate_v2_nssa_lsa(0x04040404u, candidates,
                                          sizeof(candidates) /
                                              sizeof(candidates[0]),
                                          &nssa_lsa, &translated,
                                          &did_translate));
    TEST_ASSERT_EQ_INT(0, did_translate);

    libospf_lsa_destroy(&translated);
}

static void test_nssa_translation_rejects_partial_tos_type7_body(void)
{
    const uint32_t candidates[] = {0x04040404u};
    libospf_lsa_t nssa_lsa;
    libospf_lsa_t translated;
    uint8_t nssa_body[20];
    int did_translate = 1;

    make_external_lsa(&nssa_lsa, LIBOSPF_LSA_NSSA, 0xcb007800u,
                      0x02020202u, 0xffffff00u, 30u, 1, nssa_body,
                      sizeof(nssa_body));
    nssa_lsa.body_len = sizeof(nssa_body);
    nssa_lsa.length = 40u;
    libospf_lsa_init(&translated);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_BAD_LEN,
        ospf_origin_translate_v2_nssa_lsa(0x04040404u, candidates,
                                          sizeof(candidates) /
                                              sizeof(candidates[0]),
                                          &nssa_lsa, &translated,
                                          &did_translate));
    TEST_ASSERT_EQ_INT(0, did_translate);

    libospf_lsa_destroy(&translated);
}

int main(void)
{
    const test_case_t tests[] = {
        {"nssa area policy blocks type5 but allows type7",
         test_nssa_area_policy_blocks_type5_but_allows_type7},
        {"nssa ls update ignores type5 on interface area",
         test_nssa_ls_update_ignores_type5_on_interface_area},
        {"nssa ls request does not send forbidden type5",
         test_nssa_ls_request_does_not_send_forbidden_type5},
        {"nssa db desc does not request forbidden type5",
         test_nssa_db_desc_does_not_request_forbidden_type5},
        {"spf v2 nssa type7 adds nssa external route",
         test_spf_v2_nssa_type7_adds_nssa_external_route},
        {"spf v2 nssa type7 requires area reachable asbr",
         test_spf_v2_nssa_type7_requires_area_reachable_asbr},
        {"spf v2 nssa type7 type1 beats type2",
         test_spf_v2_nssa_type7_type1_beats_type2},
        {"nssa translation elects highest router id",
         test_nssa_translation_elects_highest_router_id},
        {"nssa translator candidate requires highest router id",
         test_nssa_translator_candidate_requires_highest_router_id},
        {"nssa translator always overrides higher router id",
         test_nssa_translator_always_overrides_higher_router_id},
        {"nssa active translator translates later type7",
         test_nssa_active_translator_translates_later_type7},
        {"nssa candidate flushes when higher router arrives",
         test_nssa_candidate_flushes_when_higher_router_arrives},
        {"nssa candidate ignores MaxAge higher router LSA",
         test_nssa_candidate_ignores_maxage_higher_router_lsa},
        {"nssa translator disable flushes translated type5",
         test_nssa_translator_disable_flushes_translated_type5},
        {"nssa translation rejects short type7 body",
         test_nssa_translation_rejects_short_type7_body},
        {"nssa translation rejects partial tos type7 body",
         test_nssa_translation_rejects_partial_tos_type7_body},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
