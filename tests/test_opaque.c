#include <libospf/area.h>
#include <libospf/engine.h>
#include <libospf/opaque.h>
#include <libospf/packet.h>

#include "test_main.h"

#include <string.h>

typedef struct callback_ctx {
    int originate_count;
    int refresh_count;
    int flush_count;
    libospf_lsa_scope_t last_scope;
    libospf_lsa_type_t last_type;
    uint32_t last_id;
} callback_ctx_t;

typedef struct opaque_flood_fixture {
    libospf_engine_t engine;
    libospf_if_id_t rx_if;
    libospf_if_id_t same_area_if;
    libospf_if_id_t other_area_if;
} opaque_flood_fixture_t;

static libospf_interface_config_t make_v2_p2p_ifcfg(uint32_t area_id,
                                                    uint32_t ipv4_addr)
{
    libospf_interface_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version = LIBOSPF_VERSION_2;
    cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    cfg.area_id = area_id;
    cfg.ipv4_addr = ipv4_addr;
    cfg.ipv4_mask = 0xffffffffu;
    cfg.mtu = 1500;
    cfg.hello_interval_ms = 10000;
    cfg.dead_interval_ms = 40000;
    cfg.rxmt_interval_ms = 5000;

    return cfg;
}

static void make_v2_meta(libospf_rx_meta_t *meta, uint32_t src, uint32_t dst)
{
    memset(meta, 0, sizeof(*meta));
    meta->src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta->src.bytes.ipv4[0] = (uint8_t)(src >> 24);
    meta->src.bytes.ipv4[1] = (uint8_t)(src >> 16);
    meta->src.bytes.ipv4[2] = (uint8_t)(src >> 8);
    meta->src.bytes.ipv4[3] = (uint8_t)src;
    meta->dst.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta->dst.bytes.ipv4[0] = (uint8_t)(dst >> 24);
    meta->dst.bytes.ipv4[1] = (uint8_t)(dst >> 16);
    meta->dst.bytes.ipv4[2] = (uint8_t)(dst >> 8);
    meta->dst.bytes.ipv4[3] = (uint8_t)dst;
    meta->ttl = 1;
}

static void drain_engine_events(libospf_engine_t *engine)
{
    libospf_event_t event;

    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK)
        libospf_event_destroy(&event);
}

static void init_opaque_flood_fixture(opaque_flood_fixture_t *fixture)
{
    libospf_engine_config_t engine_cfg = {
        .version_mode = LIBOSPF_ENGINE_VERSION_2,
        .router_id = 0x02020202u,
    };
    libospf_interface_config_t ifcfg;

    memset(fixture, 0, sizeof(*fixture));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_init(&fixture->engine, &engine_cfg));

    ifcfg = make_v2_p2p_ifcfg(0, 0x0a000001u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&fixture->engine, &ifcfg,
                                                   &fixture->rx_if));
    ifcfg = make_v2_p2p_ifcfg(0, 0x0a000002u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&fixture->engine, &ifcfg,
                                                   &fixture->same_area_if));
    ifcfg = make_v2_p2p_ifcfg(1, 0x0a000003u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&fixture->engine, &ifcfg,
                                                   &fixture->other_area_if));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &fixture->engine, fixture->rx_if, 0x01010101u,
                           LIBOSPF_NEIGHBOR_FULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &fixture->engine, fixture->same_area_if,
                           0x03030303u, LIBOSPF_NEIGHBOR_FULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &fixture->engine, fixture->other_area_if,
                           0x04040404u, LIBOSPF_NEIGHBOR_FULL));

    drain_engine_events(&fixture->engine);
}

static void build_opaque_lsa(libospf_lsa_t *lsa, libospf_lsa_scope_t scope,
                             uint32_t sequence)
{
    uint16_t checksum = 0;
    libospf_lsa_type_t lsa_type;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_lsa_type_for_scope(scope, &lsa_type));
    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = lsa_type;
    lsa->raw_type = lsa_type;
    lsa->scope = scope;
    lsa->age = 1;
    lsa->options = 0x02u;
    lsa->id = LIBOSPF_OPAQUE_LSA_ID(7, 0x010203u);
    lsa->adv_router = 0x01010101u;
    lsa->sequence = sequence;
    lsa->length = 20;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void build_opaque_ls_update(uint8_t *buf, size_t buf_len,
                                   size_t *written,
                                   const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    uint8_t raw_body[4u + 20u];
    size_t lsa_len = 0;

    memset(raw_body, 0, sizeof(raw_body));
    raw_body[3] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(lsa, raw_body + 4,
                                         sizeof(raw_body) - 4u, &lsa_len));
    TEST_ASSERT_EQ_SIZE(20, lsa_len);

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void build_external_lsa(libospf_lsa_t *lsa, uint8_t *body,
                               size_t body_len)
{
    uint16_t checksum = 0;

    TEST_ASSERT(body_len >= 16u);
    libospf_lsa_init(lsa);
    memset(body, 0, body_len);
    body[0] = 0xffu;
    body[1] = 0xffu;
    body[2] = 0xffu;
    body[4] = 0x80u;
    body[7] = 20u;

    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa->raw_type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa->scope = LIBOSPF_LSA_SCOPE_AS;
    lsa->age = 1;
    lsa->id = 0xcb007100u;
    lsa->adv_router = 0x01010101u;
    lsa->sequence = 0x80000001u;
    lsa->length = 36;
    lsa->body = body;
    lsa->body_len = 16u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsa_checksum(lsa, &checksum));
    lsa->checksum = checksum;
}

static void build_external_ls_update(uint8_t *buf, size_t buf_len,
                                     size_t *written,
                                     const libospf_lsa_t *lsa)
{
    libospf_packet_t pkt;
    uint8_t raw_body[4u + 36u];
    size_t lsa_len = 0;

    memset(raw_body, 0, sizeof(raw_body));
    raw_body[3] = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsa_write(lsa, raw_body + 4,
                                         sizeof(raw_body) - 4u, &lsa_len));
    TEST_ASSERT_EQ_SIZE(36, lsa_len);

    libospf_packet_init(&pkt);
    pkt.version = LIBOSPF_VERSION_2;
    pkt.type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    pkt.header.router_id = 0x01010101u;
    pkt.header.area_id = 0;
    pkt.raw_body = raw_body;
    pkt.raw_body_len = sizeof(raw_body);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_packet_write(&pkt, buf, buf_len, written));

    pkt.raw_body = NULL;
    pkt.raw_body_len = 0;
    libospf_packet_destroy(&pkt);
}

static void drain_opaque_floods(libospf_engine_t *engine,
                                libospf_if_id_t *flood_if_ids,
                                size_t *flood_count)
{
    libospf_outgoing_t out;

    *flood_count = 0;
    while (libospf_engine_pop_outgoing(engine, &out) == LIBOSPF_OK) {
        libospf_packet_t packet;
        size_t consumed = 0;

        libospf_packet_init(&packet);
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_packet_parse(&packet, LIBOSPF_VERSION_2,
                                                out.data, out.len,
                                                &consumed));
        TEST_ASSERT_EQ_SIZE(out.len, consumed);
        if (packet.type == LIBOSPF_PACKET_LS_UPDATE) {
            TEST_ASSERT(*flood_count < 4);
            flood_if_ids[*flood_count] = out.if_id;
            (*flood_count)++;
            TEST_ASSERT_EQ_SIZE(1, packet.body.ls_update.lsa_count);
        }
        libospf_packet_destroy(&packet);
        libospf_outgoing_destroy(&out);
    }
}

static void feed_opaque_lsa_and_collect_floods(opaque_flood_fixture_t *fixture,
                                               libospf_lsa_scope_t scope,
                                               libospf_if_id_t *flood_if_ids,
                                               size_t *flood_count)
{
    libospf_lsa_t lsa;
    libospf_rx_meta_t meta;
    uint8_t update[LIBOSPF_MAX_PACKET_LEN];
    size_t update_len = 0;

    build_opaque_lsa(&lsa, scope, 0x80000001u);
    build_opaque_ls_update(update, sizeof(update), &update_len, &lsa);
    make_v2_meta(&meta, 0x0a0000feu, 0xe0000005u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &fixture->engine, fixture->rx_if, &meta, update,
                           update_len));
    drain_opaque_floods(&fixture->engine, flood_if_ids, flood_count);

    libospf_lsa_destroy(&lsa);
}

static void feed_external_lsa_and_collect_floods(
    opaque_flood_fixture_t *fixture, libospf_if_id_t *flood_if_ids,
    size_t *flood_count)
{
    libospf_lsa_t lsa;
    libospf_rx_meta_t meta;
    uint8_t body[16];
    uint8_t update[LIBOSPF_MAX_PACKET_LEN];
    size_t update_len = 0;

    build_external_lsa(&lsa, body, sizeof(body));
    build_external_ls_update(update, sizeof(update), &update_len, &lsa);
    make_v2_meta(&meta, 0x0a0000feu, 0xe0000005u);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_feed_datagram(
                           &fixture->engine, fixture->rx_if, &meta, update,
                           update_len));
    drain_opaque_floods(&fixture->engine, flood_if_ids, flood_count);

    lsa.body = NULL;
    lsa.body_len = 0;
    libospf_lsa_destroy(&lsa);
}

static libospf_err_t originate_cb(void *arg, libospf_lsa_t *lsa)
{
    callback_ctx_t *ctx = arg;

    ctx->originate_count++;
    ctx->last_scope = lsa->scope;
    ctx->last_type = lsa->type;
    lsa->id = LIBOSPF_OPAQUE_LSA_ID(7, 0x010203u);
    ctx->last_id = lsa->id;
    return LIBOSPF_OK;
}

static libospf_err_t refresh_cb(void *arg, libospf_lsa_t *lsa)
{
    callback_ctx_t *ctx = arg;

    ctx->refresh_count++;
    ctx->last_scope = lsa->scope;
    ctx->last_type = lsa->type;
    ctx->last_id = lsa->id;
    return LIBOSPF_OK;
}

static libospf_err_t flush_cb(void *arg, libospf_lsa_t *lsa)
{
    callback_ctx_t *ctx = arg;

    ctx->flush_count++;
    ctx->last_scope = lsa->scope;
    ctx->last_type = lsa->type;
    ctx->last_id = lsa->id;
    return LIBOSPF_OK;
}

static void make_sentinel_lsa(libospf_lsa_t *lsa)
{
    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AS;
    lsa->age = 123;
    lsa->options = 0x5au;
    lsa->id = 0x01020304u;
    lsa->adv_router = 0x05060708u;
    lsa->sequence = 0x80000042u;
    lsa->checksum = 0x9abcu;
    lsa->length = 24;
    lsa->body = NULL;
    lsa->body_len = 0;
    lsa->raw_type = 0x2001u;
}

#define TEST_ASSERT_LSA_UNCHANGED(expected, actual)                            \
    TEST_ASSERT_MEM_EQ((expected), (actual), sizeof(*(expected)))

static void test_register_and_lookup_by_scope_and_type(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration;
    const libospf_opaque_registration_t *found;
    callback_ctx_t ctx = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));

    registration.scope = LIBOSPF_LSA_SCOPE_AREA;
    registration.opaque_type = 7;
    registration.callbacks.originate = originate_cb;
    registration.callbacks.refresh = refresh_cb;
    registration.callbacks.flush = flush_cb;
    registration.callbacks.ctx = &ctx;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));

    found = libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_AREA, 7);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, found->scope);
    TEST_ASSERT_EQ_INT(7, found->opaque_type);
    TEST_ASSERT(found->callbacks.originate == originate_cb);
    TEST_ASSERT(found->callbacks.ctx == &ctx);
    TEST_ASSERT(libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_LINK, 7) ==
                NULL);
    TEST_ASSERT(libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_AREA, 8) ==
                NULL);

    libospf_opaque_registry_destroy(&registry);
}

static void test_duplicate_registration_is_rejected(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    registration.scope = LIBOSPF_LSA_SCOPE_LINK;
    registration.opaque_type = 1;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_EXISTS,
                       libospf_opaque_register(&registry, &registration));

    libospf_opaque_registry_destroy(&registry);
}

static void test_invalid_scope_and_type_are_rejected(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));

    registration.scope = (libospf_lsa_scope_t)99;
    registration.opaque_type = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_register(&registry, &registration));

    registration.scope = LIBOSPF_LSA_SCOPE_AS;
    registration.opaque_type = 0;
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_register(&registry, &registration));

    registration.opaque_type = 255;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_register(NULL, &registration));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_register(&registry, NULL));
    TEST_ASSERT(libospf_opaque_lookup(NULL, LIBOSPF_LSA_SCOPE_AS, 255) == NULL);
    TEST_ASSERT(libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_AS, 0) ==
                NULL);

    libospf_opaque_registry_destroy(&registry);
}

static void test_callbacks_are_invoked_for_registered_type(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};
    callback_ctx_t ctx = {0};
    libospf_lsa_t lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    registration.scope = LIBOSPF_LSA_SCOPE_AS;
    registration.opaque_type = 7;
    registration.callbacks.originate = originate_cb;
    registration.callbacks.refresh = refresh_cb;
    registration.callbacks.flush = flush_cb;
    registration.callbacks.ctx = &ctx;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_originate(&registry, LIBOSPF_LSA_SCOPE_AS, 7, &lsa));
    TEST_ASSERT_EQ_INT(1, ctx.originate_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, ctx.last_scope);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AS, ctx.last_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AS, lsa.raw_type);
    TEST_ASSERT_EQ_INT(LIBOSPF_OPAQUE_LSA_ID(7, 0x010203u), lsa.id);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_refresh(&registry, LIBOSPF_LSA_SCOPE_AS, 7, &lsa));
    TEST_ASSERT_EQ_INT(1, ctx.refresh_count);
    TEST_ASSERT_EQ_INT(LIBOSPF_OPAQUE_LSA_ID(7, 0x010203u), ctx.last_id);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_flush(&registry, LIBOSPF_LSA_SCOPE_AS, 7, &lsa));
    TEST_ASSERT_EQ_INT(1, ctx.flush_count);

    libospf_lsa_destroy(&lsa);
    libospf_opaque_registry_destroy(&registry);
}

static void test_callback_invocation_rejects_missing_callbacks(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};
    libospf_lsa_t lsa;
    libospf_lsa_t expected;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    registration.scope = LIBOSPF_LSA_SCOPE_AREA;
    registration.opaque_type = 4;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));

    make_sentinel_lsa(&lsa);
    expected = lsa;
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_UNSUPPORTED,
        libospf_opaque_originate(&registry, LIBOSPF_LSA_SCOPE_AREA, 4, &lsa));
    TEST_ASSERT_LSA_UNCHANGED(&expected, &lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_UNSUPPORTED,
        libospf_opaque_refresh(&registry, LIBOSPF_LSA_SCOPE_AREA, 4, &lsa));
    TEST_ASSERT_LSA_UNCHANGED(&expected, &lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_UNSUPPORTED,
        libospf_opaque_flush(&registry, LIBOSPF_LSA_SCOPE_AREA, 4, &lsa));
    TEST_ASSERT_LSA_UNCHANGED(&expected, &lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_NOT_FOUND,
        libospf_opaque_refresh(&registry, LIBOSPF_LSA_SCOPE_AREA, 5, &lsa));
    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        libospf_opaque_flush(&registry, LIBOSPF_LSA_SCOPE_AREA, 0, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_flush(&registry, LIBOSPF_LSA_SCOPE_AREA,
                                            4, NULL));

    libospf_lsa_destroy(&lsa);
    libospf_opaque_registry_destroy(&registry);
}

static void test_opaque_lsa_scope_mapping_for_flooding(void)
{
    libospf_lsa_type_t lsa_type;
    libospf_lsa_scope_t scope;

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_lsa_type_for_scope(LIBOSPF_LSA_SCOPE_LINK, &lsa_type));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_LINK, lsa_type);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_scope_for_lsa_type(LIBOSPF_LSA_OPAQUE_LINK, &scope));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_LINK, scope);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_lsa_type_for_scope(LIBOSPF_LSA_SCOPE_AREA, &lsa_type));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AREA, lsa_type);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_scope_for_lsa_type(LIBOSPF_LSA_OPAQUE_AREA, &scope));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, scope);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_lsa_type_for_scope(LIBOSPF_LSA_SCOPE_AS, &lsa_type));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AS, lsa_type);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_scope_for_lsa_type(LIBOSPF_LSA_OPAQUE_AS, &scope));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, scope);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_ERR_INVALID,
        libospf_opaque_lsa_type_for_scope((libospf_lsa_scope_t)99,
                                          &lsa_type));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_lsa_type_for_scope(
                           LIBOSPF_LSA_SCOPE_AREA, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_scope_for_lsa_type(LIBOSPF_LSA_ROUTER,
                                                        NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_BAD_TYPE,
                       libospf_opaque_scope_for_lsa_type(LIBOSPF_LSA_ROUTER,
                                                        &scope));
}

static void test_registry_null_lifecycle_and_uninitialized_reject_operations(void)
{
    libospf_opaque_registry_t registry = {0};
    libospf_opaque_registration_t registration = {0};
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);
    registration.scope = LIBOSPF_LSA_SCOPE_AREA;
    registration.opaque_type = 7;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_registry_init(NULL));
    libospf_opaque_registry_destroy(NULL);
    libospf_opaque_registry_destroy(&registry);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_register(&registry, &registration));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_unregister(&registry,
                                                 LIBOSPF_LSA_SCOPE_AREA, 7));
    TEST_ASSERT(libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_AREA, 7) ==
                NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_originate(&registry,
                                                LIBOSPF_LSA_SCOPE_AREA, 7,
                                                &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_refresh(&registry,
                                              LIBOSPF_LSA_SCOPE_AREA, 7, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_flush(&registry,
                                            LIBOSPF_LSA_SCOPE_AREA, 7, &lsa));

    libospf_lsa_destroy(&lsa);
}

static void test_unregister_rejects_invalid_and_missing_entries(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    registration.scope = LIBOSPF_LSA_SCOPE_LINK;
    registration.opaque_type = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_unregister(NULL, LIBOSPF_LSA_SCOPE_LINK,
                                                 1));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_unregister(&registry,
                                                 (libospf_lsa_scope_t)99, 1));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_opaque_unregister(&registry,
                                                 LIBOSPF_LSA_SCOPE_LINK, 0));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_opaque_unregister(&registry,
                                                 LIBOSPF_LSA_SCOPE_AREA, 1));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_unregister(&registry,
                                                 LIBOSPF_LSA_SCOPE_LINK, 1));
    TEST_ASSERT(libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_LINK, 1) ==
                NULL);

    libospf_opaque_registry_destroy(&registry);
}

static void test_unregister_middle_entry_preserves_other_registrations(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};
    const libospf_opaque_registration_t *found;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    registration.scope = LIBOSPF_LSA_SCOPE_AREA;
    for (uint8_t opaque_type = 1; opaque_type <= 3; opaque_type++) {
        registration.opaque_type = opaque_type;
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_opaque_register(&registry, &registration));
    }

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_unregister(&registry,
                                                 LIBOSPF_LSA_SCOPE_AREA, 2));
    TEST_ASSERT(libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_AREA, 2) ==
                NULL);
    found = libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_AREA, 1);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(1, found->opaque_type);
    found = libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_AREA, 3);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(3, found->opaque_type);

    libospf_opaque_registry_destroy(&registry);
}

static void test_registry_handles_multiple_registrations(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};
    const libospf_opaque_registration_t *found;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    registration.scope = LIBOSPF_LSA_SCOPE_AS;
    for (uint8_t opaque_type = 1; opaque_type <= 5; opaque_type++) {
        registration.opaque_type = opaque_type;
        TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                           libospf_opaque_register(&registry, &registration));
    }

    found = libospf_opaque_lookup(&registry, LIBOSPF_LSA_SCOPE_AS, 5);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, found->scope);
    TEST_ASSERT_EQ_INT(5, found->opaque_type);

    libospf_opaque_registry_destroy(&registry);
}

static void test_callbacks_prepare_lsa_fields_for_each_scope(void)
{
    libospf_opaque_registry_t registry;
    libospf_opaque_registration_t registration = {0};
    callback_ctx_t ctx = {0};
    libospf_lsa_t lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_opaque_registry_init(&registry));
    registration.callbacks.originate = originate_cb;
    registration.callbacks.ctx = &ctx;

    registration.scope = LIBOSPF_LSA_SCOPE_LINK;
    registration.opaque_type = 1;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));
    registration.scope = LIBOSPF_LSA_SCOPE_AREA;
    registration.opaque_type = 2;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));
    registration.scope = LIBOSPF_LSA_SCOPE_AS;
    registration.opaque_type = 3;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_opaque_register(&registry, &registration));

    libospf_lsa_init(&lsa);
    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_originate(&registry, LIBOSPF_LSA_SCOPE_LINK, 1, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_2, lsa.version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_LINK, lsa.scope);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_LINK, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_LINK, lsa.raw_type);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_originate(&registry, LIBOSPF_LSA_SCOPE_AREA, 2, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AREA, lsa.scope);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AREA, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AREA, lsa.raw_type);

    TEST_ASSERT_EQ_INT(
        LIBOSPF_OK,
        libospf_opaque_originate(&registry, LIBOSPF_LSA_SCOPE_AS, 3, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, lsa.scope);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AS, lsa.type);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_OPAQUE_AS, lsa.raw_type);
    TEST_ASSERT_EQ_INT(3, ctx.originate_count);

    libospf_lsa_destroy(&lsa);
    libospf_opaque_registry_destroy(&registry);
}

static void test_opaque_link_scope_is_not_flooded_to_other_interfaces(void)
{
    opaque_flood_fixture_t fixture;
    libospf_if_id_t flood_if_ids[4];
    size_t flood_count = 0;

    init_opaque_flood_fixture(&fixture);
    feed_opaque_lsa_and_collect_floods(&fixture, LIBOSPF_LSA_SCOPE_LINK,
                                       flood_if_ids, &flood_count);

    TEST_ASSERT_EQ_SIZE(0, flood_count);

    libospf_engine_destroy(&fixture.engine);
}

static void test_opaque_area_scope_floods_only_same_area_interfaces(void)
{
    opaque_flood_fixture_t fixture;
    libospf_if_id_t flood_if_ids[4];
    size_t flood_count = 0;

    init_opaque_flood_fixture(&fixture);
    feed_opaque_lsa_and_collect_floods(&fixture, LIBOSPF_LSA_SCOPE_AREA,
                                       flood_if_ids, &flood_count);

    TEST_ASSERT_EQ_SIZE(1, flood_count);
    TEST_ASSERT_EQ_INT(fixture.same_area_if, flood_if_ids[0]);

    libospf_engine_destroy(&fixture.engine);
}

static void test_opaque_as_scope_floods_same_and_other_area_interfaces(void)
{
    opaque_flood_fixture_t fixture;
    libospf_if_id_t flood_if_ids[4];
    size_t flood_count = 0;
    int saw_same_area = 0;
    int saw_other_area = 0;

    init_opaque_flood_fixture(&fixture);
    feed_opaque_lsa_and_collect_floods(&fixture, LIBOSPF_LSA_SCOPE_AS,
                                       flood_if_ids, &flood_count);

    for (size_t i = 0; i < flood_count; i++) {
        if (flood_if_ids[i] == fixture.same_area_if)
            saw_same_area = 1;
        if (flood_if_ids[i] == fixture.other_area_if)
            saw_other_area = 1;
    }
    TEST_ASSERT_EQ_SIZE(2, flood_count);
    TEST_ASSERT_EQ_INT(1, saw_same_area);
    TEST_ASSERT_EQ_INT(1, saw_other_area);

    libospf_engine_destroy(&fixture.engine);
}

static void test_as_external_flood_skips_nssa_target_area(void)
{
    opaque_flood_fixture_t fixture;
    libospf_interface_config_t ifcfg;
    libospf_if_id_t nssa_if = 0;
    libospf_if_id_t flood_if_ids[4];
    size_t flood_count = 0;
    int saw_same_area = 0;
    int saw_other_area = 0;
    int saw_nssa = 0;

    init_opaque_flood_fixture(&fixture);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_area(&fixture.engine, 2u,
                                               LIBOSPF_AREA_NSSA));
    ifcfg = make_v2_p2p_ifcfg(2u, 0x0a000004u);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_add_interface(&fixture.engine, &ifcfg,
                                                   &nssa_if));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_engine_test_neighbor_advance(
                           &fixture.engine, nssa_if, 0x05050505u,
                           LIBOSPF_NEIGHBOR_FULL));
    drain_engine_events(&fixture.engine);

    feed_external_lsa_and_collect_floods(&fixture, flood_if_ids, &flood_count);

    for (size_t i = 0; i < flood_count; i++) {
        if (flood_if_ids[i] == fixture.same_area_if)
            saw_same_area = 1;
        if (flood_if_ids[i] == fixture.other_area_if)
            saw_other_area = 1;
        if (flood_if_ids[i] == nssa_if)
            saw_nssa = 1;
    }
    TEST_ASSERT_EQ_SIZE(2, flood_count);
    TEST_ASSERT_EQ_INT(1, saw_same_area);
    TEST_ASSERT_EQ_INT(1, saw_other_area);
    TEST_ASSERT_EQ_INT(0, saw_nssa);

    libospf_engine_destroy(&fixture.engine);
}

int main(void)
{
    const test_case_t tests[] = {
        {"register and lookup by scope and type",
         test_register_and_lookup_by_scope_and_type},
        {"duplicate registration is rejected",
         test_duplicate_registration_is_rejected},
        {"invalid scope and type are rejected",
         test_invalid_scope_and_type_are_rejected},
        {"callbacks are invoked for registered type",
         test_callbacks_are_invoked_for_registered_type},
        {"callback invocation rejects missing callbacks",
         test_callback_invocation_rejects_missing_callbacks},
        {"opaque LSA scope mapping for flooding",
         test_opaque_lsa_scope_mapping_for_flooding},
        {"registry null lifecycle and uninitialized reject operations",
         test_registry_null_lifecycle_and_uninitialized_reject_operations},
        {"unregister rejects invalid and missing entries",
         test_unregister_rejects_invalid_and_missing_entries},
        {"unregister middle entry preserves other registrations",
         test_unregister_middle_entry_preserves_other_registrations},
        {"registry handles multiple registrations",
         test_registry_handles_multiple_registrations},
        {"callbacks prepare LSA fields for each scope",
         test_callbacks_prepare_lsa_fields_for_each_scope},
        {"opaque link scope is not flooded to other interfaces",
         test_opaque_link_scope_is_not_flooded_to_other_interfaces},
        {"opaque area scope floods only same area interfaces",
         test_opaque_area_scope_floods_only_same_area_interfaces},
        {"opaque AS scope floods same and other area interfaces",
         test_opaque_as_scope_floods_same_and_other_area_interfaces},
        {"AS external flood skips NSSA target area",
         test_as_external_flood_skips_nssa_target_area},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
