#include <libospf/libospf.h>

#include <stdio.h>
#include <string.h>

static const uint8_t hello[44] = {
    0x02, 0x01, 0x00, 0x2c, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00,
    0x00, 0xfa, 0x9c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0x0a, 0x02, 0x01, 0x00,
    0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static int expect_ok(const char *step, libospf_err_t rc)
{
    if (rc == LIBOSPF_OK) {
        printf("%s: ok\n", step);
        return 1;
    }

    printf("%s: %s\n", step, libospf_strerror(rc));
    return 0;
}

static libospf_interface_config_t p2p_interface(uint32_t area_id,
                                                uint32_t ipv4_addr)
{
    libospf_interface_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version = LIBOSPF_VERSION_2;
    cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    cfg.area_id = area_id;
    cfg.ipv4_addr = ipv4_addr;
    cfg.ipv4_mask = 0xffffff00u;
    cfg.mtu = 1500u;
    cfg.hello_interval_ms = 10000u;
    cfg.dead_interval_ms = 40000u;
    cfg.rxmt_interval_ms = 5000u;
    cfg.cost = 10u;
    return cfg;
}

static void drain_events(libospf_engine_t *engine)
{
    libospf_event_t event;

    libospf_event_init(&event);
    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK) {
        printf("event=%s if=%u", libospf_event_name(event.type),
               (unsigned int)event.if_id);
        if (event.type == LIBOSPF_EVENT_NEIGHBOR_STATE) {
            printf(" router=%08x state=%u->%u",
                   event.data.neighbor_state.router_id,
                   (unsigned int)event.data.neighbor_state.old_state,
                   (unsigned int)event.data.neighbor_state.new_state);
        }
        putchar('\n');
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);
}

int main(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_virtual_link_config_t vl_cfg;
    libospf_virtual_link_route_t route;
    libospf_rx_meta_t meta;
    libospf_if_id_t backbone_if = 0;
    libospf_if_id_t transit_if = 0;
    libospf_if_id_t virtual_if = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    if (!expect_ok("engine init", libospf_engine_init(&engine, &cfg)))
        return 1;

    if (!expect_ok("add backbone area",
                   libospf_engine_add_area(&engine, 0u,
                                           LIBOSPF_AREA_NORMAL)) ||
        !expect_ok("add transit area",
                   libospf_engine_add_area(&engine, 1u,
                                           LIBOSPF_AREA_NORMAL))) {
        libospf_engine_destroy(&engine);
        return 1;
    }

    if_cfg = p2p_interface(0u, 0x0a000001u);
    if (!expect_ok("add backbone interface",
                   libospf_engine_add_interface(&engine, &if_cfg,
                                               &backbone_if))) {
        libospf_engine_destroy(&engine);
        return 1;
    }
    if_cfg = p2p_interface(1u, 0x0a010001u);
    if (!expect_ok("add transit interface",
                   libospf_engine_add_interface(&engine, &if_cfg,
                                               &transit_if))) {
        libospf_engine_destroy(&engine);
        return 1;
    }

    memset(&vl_cfg, 0, sizeof(vl_cfg));
    vl_cfg.transit_area_id = 1u;
    vl_cfg.endpoint_router_id = 0x03030303u;
    vl_cfg.hello_interval_ms = 10000u;
    vl_cfg.dead_interval_ms = 40000u;
    vl_cfg.rxmt_interval_ms = 5000u;
    if (!expect_ok("add virtual link",
                   libospf_engine_add_virtual_link(&engine, &vl_cfg))) {
        libospf_engine_destroy(&engine);
        return 1;
    }

    memset(&route, 0, sizeof(route));
    route.transit_area_id = 1u;
    route.endpoint_router_id = 0x03030303u;
    route.next_hop_router_id = 0x01010101u;
    route.cost = 25u;
    route.path_present = 1;
    if (!expect_ok("activate virtual link route",
                   libospf_engine_update_virtual_link_route(
                       &engine, &route, &virtual_if))) {
        libospf_engine_destroy(&engine);
        return 1;
    }
    printf("virtual link interface id=%u\n", (unsigned int)virtual_if);

    memset(&meta, 0, sizeof(meta));
    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.src.bytes.ipv4[0] = 192u;
    meta.src.bytes.ipv4[2] = 2u;
    meta.src.bytes.ipv4[3] = 1u;
    if (!expect_ok("feed neighbor hello",
                   libospf_engine_feed_datagram(&engine, backbone_if, &meta,
                                                hello, sizeof(hello))) ||
        !expect_ok("external liveness down",
                   libospf_engine_neighbor_liveness(
                       &engine, backbone_if, 0x01010101u,
                       LIBOSPF_NEIGHBOR_LIVENESS_DOWN))) {
        libospf_engine_destroy(&engine);
        return 1;
    }
    drain_events(&engine);

    route.path_present = 0;
    if (!expect_ok("remove virtual link route",
                   libospf_engine_update_virtual_link_route(
                       &engine, &route, &virtual_if))) {
        libospf_engine_destroy(&engine);
        return 1;
    }
    printf("virtual link interface after removal=%u\n",
           (unsigned int)virtual_if);

    libospf_engine_destroy(&engine);
    return 0;
}
