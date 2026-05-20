#include <libospf/libospf.h>

#include <stdio.h>
#include <string.h>

static int expect_ok(const char *step, libospf_err_t rc)
{
    if (rc == LIBOSPF_OK) {
        printf("%s: ok\n", step);
        return 1;
    }

    printf("%s: %s\n", step, libospf_strerror(rc));
    return 0;
}

static void set_ipv4(libospf_addr_t *addr, uint8_t a, uint8_t b, uint8_t c,
                     uint8_t d)
{
    memset(addr, 0, sizeof(*addr));
    addr->family = LIBOSPF_ADDR_FAMILY_IPV4;
    addr->bytes.ipv4[0] = a;
    addr->bytes.ipv4[1] = b;
    addr->bytes.ipv4[2] = c;
    addr->bytes.ipv4[3] = d;
}

static void drain_events(libospf_engine_t *engine)
{
    libospf_event_t event;

    libospf_event_init(&event);
    while (libospf_engine_pop_event(engine, &event) == LIBOSPF_OK) {
        printf("event=%s if=%u", libospf_event_name(event.type),
               (unsigned int)event.if_id);
        if (event.type == LIBOSPF_EVENT_LSA_INSTALLED ||
            event.type == LIBOSPF_EVENT_LSA_REPLACED ||
            event.type == LIBOSPF_EVENT_LSA_FLUSHED) {
            printf(" lsa_type=%u lsa_id=%08x adv=%08x",
                   (unsigned int)event.data.lsa.lsa_type,
                   event.data.lsa.lsa_id,
                   event.data.lsa.advertising_router);
        }
        putchar('\n');
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);
}

static int print_lsdb_count(libospf_engine_t *engine, const char *label)
{
    libospf_lsdb_snapshot_t snapshot = {0};
    libospf_err_t rc;

    rc = libospf_engine_lsdb_snapshot(engine, &snapshot);
    if (rc != LIBOSPF_OK) {
        printf("%s snapshot: %s\n", label, libospf_strerror(rc));
        return 0;
    }

    printf("%s snapshot: %zu LSA(s)\n", label, snapshot.count);
    libospf_lsdb_snapshot_destroy(&snapshot);
    return 1;
}

int main(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_external_route_t route;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    if (!expect_ok("engine init", libospf_engine_init(&engine, &cfg)))
        return 1;

    if (!expect_ok("add normal area",
                   libospf_engine_add_area(&engine, 0u,
                                           LIBOSPF_AREA_NORMAL))) {
        libospf_engine_destroy(&engine);
        return 1;
    }

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.area_id = 0u;
    if_cfg.ipv4_addr = 0x0a000001u;
    if_cfg.ipv4_mask = 0xffffff00u;
    if_cfg.mtu = 1500u;
    if_cfg.hello_interval_ms = 10000u;
    if_cfg.dead_interval_ms = 40000u;
    if_cfg.rxmt_interval_ms = 5000u;
    if_cfg.cost = 10u;
    if (!expect_ok("add interface",
                   libospf_engine_add_interface(&engine, &if_cfg, &if_id))) {
        libospf_engine_destroy(&engine);
        return 1;
    }

    memset(&route, 0, sizeof(route));
    set_ipv4(&route.prefix, 203u, 0u, 113u, 0u);
    route.prefix_len = 24u;
    route.metric = 50u;
    route.type2_metric = 50u;
    route.tag = 1001u;
    route.type2 = 1;

    if (!expect_ok("originate external route",
                   libospf_engine_originate_external(&engine, &route)) ||
        !print_lsdb_count(&engine, "after originate")) {
        libospf_engine_destroy(&engine);
        return 1;
    }
    drain_events(&engine);

    if (!expect_ok("flush external route",
                   libospf_engine_flush_external(&engine, &route)) ||
        !print_lsdb_count(&engine, "after flush")) {
        libospf_engine_destroy(&engine);
        return 1;
    }
    drain_events(&engine);

    libospf_engine_destroy(&engine);
    return 0;
}
