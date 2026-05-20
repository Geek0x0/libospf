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
        if (event.type == LIBOSPF_EVENT_LSA_INSTALLED ||
            event.type == LIBOSPF_EVENT_LSA_REPLACED ||
            event.type == LIBOSPF_EVENT_LSA_FLUSHED ||
            event.type == LIBOSPF_EVENT_LSA_IGNORED) {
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

int main(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = 0x02020202u;
    if (!expect_ok("engine init", libospf_engine_init(&engine, &cfg)))
        return 1;

    if (!expect_ok("add backbone area",
                   libospf_engine_add_area(&engine, 0u,
                                           LIBOSPF_AREA_NORMAL)) ||
        !expect_ok("add totally-stub area",
                   libospf_engine_add_area(&engine, 1u,
                                           LIBOSPF_AREA_TOTALLY_STUB)) ||
        !expect_ok("add NSSA area",
                   libospf_engine_add_area(&engine, 2u,
                                           LIBOSPF_AREA_NSSA))) {
        libospf_engine_destroy(&engine);
        return 1;
    }

    if_cfg = p2p_interface(0u, 0x0a000001u);
    if (!expect_ok("add backbone interface",
                   libospf_engine_add_interface(&engine, &if_cfg, &if_id))) {
        libospf_engine_destroy(&engine);
        return 1;
    }
    if_cfg = p2p_interface(1u, 0x0a010001u);
    if (!expect_ok("add totally-stub interface",
                   libospf_engine_add_interface(&engine, &if_cfg, &if_id))) {
        libospf_engine_destroy(&engine);
        return 1;
    }
    if_cfg = p2p_interface(2u, 0x0a020001u);
    if (!expect_ok("add NSSA interface",
                   libospf_engine_add_interface(&engine, &if_cfg, &if_id))) {
        libospf_engine_destroy(&engine);
        return 1;
    }

    if (!expect_ok("set NSSA translator role",
                   libospf_engine_set_nssa_translator_role(
                       &engine, 2u, LIBOSPF_NSSA_TRANSLATOR_ALWAYS)) ||
        !expect_ok("originate totally-stub default",
                   libospf_engine_originate_area_default(&engine, 1u, 10u)) ||
        !expect_ok("originate NSSA default",
                   libospf_engine_originate_area_default(&engine, 2u, 20u)) ||
        !expect_ok("refresh ABR summaries",
                   libospf_engine_refresh_abr_summaries(&engine))) {
        libospf_engine_destroy(&engine);
        return 1;
    }

    drain_events(&engine);
    libospf_engine_destroy(&engine);
    return 0;
}
