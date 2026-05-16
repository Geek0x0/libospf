#include <libospf/libospf.h>

#include <stdio.h>
#include <string.h>

#ifndef LIBOSPF_ENABLE_TEST_API
int main(void)
{
    puts("neighbor FSM trace requires LIBOSPF_ENABLE_TEST_API; skipping");
    return 0;
}
#else
static void print_event(const libospf_event_t *event)
{
    if (event->type != LIBOSPF_EVENT_NEIGHBOR_STATE)
        return;

    printf("neighbor router=%08x if=%u state=%u->%u\n",
           event->data.neighbor_state.router_id,
           (unsigned int)event->if_id,
           (unsigned int)event->data.neighbor_state.old_state,
           (unsigned int)event->data.neighbor_state.new_state);
}

int main(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_if_id_t if_id = 0;
    libospf_event_t event;
    libospf_err_t rc;

    memset(&cfg, 0, sizeof(cfg));
    cfg.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    cfg.router_id = 0x02020202u;
    rc = libospf_engine_init(&engine, &cfg);
    if (rc != LIBOSPF_OK) {
        printf("engine init failed: %s\n", libospf_strerror(rc));
        return 1;
    }

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_POINT_TO_POINT;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    rc = libospf_engine_add_interface(&engine, &if_cfg, &if_id);
    if (rc != LIBOSPF_OK) {
        printf("add interface failed: %s\n", libospf_strerror(rc));
        libospf_engine_destroy(&engine);
        return 1;
    }

    rc = libospf_engine_test_neighbor_advance(&engine, if_id, 0x01010101u,
                                              LIBOSPF_NEIGHBOR_FULL);
    if (rc != LIBOSPF_OK) {
        printf("neighbor advance failed: %s\n", libospf_strerror(rc));
        libospf_engine_destroy(&engine);
        return 1;
    }

    libospf_event_init(&event);
    while (libospf_engine_pop_event(&engine, &event) == LIBOSPF_OK) {
        print_event(&event);
        libospf_event_destroy(&event);
        libospf_event_init(&event);
    }
    libospf_event_destroy(&event);

    libospf_engine_destroy(&engine);
    return 0;
}
#endif
