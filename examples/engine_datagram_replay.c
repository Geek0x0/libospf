#include <libospf/libospf.h>

#include <stdio.h>
#include <string.h>

static const uint8_t hello[44] = {
    0x02, 0x01, 0x00, 0x2c, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00,
    0x00, 0xfa, 0x9c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0x0a, 0x02, 0x01, 0x00,
    0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static void print_event(const libospf_event_t *event)
{
    printf("event=%s if=%u", libospf_event_name(event->type),
           (unsigned int)event->if_id);

    if (event->type == LIBOSPF_EVENT_NEIGHBOR_STATE) {
        printf(" router=%08x state=%u->%u",
               event->data.neighbor_state.router_id,
               (unsigned int)event->data.neighbor_state.old_state,
               (unsigned int)event->data.neighbor_state.new_state);
    } else if (event->type == LIBOSPF_EVENT_PACKET_ACCEPTED ||
               event->type == LIBOSPF_EVENT_PACKET_REJECTED) {
        printf(" version=%u packet_type=%u length=%zu",
               (unsigned int)event->data.packet.version,
               (unsigned int)event->data.packet.packet_type,
               event->data.packet.length);
    }

    putchar('\n');
}

int main(void)
{
    libospf_engine_t engine;
    libospf_engine_config_t cfg;
    libospf_interface_config_t if_cfg;
    libospf_rx_meta_t meta;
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
    if_cfg.type = LIBOSPF_IF_BROADCAST;
    if_cfg.hello_interval_ms = 10000;
    if_cfg.dead_interval_ms = 40000;
    rc = libospf_engine_add_interface(&engine, &if_cfg, &if_id);
    if (rc != LIBOSPF_OK) {
        printf("add interface failed: %s\n", libospf_strerror(rc));
        libospf_engine_destroy(&engine);
        return 1;
    }

    memset(&meta, 0, sizeof(meta));
    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    meta.src.bytes.ipv4[0] = 192;
    meta.src.bytes.ipv4[1] = 0;
    meta.src.bytes.ipv4[2] = 2;
    meta.src.bytes.ipv4[3] = 1;
    rc = libospf_engine_feed_datagram(&engine, if_id, &meta, hello,
                                      sizeof(hello));
    if (rc != LIBOSPF_OK) {
        printf("feed datagram failed: %s\n", libospf_strerror(rc));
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
