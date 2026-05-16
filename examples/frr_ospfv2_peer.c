/*
 * Integration-only peer for tests/integration/frr_ospfv2_full.sh.
 * It owns the socket and uses libospf_engine_feed_datagram(),
 * libospf_engine_tick(), and libospf_engine_pop_outgoing().
 */
#define _DEFAULT_SOURCE

#include <libospf/libospf.h>

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

static void usage(const char *argv0)
{
    fprintf(stderr, "usage: %s IFNAME ROUTER_ID AREA_ID IPV4 MASK SECONDS\n",
            argv0);
}

int main(int argc, char **argv)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {0};
    libospf_interface_config_t ifcfg = {0};
    libospf_if_id_t if_id = 0;
    uint64_t deadline = 0;
    uint64_t stop = 0;

    if (argc != 7) {
        usage(argv[0]);
        return 2;
    }

    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    cfg.router_id = ntohl(inet_addr(argv[2]));
    if (cfg.router_id == INADDR_NONE) {
        fprintf(stderr, "invalid router id\n");
        return 2;
    }

    ifcfg.version = LIBOSPF_VERSION_2;
    ifcfg.type = LIBOSPF_IF_POINT_TO_POINT;
    ifcfg.area_id = ntohl(inet_addr(argv[3]));
    ifcfg.ipv4_addr = ntohl(inet_addr(argv[4]));
    ifcfg.ipv4_mask = ntohl(inet_addr(argv[5]));
    ifcfg.mtu = 1500;
    ifcfg.priority = 1;
    ifcfg.hello_interval_ms = 1000;
    ifcfg.dead_interval_ms = 4000;
    ifcfg.rxmt_interval_ms = 1000;

    if (libospf_engine_init(&engine, &cfg) != LIBOSPF_OK)
        return 1;
    if (libospf_engine_add_interface(&engine, &ifcfg, &if_id) != LIBOSPF_OK)
        return 1;

    stop = now_ms() + ((uint64_t)strtoul(argv[6], NULL, 10) * 1000u);
    while (now_ms() < stop) {
        (void)libospf_engine_tick(&engine, now_ms());
        while (libospf_engine_next_deadline(&engine, &deadline) == LIBOSPF_OK &&
               deadline <= now_ms())
            (void)libospf_engine_tick(&engine, now_ms());
        usleep(10000);
    }

    libospf_engine_destroy(&engine);
    return 0;
}
