/*
 * Integration-only peer for tests/integration/frr_ospfv2_full.sh.
 * This first version drives libospf_engine_tick() without raw packet
 * send/receive; socket I/O lands in a later task.
 */
#define _DEFAULT_SOURCE

#include <libospf/libospf.h>

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

static int parse_ipv4_arg(const char *label, const char *text, uint32_t *out)
{
    struct in_addr addr;

    if (inet_pton(AF_INET, text, &addr) != 1) {
        fprintf(stderr, "invalid %s\n", label);
        return 0;
    }

    *out = ntohl(addr.s_addr);
    return 1;
}

static int parse_duration_ms(const char *text, uint64_t *out)
{
    char *end = NULL;
    unsigned long long seconds = 0;

    errno = 0;
    seconds = strtoull(text, &end, 10);
    if (text[0] == '\0' || end == text || *end != '\0' || errno == ERANGE ||
        seconds == 0 || seconds > (unsigned long long)(UINT64_MAX / 1000u)) {
        fprintf(stderr, "invalid duration\n");
        return 0;
    }

    *out = (uint64_t)seconds * 1000u;
    return 1;
}

int main(int argc, char **argv)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {0};
    libospf_interface_config_t ifcfg = {0};
    libospf_if_id_t if_id = 0;
    uint64_t deadline = 0;
    uint64_t duration_ms = 0;
    uint64_t start = 0;
    uint64_t stop = 0;

    if (argc != 7) {
        usage(argv[0]);
        return 2;
    }

    cfg.version_mode = LIBOSPF_ENGINE_VERSION_2;
    if (!parse_ipv4_arg("router id", argv[2], &cfg.router_id))
        return 2;
    if (!parse_ipv4_arg("area id", argv[3], &ifcfg.area_id))
        return 2;
    if (!parse_ipv4_arg("ipv4 address", argv[4], &ifcfg.ipv4_addr))
        return 2;
    if (!parse_ipv4_arg("ipv4 mask", argv[5], &ifcfg.ipv4_mask))
        return 2;
    if (!parse_duration_ms(argv[6], &duration_ms))
        return 2;
    start = now_ms();
    if (duration_ms > UINT64_MAX - start) {
        fprintf(stderr, "invalid duration\n");
        return 2;
    }

    ifcfg.version = LIBOSPF_VERSION_2;
    ifcfg.type = LIBOSPF_IF_POINT_TO_POINT;
    ifcfg.mtu = 1500;
    ifcfg.priority = 1;
    ifcfg.hello_interval_ms = 1000;
    ifcfg.dead_interval_ms = 4000;
    ifcfg.rxmt_interval_ms = 1000;

    if (libospf_engine_init(&engine, &cfg) != LIBOSPF_OK)
        return 1;
    if (libospf_engine_add_interface(&engine, &ifcfg, &if_id) != LIBOSPF_OK) {
        libospf_engine_destroy(&engine);
        return 1;
    }

    stop = start + duration_ms;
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
