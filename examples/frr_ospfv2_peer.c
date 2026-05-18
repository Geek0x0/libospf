/*
 * Integration-only peer for tests/integration/frr_ospfv2_full.sh.
 * It owns the raw OSPFv2 socket and feeds datagrams to libospf.
 */
#define _DEFAULT_SOURCE

#include <stdio.h>

#if defined(__linux__)

#include <libospf/libospf.h>

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef IPPROTO_OSPF
#define IPPROTO_OSPF 89
#endif

static uint64_t now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

static void usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s IFNAME ROUTER_ID AREA_ID IPV4 MASK SECONDS [point-to-point|broadcast [PRIORITY]]\n",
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

static int parse_if_type_arg(const char *text, libospf_interface_type_t *out)
{
    if (strcmp(text, "point-to-point") == 0 || strcmp(text, "p2p") == 0) {
        *out = LIBOSPF_IF_POINT_TO_POINT;
        return 1;
    }
    if (strcmp(text, "broadcast") == 0) {
        *out = LIBOSPF_IF_BROADCAST;
        return 1;
    }

    fprintf(stderr, "invalid interface type\n");
    return 0;
}

static int parse_priority_arg(const char *text, uint8_t *out)
{
    char *end = NULL;
    unsigned long priority = 0;

    errno = 0;
    priority = strtoul(text, &end, 10);
    if (text[0] == '\0' || end == text || *end != '\0' || errno == ERANGE ||
        priority > UINT8_MAX) {
        fprintf(stderr, "invalid priority\n");
        return 0;
    }

    *out = (uint8_t)priority;
    return 1;
}

static int join_ipv4_group(int fd, unsigned int ifindex, const char *group)
{
    struct ip_mreqn mreq;

    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr.s_addr = inet_addr(group);
    mreq.imr_address.s_addr = htonl(INADDR_ANY);
    mreq.imr_ifindex = (int)ifindex;
    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq,
                   sizeof(mreq)) != 0) {
        perror("IP_ADD_MEMBERSHIP");
        return 0;
    }
    return 1;
}

static int open_ospf_socket(const char *ifname, libospf_interface_type_t if_type)
{
    int fd;
    struct ip_mreqn mreq;
    unsigned int ifindex;

    ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        perror("if_nametoindex");
        return -1;
    }

    fd = socket(AF_INET, SOCK_RAW, IPPROTO_OSPF);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                   strlen(ifname) + 1u) != 0) {
        perror("SO_BINDTODEVICE");
        close(fd);
        return -1;
    }

    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr.s_addr = inet_addr("224.0.0.5");
    mreq.imr_address.s_addr = htonl(INADDR_ANY);
    mreq.imr_ifindex = (int)ifindex;
    if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &mreq,
                   sizeof(mreq)) != 0) {
        perror("IP_MULTICAST_IF");
        close(fd);
        return -1;
    }
    if (!join_ipv4_group(fd, ifindex, "224.0.0.5")) {
        close(fd);
        return -1;
    }
    if (if_type == LIBOSPF_IF_BROADCAST &&
        !join_ipv4_group(fd, ifindex, "224.0.0.6")) {
        close(fd);
        return -1;
    }

    return fd;
}

static int recv_one(int fd, libospf_engine_t *engine, libospf_if_id_t if_id,
                    uint32_t local_ipv4)
{
    uint8_t buf[65535];
    ssize_t n;
    size_t ip_hlen;
    size_t ip_total_len;
    uint32_t src_ipv4;
    libospf_rx_meta_t meta;
    libospf_err_t rc;

    n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        perror("recv");
        return -1;
    }

    if (n < 20 || (buf[0] >> 4) != 4)
        return 0;

    ip_hlen = (size_t)(buf[0] & 0x0f) * 4u;
    if (ip_hlen < 20 || ip_hlen >= (size_t)n)
        return 0;

    ip_total_len = ((size_t)buf[2] << 8) | (size_t)buf[3];
    if (ip_total_len < ip_hlen || ip_total_len > (size_t)n)
        return 0;

    memcpy(&src_ipv4, buf + 12, sizeof(src_ipv4));
    if (src_ipv4 == local_ipv4)
        return 1;

    memset(&meta, 0, sizeof(meta));
    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
    memcpy(meta.src.bytes.ipv4, buf + 12, 4);
    meta.dst.family = LIBOSPF_ADDR_FAMILY_IPV4;
    memcpy(meta.dst.bytes.ipv4, buf + 16, 4);
    meta.ttl = buf[8];

    rc = libospf_engine_feed_datagram(engine, if_id, &meta, buf + ip_hlen,
                                      ip_total_len - ip_hlen);
    if (rc != LIBOSPF_OK) {
        fprintf(stderr, "libospf_engine_feed_datagram: %s\n",
                libospf_strerror(rc));
        return -1;
    }
    return 1;
}

static int send_outgoing(int fd, libospf_engine_t *engine)
{
    libospf_outgoing_t out;

    while (libospf_engine_pop_outgoing(engine, &out) == LIBOSPF_OK) {
        struct sockaddr_in dst;
        int ttl = out.ttl;

        if (out.dst.family != LIBOSPF_ADDR_FAMILY_IPV4) {
            libospf_outgoing_destroy(&out);
            continue;
        }

        if (setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) != 0) {
            perror("IP_TTL");
            libospf_outgoing_destroy(&out);
            return -1;
        }
        if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl,
                       sizeof(ttl)) != 0) {
            perror("IP_MULTICAST_TTL");
            libospf_outgoing_destroy(&out);
            return -1;
        }

        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        memcpy(&dst.sin_addr.s_addr, out.dst.bytes.ipv4, 4);
        if (sendto(fd, out.data, out.len, 0, (struct sockaddr *)&dst,
                   sizeof(dst)) < 0) {
            perror("sendto");
            libospf_outgoing_destroy(&out);
            return -1;
        }
        libospf_outgoing_destroy(&out);
    }
    return 0;
}

static uint16_t lsa_print_type(const libospf_lsa_t *lsa)
{
    return lsa->raw_type ? lsa->raw_type : (uint16_t)lsa->type;
}

static int compare_lsa_summary(const void *a, const void *b)
{
    const libospf_lsa_t *const *left = a;
    const libospf_lsa_t *const *right = b;
    uint16_t left_type;
    uint16_t right_type;

    if (*left == NULL && *right == NULL)
        return 0;
    if (*left == NULL)
        return 1;
    if (*right == NULL)
        return -1;

    left_type = lsa_print_type(*left);
    right_type = lsa_print_type(*right);
    if (left_type != right_type)
        return left_type < right_type ? -1 : 1;
    if ((*left)->id != (*right)->id)
        return (*left)->id < (*right)->id ? -1 : 1;
    if ((*left)->adv_router != (*right)->adv_router)
        return (*left)->adv_router < (*right)->adv_router ? -1 : 1;
    return 0;
}

static int print_lsdb_snapshot(libospf_engine_t *engine)
{
    libospf_lsdb_snapshot_t snapshot = {0};
    libospf_err_t rc;
    size_t i;

    rc = libospf_engine_lsdb_snapshot(engine, &snapshot);
    if (rc != LIBOSPF_OK) {
        fprintf(stderr, "libospf_engine_lsdb_snapshot: %s\n",
                libospf_strerror(rc));
        libospf_lsdb_snapshot_destroy(&snapshot);
        return -1;
    }

    if (snapshot.count > 1)
        qsort(snapshot.items, snapshot.count, sizeof(*snapshot.items),
              compare_lsa_summary);

    for (i = 0; i < snapshot.count; i++) {
        const libospf_lsa_t *lsa = snapshot.items[i];

        if (lsa == NULL)
            continue;
        printf("LSA type=%u id=%08x adv=%08x seq=%08x age=%u\n",
               lsa_print_type(lsa), lsa->id, lsa->adv_router, lsa->sequence,
               lsa->age);
    }

    libospf_lsdb_snapshot_destroy(&snapshot);
    return 0;
}

int main(int argc, char **argv)
{
    libospf_engine_t engine = {0};
    libospf_engine_config_t cfg = {0};
    libospf_interface_config_t ifcfg = {0};
    libospf_if_id_t if_id = 0;
    int fd = -1;
    int rc = 0;
    uint32_t local_ipv4 = 0;
    uint64_t deadline = 0;
    uint64_t duration_ms = 0;
    uint64_t start = 0;
    uint64_t stop = 0;

    if (argc < 7 || argc > 9) {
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

    ifcfg.version = LIBOSPF_VERSION_2;
    ifcfg.type = LIBOSPF_IF_POINT_TO_POINT;
    ifcfg.mtu = 1500;
    ifcfg.priority = 1;
    ifcfg.hello_interval_ms = 1000;
    ifcfg.dead_interval_ms = 4000;
    ifcfg.rxmt_interval_ms = 1000;
    if (argc >= 8 && !parse_if_type_arg(argv[7], &ifcfg.type))
        return 2;
    if (argc >= 9 && !parse_priority_arg(argv[8], &ifcfg.priority))
        return 2;

    local_ipv4 = htonl(ifcfg.ipv4_addr);

    fd = open_ospf_socket(argv[1], ifcfg.type);
    if (fd < 0)
        return 1;

    start = now_ms();
    if (duration_ms > UINT64_MAX - start) {
        fprintf(stderr, "invalid duration\n");
        close(fd);
        return 2;
    }

    if (libospf_engine_init(&engine, &cfg) != LIBOSPF_OK) {
        close(fd);
        return 1;
    }
    if (libospf_engine_add_interface(&engine, &ifcfg, &if_id) != LIBOSPF_OK) {
        libospf_engine_destroy(&engine);
        close(fd);
        return 1;
    }

    stop = start + duration_ms;
    while (now_ms() < stop) {
        int recv_rc;
        uint64_t loop_now = now_ms();

        do {
            recv_rc = recv_one(fd, &engine, if_id, local_ipv4);
            if (recv_rc < 0) {
                rc = 1;
                goto out;
            }
        } while (recv_rc > 0);

        (void)libospf_engine_tick(&engine, loop_now);
        while (libospf_engine_next_deadline(&engine, &deadline) == LIBOSPF_OK &&
               deadline <= loop_now)
            (void)libospf_engine_tick(&engine, loop_now);
        if (send_outgoing(fd, &engine) != 0) {
            rc = 1;
            goto out;
        }
        usleep(10000);
    }

out:
    if (print_lsdb_snapshot(&engine) != 0)
        rc = 1;
    libospf_engine_destroy(&engine);
    close(fd);
    return rc;
}

#else

int main(void)
{
    fprintf(stderr, "frr_ospfv2_peer requires Linux raw OSPF sockets\n");
    return 77;
}

#endif
