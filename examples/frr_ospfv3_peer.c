/*
 * Integration-only peer for tests/integration/frr_ospfv3_full.sh.
 * It owns the raw OSPFv3 IPv6 socket and feeds datagrams to libospf.
 */
#define _GNU_SOURCE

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

static const uint8_t ospf6_allspf[16] = {0xff, 0x02, 0x00, 0x00, 0x00, 0x00,
                                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                         0x00, 0x00, 0x00, 0x05};
static const uint8_t ospf6_alldr[16] = {0xff, 0x02, 0x00, 0x00, 0x00, 0x00,
                                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                        0x00, 0x00, 0x00, 0x06};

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
            "usage: %s IFNAME ROUTER_ID AREA_ID LINK_LOCAL SECONDS [INSTANCE_ID [INTERFACE_ID]]\n",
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

static int parse_ipv6_arg(const char *label, const char *text, libospf_addr_t *out)
{
    struct in6_addr addr;

    if (inet_pton(AF_INET6, text, &addr) != 1) {
        fprintf(stderr, "invalid %s\n", label);
        return 0;
    }

    memset(out, 0, sizeof(*out));
    out->family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(out->bytes.ipv6, &addr, sizeof(out->bytes.ipv6));
    return 1;
}

static int ipv6_is_link_local(const libospf_addr_t *addr)
{
    return addr->family == LIBOSPF_ADDR_FAMILY_IPV6 &&
           addr->bytes.ipv6[0] == 0xfe &&
           (addr->bytes.ipv6[1] & 0xc0u) == 0x80u;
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

static int parse_u8_arg(const char *label, const char *text, uint8_t *out)
{
    char *end = NULL;
    unsigned long value = 0;

    errno = 0;
    value = strtoul(text, &end, 10);
    if (text[0] == '\0' || end == text || *end != '\0' || errno == ERANGE ||
        value > UINT8_MAX) {
        fprintf(stderr, "invalid %s\n", label);
        return 0;
    }

    *out = (uint8_t)value;
    return 1;
}

static int parse_u32_arg(const char *label, const char *text, uint32_t *out)
{
    char *end = NULL;
    unsigned long value = 0;

    errno = 0;
    value = strtoul(text, &end, 10);
    if (text[0] == '\0' || end == text || *end != '\0' || errno == ERANGE ||
        value > UINT32_MAX) {
        fprintf(stderr, "invalid %s\n", label);
        return 0;
    }

    *out = (uint32_t)value;
    return 1;
}

static int join_ipv6_group(int fd, unsigned int ifindex, const uint8_t group[16])
{
    struct ipv6_mreq mreq;

    memset(&mreq, 0, sizeof(mreq));
    memcpy(&mreq.ipv6mr_multiaddr, group, sizeof(mreq.ipv6mr_multiaddr));
    mreq.ipv6mr_interface = ifindex;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq,
                   sizeof(mreq)) != 0) {
        perror("IPV6_JOIN_GROUP");
        return 0;
    }
    return 1;
}

static int open_ospf6_socket(const char *ifname, unsigned int ifindex)
{
    int fd;
    int on = 1;

    fd = socket(AF_INET6, SOCK_RAW, IPPROTO_OSPF);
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
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &ifindex,
                   sizeof(ifindex)) != 0) {
        perror("IPV6_MULTICAST_IF");
        close(fd);
        return -1;
    }
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on)) != 0) {
        perror("IPV6_RECVPKTINFO");
        close(fd);
        return -1;
    }
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on)) != 0) {
        perror("IPV6_RECVHOPLIMIT");
        close(fd);
        return -1;
    }
    if (!join_ipv6_group(fd, ifindex, ospf6_allspf) ||
        !join_ipv6_group(fd, ifindex, ospf6_alldr)) {
        close(fd);
        return -1;
    }

    return fd;
}

static int recv_one(int fd, libospf_engine_t *engine, libospf_if_id_t if_id,
                    const libospf_addr_t *local_ll)
{
    uint8_t buf[65535];
    uint8_t control[256];
    struct sockaddr_in6 src_addr;
    struct iovec iov;
    struct msghdr msg;
    struct cmsghdr *cmsg;
    struct in6_pktinfo *pktinfo = NULL;
    ssize_t n;
    int hoplimit = 0;
    libospf_rx_meta_t meta;
    libospf_err_t rc;

    memset(&src_addr, 0, sizeof(src_addr));
    memset(&iov, 0, sizeof(iov));
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = buf;
    iov.iov_len = sizeof(buf);
    msg.msg_name = &src_addr;
    msg.msg_namelen = sizeof(src_addr);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);

    n = recvmsg(fd, &msg, MSG_DONTWAIT);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        perror("recvmsg");
        return -1;
    }

    if (n < (ssize_t)LIBOSPF_OSPFV3_HEADER_LEN ||
        src_addr.sin6_family != AF_INET6)
        return 0;

    if (memcmp(&src_addr.sin6_addr, local_ll->bytes.ipv6, 16) == 0)
        return 1;

    for (cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level != IPPROTO_IPV6)
            continue;
        if (cmsg->cmsg_type == IPV6_PKTINFO)
            pktinfo = (struct in6_pktinfo *)CMSG_DATA(cmsg);
        else if (cmsg->cmsg_type == IPV6_HOPLIMIT)
            memcpy(&hoplimit, CMSG_DATA(cmsg), sizeof(hoplimit));
    }

    memset(&meta, 0, sizeof(meta));
    meta.src.family = LIBOSPF_ADDR_FAMILY_IPV6;
    memcpy(meta.src.bytes.ipv6, &src_addr.sin6_addr, 16);
    meta.dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if (pktinfo != NULL)
        memcpy(meta.dst.bytes.ipv6, &pktinfo->ipi6_addr, 16);
    meta.ttl = hoplimit > 0 && hoplimit <= UINT8_MAX ? (uint8_t)hoplimit : 0;

    rc = libospf_engine_feed_datagram(engine, if_id, &meta, buf, (size_t)n);
    if (rc != LIBOSPF_OK) {
        fprintf(stderr, "libospf_engine_feed_datagram: %s\n",
                libospf_strerror(rc));
        return -1;
    }
    return 1;
}

static int send_outgoing(int fd, unsigned int ifindex,
                         const libospf_addr_t *local_src,
                         libospf_engine_t *engine)
{
    libospf_outgoing_t out;

    while (libospf_engine_pop_outgoing(engine, &out) == LIBOSPF_OK) {
        struct sockaddr_in6 dst;
        struct iovec iov;
        struct msghdr msg;
        struct cmsghdr *cmsg;
        struct in6_pktinfo *pktinfo;
        uint8_t control[CMSG_SPACE(sizeof(*pktinfo))];
        int hops = out.ttl;

        if (out.dst.family != LIBOSPF_ADDR_FAMILY_IPV6 ||
            local_src->family != LIBOSPF_ADDR_FAMILY_IPV6) {
            libospf_outgoing_destroy(&out);
            continue;
        }

        if (setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops,
                       sizeof(hops)) != 0) {
            perror("IPV6_UNICAST_HOPS");
            libospf_outgoing_destroy(&out);
            return -1;
        }
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops,
                       sizeof(hops)) != 0) {
            perror("IPV6_MULTICAST_HOPS");
            libospf_outgoing_destroy(&out);
            return -1;
        }

        memset(&dst, 0, sizeof(dst));
        dst.sin6_family = AF_INET6;
        memcpy(&dst.sin6_addr, out.dst.bytes.ipv6, 16);
        dst.sin6_scope_id = ifindex;

        memset(&iov, 0, sizeof(iov));
        memset(&msg, 0, sizeof(msg));
        memset(control, 0, sizeof(control));
        iov.iov_base = out.data;
        iov.iov_len = out.len;
        msg.msg_name = &dst;
        msg.msg_namelen = sizeof(dst);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof(control);

        cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = IPPROTO_IPV6;
        cmsg->cmsg_type = IPV6_PKTINFO;
        cmsg->cmsg_len = CMSG_LEN(sizeof(*pktinfo));
        pktinfo = (struct in6_pktinfo *)CMSG_DATA(cmsg);
        pktinfo->ipi6_ifindex = ifindex;
        memcpy(&pktinfo->ipi6_addr, local_src->bytes.ipv6, 16);

        if (sendmsg(fd, &msg, 0) < 0) {
            perror("sendmsg");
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
    unsigned int ifindex;
    int fd = -1;
    int rc = 0;
    uint64_t deadline = 0;
    uint64_t duration_ms = 0;
    uint64_t start = 0;
    uint64_t stop = 0;

    if (argc < 6 || argc > 8) {
        usage(argv[0]);
        return 2;
    }

    ifindex = if_nametoindex(argv[1]);
    if (ifindex == 0) {
        perror("if_nametoindex");
        return 1;
    }

    cfg.version_mode = LIBOSPF_ENGINE_VERSION_3;
    if (!parse_ipv4_arg("router id", argv[2], &cfg.router_id))
        return 2;
    if (!parse_ipv4_arg("area id", argv[3], &ifcfg.area_id))
        return 2;
    if (!parse_ipv6_arg("link-local address", argv[4], &ifcfg.tx_src))
        return 2;
    if (!ipv6_is_link_local(&ifcfg.tx_src)) {
        fprintf(stderr, "invalid link-local address\n");
        return 2;
    }
    if (!parse_duration_ms(argv[5], &duration_ms))
        return 2;

    ifcfg.version = LIBOSPF_VERSION_3;
    ifcfg.type = LIBOSPF_IF_POINT_TO_POINT;
    ifcfg.interface_id = ifindex;
    ifcfg.mtu = 1500;
    ifcfg.priority = 1;
    ifcfg.hello_interval_ms = 1000;
    ifcfg.dead_interval_ms = 4000;
    ifcfg.rxmt_interval_ms = 1000;
    if (argc >= 7 && !parse_u8_arg("instance id", argv[6], &ifcfg.instance_id))
        return 2;
    if (argc >= 8 &&
        !parse_u32_arg("interface id", argv[7], &ifcfg.interface_id))
        return 2;

    fd = open_ospf6_socket(argv[1], ifindex);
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
            recv_rc = recv_one(fd, &engine, if_id, &ifcfg.tx_src);
            if (recv_rc < 0) {
                rc = 1;
                goto out;
            }
        } while (recv_rc > 0);

        (void)libospf_engine_tick(&engine, loop_now);
        while (libospf_engine_next_deadline(&engine, &deadline) == LIBOSPF_OK &&
               deadline <= loop_now)
            (void)libospf_engine_tick(&engine, loop_now);
        if (send_outgoing(fd, ifindex, &ifcfg.tx_src, &engine) != 0) {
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
    fprintf(stderr, "frr_ospfv3_peer requires Linux raw OSPFv3 sockets\n");
    return 77;
}

#endif
