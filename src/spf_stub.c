#include <libospf/alloc.h>
#include <libospf/spf.h>

#include <string.h>

typedef struct ospf_spf_impl {
    libospf_spf_config_t cfg;
    const libospf_lsa_t **snapshot_items;
    size_t snapshot_count;
    libospf_route_t *routes;
    int *route_external_type2;
    size_t route_count;
    size_t route_next;
} ospf_spf_impl_t;

#define OSPF_V2_ROUTER_LSA_BASE_LEN 4u
#define OSPF_V2_ROUTER_LSA_LINK_LEN 12u
#define OSPF_V2_ROUTER_LSA_TOS_LEN 4u
#define OSPF_V2_NETWORK_LSA_BASE_LEN 4u
#define OSPF_V2_SUMMARY_LSA_BODY_LEN 8u
#define OSPF_V2_EXTERNAL_LSA_MIN_BODY_LEN 16u
#define OSPF_V2_ROUTER_LINK_TYPE_P2P 1u
#define OSPF_V2_ROUTER_LINK_TYPE_TRANSIT 2u
#define OSPF_V2_ROUTER_LINK_TYPE_STUB 3u
#define OSPF_V2_EXTERNAL_TYPE2_FLAG 0x80u
#define OSPF_V3_ROUTER_LSA_BASE_LEN 4u
#define OSPF_V3_ROUTER_LSA_LINK_LEN 16u
#define OSPF_V3_NETWORK_LSA_BASE_LEN 4u
#define OSPF_V3_LINK_LSA_BASE_LEN 24u
#define OSPF_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN 12u
#define OSPF_V3_PREFIX_ENTRY_BASE_LEN 4u
#define OSPF_V3_ROUTER_LSA_RAW_TYPE 0x2001u
#define OSPF_V3_NETWORK_LSA_RAW_TYPE 0x2002u
#define OSPF_V3_ROUTER_LINK_TYPE_P2P 1u
#define OSPF_V3_ROUTER_LINK_TYPE_TRANSIT 2u

static uint16_t spf_get_u16(const uint8_t *p)
{
    return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static uint32_t spf_get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void spf_ipv4_set(libospf_addr_t *addr, uint32_t value)
{
    memset(addr, 0, sizeof(*addr));
    addr->family = LIBOSPF_ADDR_FAMILY_IPV4;
    addr->bytes.ipv4[0] = (uint8_t)(value >> 24);
    addr->bytes.ipv4[1] = (uint8_t)(value >> 16);
    addr->bytes.ipv4[2] = (uint8_t)(value >> 8);
    addr->bytes.ipv4[3] = (uint8_t)value;
}

static void spf_ipv6_zero(libospf_addr_t *addr)
{
    memset(addr, 0, sizeof(*addr));
    addr->family = LIBOSPF_ADDR_FAMILY_IPV6;
}

static void spf_ipv6_prefix_set(libospf_addr_t *addr, const uint8_t *prefix,
                                uint8_t prefix_len)
{
    size_t full_bytes;
    uint8_t partial_bits;

    spf_ipv6_zero(addr);
    full_bytes = prefix_len / 8u;
    partial_bits = (uint8_t)(prefix_len % 8u);

    if (full_bytes != 0u)
        memcpy(addr->bytes.ipv6, prefix, full_bytes);
    if (partial_bits != 0u && full_bytes < sizeof(addr->bytes.ipv6)) {
        uint8_t mask = (uint8_t)(0xffu << (8u - partial_bits));

        addr->bytes.ipv6[full_bytes] = (uint8_t)(prefix[full_bytes] & mask);
    }
}

static void spf_ipv6_mask_set(libospf_addr_t *addr, uint8_t prefix_len)
{
    size_t full_bytes;
    uint8_t partial_bits;

    spf_ipv6_zero(addr);
    full_bytes = prefix_len / 8u;
    partial_bits = (uint8_t)(prefix_len % 8u);

    if (full_bytes != 0u)
        memset(addr->bytes.ipv6, 0xff, full_bytes);
    if (partial_bits != 0u && full_bytes < sizeof(addr->bytes.ipv6))
        addr->bytes.ipv6[full_bytes] =
            (uint8_t)(0xffu << (8u - partial_bits));
}

static int spf_mask_prefix_len(uint32_t mask, uint8_t *prefix_len)
{
    uint8_t len = 0;
    int zero_seen = 0;
    int bit;

    if (prefix_len == NULL)
        return 0;

    for (bit = 31; bit >= 0; bit--) {
        if ((mask & (1u << (unsigned int)bit)) != 0u) {
            if (zero_seen)
                return 0;
            len++;
        } else {
            zero_seen = 1;
        }
    }

    *prefix_len = len;
    return 1;
}

static void spf_clear_snapshot(ospf_spf_impl_t *impl)
{
    libospf_free(impl->snapshot_items);
    impl->snapshot_items = NULL;
    impl->snapshot_count = 0;
}

static void spf_clear_routes(ospf_spf_impl_t *impl)
{
    libospf_free(impl->routes);
    libospf_free(impl->route_external_type2);
    impl->routes = NULL;
    impl->route_external_type2 = NULL;
    impl->route_count = 0;
    impl->route_next = 0;
}

static int spf_lsa_is_v2_area_router_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_2 &&
           lsa->type == LIBOSPF_LSA_ROUTER &&
           lsa->scope == LIBOSPF_LSA_SCOPE_AREA;
}

static int spf_lsa_is_v2_area_network_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_2 &&
           lsa->type == LIBOSPF_LSA_NETWORK &&
           lsa->scope == LIBOSPF_LSA_SCOPE_AREA;
}

static int spf_lsa_is_v2_area_summary_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_2 &&
           lsa->type == LIBOSPF_LSA_SUMMARY &&
           lsa->scope == LIBOSPF_LSA_SCOPE_AREA;
}

static int spf_lsa_is_v2_area_asbr_summary_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_2 &&
           lsa->type == LIBOSPF_LSA_ASBR_SUMMARY &&
           lsa->scope == LIBOSPF_LSA_SCOPE_AREA;
}

static int spf_lsa_is_v2_as_external_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_2 &&
           ((lsa->type == LIBOSPF_LSA_AS_EXTERNAL &&
             lsa->scope == LIBOSPF_LSA_SCOPE_AS) ||
            (lsa->type == LIBOSPF_LSA_NSSA &&
             lsa->scope == LIBOSPF_LSA_SCOPE_AREA));
}

static libospf_err_t spf_router_lsa_next_link(const libospf_lsa_t *lsa,
                                              size_t *offset,
                                              const uint8_t **link)
{
    size_t link_len;

    if (lsa->body == NULL || lsa->body_len < OSPF_V2_ROUTER_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (*offset > lsa->body_len ||
        lsa->body_len - *offset < OSPF_V2_ROUTER_LSA_LINK_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    *link = lsa->body + *offset;
    link_len = OSPF_V2_ROUTER_LSA_LINK_LEN +
               ((size_t)(*link)[9] * OSPF_V2_ROUTER_LSA_TOS_LEN);
    if (link_len > lsa->body_len - *offset)
        return LIBOSPF_ERR_BAD_LEN;

    *offset += link_len;
    return LIBOSPF_OK;
}

static libospf_err_t spf_router_lsa_finish_links(const libospf_lsa_t *lsa,
                                                 size_t offset)
{
    return offset == lsa->body_len ? LIBOSPF_OK : LIBOSPF_ERR_BAD_LEN;
}

static libospf_err_t
spf_network_lsa_has_attached_router(const libospf_lsa_t *lsa,
                                    uint32_t router_id, int *attached)
{
    size_t offset;

    if (lsa->body == NULL || lsa->body_len < OSPF_V2_NETWORK_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (((lsa->body_len - OSPF_V2_NETWORK_LSA_BASE_LEN) % 4u) != 0u)
        return LIBOSPF_ERR_BAD_LEN;

    *attached = 0;
    for (offset = OSPF_V2_NETWORK_LSA_BASE_LEN; offset < lsa->body_len;
         offset += 4u) {
        if (spf_get_u32(lsa->body + offset) == router_id) {
            *attached = 1;
            break;
        }
    }

    return LIBOSPF_OK;
}

static size_t spf_find_router_index(const libospf_lsa_t **routers,
                                    size_t router_count, uint32_t router_id)
{
    size_t i;

    for (i = 0; i < router_count; i++) {
        if (routers[i]->id == router_id && routers[i]->adv_router == router_id)
            return i;
    }

    return router_count;
}

static size_t spf_find_network_index(const libospf_lsa_t **networks,
                                     size_t network_count,
                                     uint32_t link_state_id)
{
    size_t i;

    for (i = 0; i < network_count; i++) {
        if (networks[i]->id == link_state_id)
            return i;
    }

    return network_count;
}

static libospf_err_t
spf_router_lsa_find_p2p_link_data(const libospf_lsa_t *lsa,
                                  uint32_t peer_router_id, int *has_link,
                                  uint32_t *link_data)
{
    uint16_t links;
    size_t offset = OSPF_V2_ROUTER_LSA_BASE_LEN;
    size_t i;

    if (lsa->body == NULL || lsa->body_len < OSPF_V2_ROUTER_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    links = spf_get_u16(lsa->body + 2);
    *has_link = 0;
    for (i = 0; i < links; i++) {
        const uint8_t *link;
        libospf_err_t err = spf_router_lsa_next_link(lsa, &offset, &link);

        if (err != LIBOSPF_OK)
            return err;

        if (link[8] == OSPF_V2_ROUTER_LINK_TYPE_P2P &&
            spf_get_u32(link) == peer_router_id) {
            *has_link = 1;
            if (link_data != NULL)
                *link_data = spf_get_u32(link + 4);
            break;
        }
    }

    return LIBOSPF_OK;
}

static libospf_err_t
spf_router_lsa_find_transit_link_data(const libospf_lsa_t *lsa,
                                      uint32_t link_state_id, int *has_link,
                                      uint32_t *link_data)
{
    uint16_t links;
    size_t offset = OSPF_V2_ROUTER_LSA_BASE_LEN;
    size_t i;

    if (lsa->body == NULL || lsa->body_len < OSPF_V2_ROUTER_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    links = spf_get_u16(lsa->body + 2);
    *has_link = 0;
    for (i = 0; i < links; i++) {
        const uint8_t *link;
        libospf_err_t err = spf_router_lsa_next_link(lsa, &offset, &link);

        if (err != LIBOSPF_OK)
            return err;

        if (link[8] == OSPF_V2_ROUTER_LINK_TYPE_TRANSIT &&
            spf_get_u32(link) == link_state_id) {
            *has_link = 1;
            if (link_data != NULL)
                *link_data = spf_get_u32(link + 4);
            break;
        }
    }

    return LIBOSPF_OK;
}

static libospf_err_t
spf_compute_distances(const libospf_lsa_t **routers, size_t router_count,
                      const libospf_lsa_t **networks, size_t network_count,
                      uint32_t root_router_id, uint32_t *router_distances,
                      uint32_t *network_distances, size_t *router_parent,
                      size_t *network_parent, uint32_t *router_first_hop,
                      uint32_t *network_first_hop)
{
    int *done;
    size_t total = router_count + network_count;
    size_t root;
    size_t i;

    root = spf_find_router_index(routers, router_count, root_router_id);
    for (i = 0; i < router_count; i++)
        router_distances[i] = UINT32_MAX;
    for (i = 0; i < network_count; i++)
        network_distances[i] = UINT32_MAX;
    for (i = 0; i < router_count; i++) {
        router_parent[i] = total;
        router_first_hop[i] = 0u;
    }
    for (i = 0; i < network_count; i++) {
        network_parent[i] = total;
        network_first_hop[i] = 0u;
    }

    if (root == router_count)
        return LIBOSPF_OK;

    done = libospf_calloc(total, sizeof(*done));
    if (done == NULL)
        return LIBOSPF_ERR_NOMEM;

    router_distances[root] = 0u;
    for (;;) {
        size_t v = total;
        uint32_t best = UINT32_MAX;

        for (i = 0; i < router_count; i++) {
            if (!done[i] && router_distances[i] < best) {
                best = router_distances[i];
                v = i;
            }
        }
        for (i = 0; i < network_count; i++) {
            size_t index = router_count + i;

            if (!done[index] && network_distances[i] < best) {
                best = network_distances[i];
                v = index;
            }
        }

        if (v == total)
            break;

        done[v] = 1;

        if (v < router_count) {
            const libospf_lsa_t *lsa = routers[v];
            uint16_t links;
            size_t offset = OSPF_V2_ROUTER_LSA_BASE_LEN;

            if (lsa->body == NULL ||
                lsa->body_len < OSPF_V2_ROUTER_LSA_BASE_LEN) {
                libospf_free(done);
                return LIBOSPF_ERR_BAD_LEN;
            }

            links = spf_get_u16(lsa->body + 2);
            for (i = 0; i < links; i++) {
                const uint8_t *link;
                uint16_t metric;
                libospf_err_t err =
                    spf_router_lsa_next_link(lsa, &offset, &link);

                if (err != LIBOSPF_OK) {
                    libospf_free(done);
                    return err;
                }

                metric = spf_get_u16(link + 10);
                if (link[8] == OSPF_V2_ROUTER_LINK_TYPE_P2P) {
                    size_t w = spf_find_router_index(
                        routers, router_count, spf_get_u32(link));
                    int reverse = 0;
                    uint32_t reverse_link_data = 0u;

                    if (w == router_count || done[w])
                        continue;

                    err = spf_router_lsa_find_p2p_link_data(
                        routers[w], lsa->id, &reverse, &reverse_link_data);
                    if (err != LIBOSPF_OK) {
                        libospf_free(done);
                        return err;
                    }
                    if (!reverse)
                        continue;

                    if (UINT32_MAX - best >= metric &&
                        best + metric < router_distances[w]) {
                        router_distances[w] = best + metric;
                        router_parent[w] = v;
                        router_first_hop[w] =
                            v == root ? reverse_link_data
                                      : router_first_hop[v];
                    }
                } else if (link[8] == OSPF_V2_ROUTER_LINK_TYPE_TRANSIT) {
                    size_t w = spf_find_network_index(
                        networks, network_count, spf_get_u32(link));
                    int attached = 0;

                    if (w == network_count || done[router_count + w])
                        continue;

                    err = spf_network_lsa_has_attached_router(
                        networks[w], lsa->id, &attached);
                    if (err != LIBOSPF_OK) {
                        libospf_free(done);
                        return err;
                    }
                    if (!attached)
                        continue;

                    if (UINT32_MAX - best >= metric &&
                        best + metric < network_distances[w]) {
                        network_distances[w] = best + metric;
                        network_parent[w] = v;
                        network_first_hop[w] =
                            v == root ? spf_get_u32(link)
                                      : router_first_hop[v];
                    }
                }
            }

            if (spf_router_lsa_finish_links(lsa, offset) != LIBOSPF_OK) {
                libospf_free(done);
                return LIBOSPF_ERR_BAD_LEN;
            }
        } else {
            size_t n = v - router_count;
            const libospf_lsa_t *lsa = networks[n];
            size_t offset;

            if (lsa->body == NULL ||
                lsa->body_len < OSPF_V2_NETWORK_LSA_BASE_LEN ||
                ((lsa->body_len - OSPF_V2_NETWORK_LSA_BASE_LEN) % 4u) != 0u) {
                libospf_free(done);
                return LIBOSPF_ERR_BAD_LEN;
            }

            for (offset = OSPF_V2_NETWORK_LSA_BASE_LEN;
                 offset < lsa->body_len; offset += 4u) {
                uint32_t router_id = spf_get_u32(lsa->body + offset);
                size_t w =
                    spf_find_router_index(routers, router_count, router_id);
                int reverse = 0;
                uint32_t reverse_link_data = 0u;
                libospf_err_t err;

                if (w == router_count || done[w])
                    continue;

                err = spf_router_lsa_find_transit_link_data(
                    routers[w], lsa->id, &reverse, &reverse_link_data);
                if (err != LIBOSPF_OK) {
                    libospf_free(done);
                    return err;
                }
                if (reverse && best < router_distances[w]) {
                    router_distances[w] = best;
                    router_parent[w] = v;
                    router_first_hop[w] =
                        network_parent[n] == root ? reverse_link_data
                                                  : network_first_hop[n];
                }
            }
        }
    }

    libospf_free(done);
    return LIBOSPF_OK;
}

static libospf_err_t spf_count_router_routes(const libospf_lsa_t *lsa,
                                             size_t *count)
{
    uint16_t links;
    size_t offset = OSPF_V2_ROUTER_LSA_BASE_LEN;
    size_t i;
    size_t route_count = 0;

    if (lsa->body == NULL || lsa->body_len < OSPF_V2_ROUTER_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    links = spf_get_u16(lsa->body + 2);

    for (i = 0; i < links; i++) {
        const uint8_t *link;
        libospf_err_t err = spf_router_lsa_next_link(lsa, &offset, &link);

        if (err != LIBOSPF_OK)
            return err;

        if (link[8] == OSPF_V2_ROUTER_LINK_TYPE_STUB)
            route_count++;
    }

    if (spf_router_lsa_finish_links(lsa, offset) != LIBOSPF_OK)
        return LIBOSPF_ERR_BAD_LEN;

    *count = route_count;
    return LIBOSPF_OK;
}

static libospf_err_t spf_append_router_routes(ospf_spf_impl_t *impl,
                                              const libospf_lsa_t *lsa,
                                              uint32_t base_cost,
                                              uint32_t first_hop)
{
    uint16_t links = spf_get_u16(lsa->body + 2);
    size_t offset = OSPF_V2_ROUTER_LSA_BASE_LEN;
    size_t i;

    for (i = 0; i < links; i++) {
        const uint8_t *link;
        libospf_err_t err = spf_router_lsa_next_link(lsa, &offset, &link);
        uint32_t network;
        uint32_t mask;
        uint8_t prefix_len;
        libospf_route_t *route;

        if (err != LIBOSPF_OK)
            return err;

        if (link[8] != OSPF_V2_ROUTER_LINK_TYPE_STUB)
            continue;

        network = spf_get_u32(link);
        mask = spf_get_u32(link + 4);
        if (!spf_mask_prefix_len(mask, &prefix_len))
            continue;

        route = &impl->routes[impl->route_count++];
        memset(route, 0, sizeof(*route));
        spf_ipv4_set(&route->prefix, network & mask);
        spf_ipv4_set(&route->mask, mask);
        route->prefix_len = prefix_len;
        spf_ipv4_set(&route->next_hop, first_hop);
        route->metric = base_cost + spf_get_u16(link + 10);
        route->adv_router = lsa->adv_router;
        route->path_type = LIBOSPF_ROUTE_PATH_INTRA_AREA;
    }

    return spf_router_lsa_finish_links(lsa, offset);
}

static libospf_err_t
spf_append_network_route(ospf_spf_impl_t *impl, const libospf_lsa_t *network_lsa,
                         uint32_t cost, uint32_t first_hop)
{
    uint32_t mask;
    uint8_t prefix_len;
    libospf_route_t *route;

    mask = spf_get_u32(network_lsa->body);
    if (!spf_mask_prefix_len(mask, &prefix_len))
        return LIBOSPF_OK;

    route = &impl->routes[impl->route_count++];
    memset(route, 0, sizeof(*route));
    spf_ipv4_set(&route->prefix, network_lsa->id & mask);
    spf_ipv4_set(&route->mask, mask);
    route->prefix_len = prefix_len;
    spf_ipv4_set(&route->next_hop, first_hop);
    route->metric = cost;
    route->adv_router = network_lsa->adv_router;
    route->path_type = LIBOSPF_ROUTE_PATH_INTRA_AREA;

    return LIBOSPF_OK;
}

static uint32_t spf_route_addr_u32(const libospf_addr_t *addr)
{
    return ((uint32_t)addr->bytes.ipv4[0] << 24) |
           ((uint32_t)addr->bytes.ipv4[1] << 16) |
           ((uint32_t)addr->bytes.ipv4[2] << 8) |
           (uint32_t)addr->bytes.ipv4[3];
}

static int spf_route_exists(const ospf_spf_impl_t *impl, uint32_t prefix,
                            uint32_t mask)
{
    size_t i;

    for (i = 0; i < impl->route_count; i++) {
        const libospf_route_t *route = &impl->routes[i];

        if (route->prefix.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
            route->mask.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
            spf_route_addr_u32(&route->prefix) == prefix &&
            spf_route_addr_u32(&route->mask) == mask)
            return 1;
    }

    return 0;
}

static libospf_err_t spf_summary_lsa_route_fields(const libospf_lsa_t *lsa,
                                                  uint32_t *prefix,
                                                  uint32_t *mask,
                                                  uint8_t *prefix_len,
                                                  uint32_t *metric)
{
    if (lsa->body == NULL || lsa->body_len != OSPF_V2_SUMMARY_LSA_BODY_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    *mask = spf_get_u32(lsa->body);
    if (!spf_mask_prefix_len(*mask, prefix_len))
        return LIBOSPF_ERR_NOT_FOUND;

    *prefix = lsa->id & *mask;
    *metric = ((uint32_t)lsa->body[5] << 16) |
              ((uint32_t)lsa->body[6] << 8) | (uint32_t)lsa->body[7];
    return LIBOSPF_OK;
}

static libospf_err_t
spf_asbr_summary_lsa_route_fields(const libospf_lsa_t *lsa, uint32_t *metric)
{
    if (lsa->body == NULL || lsa->body_len != OSPF_V2_SUMMARY_LSA_BODY_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (spf_get_u32(lsa->body) != 0u)
        return LIBOSPF_ERR_BAD_LEN;

    *metric = ((uint32_t)lsa->body[5] << 16) |
              ((uint32_t)lsa->body[6] << 8) | (uint32_t)lsa->body[7];
    return LIBOSPF_OK;
}

static libospf_err_t spf_append_summary_route(ospf_spf_impl_t *impl,
                                              const libospf_lsa_t *lsa)
{
    uint32_t prefix;
    uint32_t mask;
    uint32_t metric;
    uint8_t prefix_len;
    libospf_route_t *route;
    libospf_err_t err;

    err = spf_summary_lsa_route_fields(lsa, &prefix, &mask, &prefix_len,
                                       &metric);
    if (err == LIBOSPF_ERR_NOT_FOUND)
        return LIBOSPF_OK;
    if (err != LIBOSPF_OK)
        return err;

    if (spf_route_exists(impl, prefix, mask))
        return LIBOSPF_OK;

    route = &impl->routes[impl->route_count++];
    memset(route, 0, sizeof(*route));
    spf_ipv4_set(&route->prefix, prefix);
    spf_ipv4_set(&route->mask, mask);
    route->prefix_len = prefix_len;
    spf_ipv4_set(&route->next_hop, 0u);
    route->metric = metric;
    route->adv_router = lsa->adv_router;
    route->path_type = LIBOSPF_ROUTE_PATH_INTER_AREA;

    return LIBOSPF_OK;
}

static size_t spf_find_route_index(const ospf_spf_impl_t *impl,
                                   uint32_t prefix, uint32_t mask)
{
    size_t i;

    for (i = 0; i < impl->route_count; i++) {
        const libospf_route_t *route = &impl->routes[i];

        if (route->prefix.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
            route->mask.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
            spf_route_addr_u32(&route->prefix) == prefix &&
            spf_route_addr_u32(&route->mask) == mask)
            return i;
    }

    return impl->route_count;
}

static int spf_path_type_is_external(libospf_route_path_type_t path_type)
{
    return path_type == LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1 ||
           path_type == LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2 ||
           path_type == LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL;
}

static libospf_err_t
spf_external_lsa_route_fields(const libospf_lsa_t *lsa, uint32_t *prefix,
                              uint32_t *mask, uint8_t *prefix_len,
                              uint32_t *metric,
                              libospf_route_path_type_t *path_type,
                              int *type2_metric)
{
    if (lsa->body == NULL ||
        lsa->body_len < OSPF_V2_EXTERNAL_LSA_MIN_BODY_LEN ||
        ((lsa->body_len - OSPF_V2_EXTERNAL_LSA_MIN_BODY_LEN) % 12u) != 0u)
        return LIBOSPF_ERR_BAD_LEN;

    *mask = spf_get_u32(lsa->body);
    if (!spf_mask_prefix_len(*mask, prefix_len))
        return LIBOSPF_ERR_NOT_FOUND;

    *prefix = lsa->id & *mask;
    *metric = ((uint32_t)lsa->body[5] << 16) |
              ((uint32_t)lsa->body[6] << 8) | (uint32_t)lsa->body[7];
    *type2_metric = (lsa->body[4] & OSPF_V2_EXTERNAL_TYPE2_FLAG) != 0u;
    if (lsa->type == LIBOSPF_LSA_NSSA) {
        *path_type = LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL;
    } else {
        *path_type = *type2_metric ? LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2
                                   : LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1;
    }
    return LIBOSPF_OK;
}

static libospf_err_t
spf_resolve_asbr(const libospf_lsa_t **routers, size_t router_count,
                 const libospf_lsa_t **asbr_summaries,
                 size_t asbr_summary_count, const uint32_t *router_distances,
                 const uint32_t *router_first_hop, uint32_t asbr,
                 int allow_asbr_summary, uint32_t *cost,
                 uint32_t *first_hop, int *reachable)
{
    size_t router_index;
    size_t i;
    uint32_t best_cost = UINT32_MAX;
    uint32_t best_adv_router = UINT32_MAX;
    uint32_t best_first_hop = 0;

    *reachable = 0;
    router_index = spf_find_router_index(routers, router_count, asbr);
    if (router_index != router_count &&
        router_distances[router_index] != UINT32_MAX) {
        *cost = router_distances[router_index];
        *first_hop = router_first_hop[router_index];
        *reachable = 1;
        return LIBOSPF_OK;
    }

    if (!allow_asbr_summary)
        return LIBOSPF_OK;

    for (i = 0; i < asbr_summary_count; i++) {
        uint32_t summary_metric;
        size_t abr_index;
        libospf_err_t err;

        err = spf_asbr_summary_lsa_route_fields(asbr_summaries[i],
                                                &summary_metric);
        if (err != LIBOSPF_OK)
            return err;
        if (asbr_summaries[i]->id != asbr)
            continue;

        abr_index = spf_find_router_index(routers, router_count,
                                          asbr_summaries[i]->adv_router);
        if (abr_index == router_count ||
            router_distances[abr_index] == UINT32_MAX)
            continue;
        if (UINT32_MAX - router_distances[abr_index] < summary_metric)
            continue;

        uint32_t candidate_cost = router_distances[abr_index] + summary_metric;
        uint32_t candidate_adv_router = asbr_summaries[i]->adv_router;
        uint32_t candidate_first_hop = router_first_hop[abr_index];

        if (candidate_cost < best_cost ||
            (candidate_cost == best_cost &&
             (candidate_adv_router < best_adv_router ||
              (candidate_adv_router == best_adv_router &&
               candidate_first_hop < best_first_hop)))) {
            best_cost = candidate_cost;
            best_adv_router = candidate_adv_router;
            best_first_hop = router_first_hop[abr_index];
        }
    }

    if (best_cost != UINT32_MAX) {
        *cost = best_cost;
        *first_hop = best_first_hop;
        *reachable = 1;
    }

    return LIBOSPF_OK;
}

static int
spf_external_route_is_better(const libospf_route_t *current,
                             libospf_route_path_type_t path_type,
                             int type2_metric, uint32_t metric,
                             uint32_t asbr_cost, uint32_t adv_router,
                             uint32_t first_hop, int current_type2_metric,
                             uint32_t current_asbr_cost,
                             uint32_t current_first_hop)
{
    if (current_type2_metric && !type2_metric)
        return 1;
    if (!current_type2_metric && type2_metric)
        return 0;

    if (current_type2_metric && type2_metric && metric == current->metric &&
        asbr_cost != current_asbr_cost)
        return asbr_cost < current_asbr_cost;

    if (path_type == current->path_type &&
        type2_metric == current_type2_metric && metric == current->metric) {
        if (asbr_cost != current_asbr_cost)
            return asbr_cost < current_asbr_cost;
        if (adv_router != current->adv_router)
            return adv_router < current->adv_router;
        return first_hop < current_first_hop;
    }

    return metric < current->metric;
}

static libospf_err_t
spf_append_external_route(ospf_spf_impl_t *impl, const libospf_lsa_t *lsa,
                          const libospf_lsa_t **routers, size_t router_count,
                          const libospf_lsa_t **asbr_summaries,
                          size_t asbr_summary_count,
                          const uint32_t *router_distances,
                          const uint32_t *router_first_hop)
{
    uint32_t prefix;
    uint32_t mask;
    uint32_t external_metric;
    uint32_t asbr_cost;
    uint32_t first_hop;
    uint32_t route_metric;
    uint32_t current_asbr_cost;
    uint32_t current_first_hop;
    uint8_t prefix_len;
    libospf_route_path_type_t path_type;
    libospf_route_t *route;
    size_t route_index;
    int reachable;
    int type2_metric;
    libospf_err_t err;

    err = spf_external_lsa_route_fields(lsa, &prefix, &mask, &prefix_len,
                                        &external_metric, &path_type,
                                        &type2_metric);
    if (err == LIBOSPF_ERR_NOT_FOUND)
        return LIBOSPF_OK;
    if (err != LIBOSPF_OK)
        return err;

    err = spf_resolve_asbr(routers, router_count, asbr_summaries,
                           asbr_summary_count, router_distances,
                           router_first_hop, lsa->adv_router,
                           lsa->type != LIBOSPF_LSA_NSSA, &asbr_cost,
                           &first_hop, &reachable);
    if (err != LIBOSPF_OK)
        return err;
    if (!reachable)
        return LIBOSPF_OK;

    if (!type2_metric) {
        if (UINT32_MAX - asbr_cost < external_metric)
            return LIBOSPF_OK;
        route_metric = asbr_cost + external_metric;
    } else {
        route_metric = external_metric;
    }

    route_index = spf_find_route_index(impl, prefix, mask);
    if (route_index != impl->route_count) {
        route = &impl->routes[route_index];
        if (!spf_path_type_is_external(route->path_type))
            return LIBOSPF_OK;
        current_asbr_cost = UINT32_MAX;
        current_first_hop = 0u;
        if (route_metric == route->metric) {
            err = spf_resolve_asbr(routers, router_count, asbr_summaries,
                                   asbr_summary_count, router_distances,
                                   router_first_hop, route->adv_router,
                                   route->path_type !=
                                       LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL,
                                   &current_asbr_cost, &current_first_hop,
                                   &reachable);
            if (err != LIBOSPF_OK)
                return err;
            if (!reachable)
                return LIBOSPF_OK;
        }
        if (!spf_external_route_is_better(
                route, path_type, type2_metric, route_metric, asbr_cost,
                lsa->adv_router, first_hop,
                impl->route_external_type2[route_index], current_asbr_cost,
                current_first_hop))
            return LIBOSPF_OK;
    } else {
        route = &impl->routes[impl->route_count++];
    }

    memset(route, 0, sizeof(*route));
    spf_ipv4_set(&route->prefix, prefix);
    spf_ipv4_set(&route->mask, mask);
    route->prefix_len = prefix_len;
    spf_ipv4_set(&route->next_hop, first_hop);
    route->metric = route_metric;
    route->adv_router = lsa->adv_router;
    route->path_type = path_type;
    impl->route_external_type2[route_index] = type2_metric;

    return LIBOSPF_OK;
}

static int spf_lsa_is_v3_area_router_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_3 &&
           lsa->type == LIBOSPF_LSA_ROUTER &&
           lsa->scope == LIBOSPF_LSA_SCOPE_AREA;
}

static int spf_lsa_is_v3_area_network_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_3 &&
           lsa->type == LIBOSPF_LSA_NETWORK &&
           lsa->scope == LIBOSPF_LSA_SCOPE_AREA;
}

static int spf_lsa_is_v3_link_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_3 &&
           lsa->type == LIBOSPF_LSA_V3_LINK &&
           lsa->scope == LIBOSPF_LSA_SCOPE_LINK;
}

static int spf_lsa_is_v3_area_intra_prefix_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_3 &&
           lsa->type == LIBOSPF_LSA_V3_INTRA_AREA_PREFIX &&
           lsa->scope == LIBOSPF_LSA_SCOPE_AREA;
}

static size_t spf_v3_find_router_index(const libospf_lsa_t **routers,
                                       size_t router_count,
                                       uint32_t router_id)
{
    size_t i;

    for (i = 0; i < router_count; i++) {
        if (routers[i]->adv_router == router_id)
            return i;
    }

    return router_count;
}

static size_t spf_v3_find_router_ref_index(const libospf_lsa_t **routers,
                                           size_t router_count, uint32_t id,
                                           uint32_t adv_router)
{
    size_t i;

    for (i = 0; i < router_count; i++) {
        if (routers[i]->id == id && routers[i]->adv_router == adv_router)
            return i;
    }

    return router_count;
}

static size_t spf_v3_find_network_index(const libospf_lsa_t **networks,
                                        size_t network_count, uint32_t id,
                                        uint32_t adv_router)
{
    size_t i;

    for (i = 0; i < network_count; i++) {
        if (networks[i]->id == id && networks[i]->adv_router == adv_router)
            return i;
    }

    return network_count;
}

static size_t spf_v3_find_link_lsa_index(const libospf_lsa_t **links,
                                         size_t link_count,
                                         uint32_t interface_id,
                                         uint32_t adv_router)
{
    size_t i;

    for (i = 0; i < link_count; i++) {
        if (links[i]->id == interface_id && links[i]->adv_router == adv_router)
            return i;
    }

    return link_count;
}

static libospf_err_t spf_v3_prefix_bytes(uint8_t prefix_len,
                                         size_t *prefix_bytes)
{
    if (prefix_len > 128u)
        return LIBOSPF_ERR_BAD_LEN;

    *prefix_bytes = (((size_t)prefix_len + 31u) / 32u) * 4u;
    return LIBOSPF_OK;
}

static libospf_err_t spf_v3_prefix_entry_next(const uint8_t *body,
                                              size_t body_len, size_t *offset,
                                              const uint8_t **entry)
{
    size_t prefix_bytes;
    libospf_err_t err;

    if (*offset > body_len ||
        body_len - *offset < OSPF_V3_PREFIX_ENTRY_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    err = spf_v3_prefix_bytes(body[*offset], &prefix_bytes);
    if (err != LIBOSPF_OK)
        return err;

    if (body_len - *offset < OSPF_V3_PREFIX_ENTRY_BASE_LEN + prefix_bytes)
        return LIBOSPF_ERR_BAD_LEN;

    *entry = body + *offset;
    *offset += OSPF_V3_PREFIX_ENTRY_BASE_LEN + prefix_bytes;
    return LIBOSPF_OK;
}

static int spf_v3_intra_prefix_ref_type_valid(uint16_t ref_type)
{
    return ref_type == OSPF_V3_ROUTER_LSA_RAW_TYPE ||
           ref_type == OSPF_V3_NETWORK_LSA_RAW_TYPE;
}

static libospf_err_t spf_v3_link_lsa_validate_prefixes(
    const libospf_lsa_t *lsa)
{
    uint32_t prefix_count;
    size_t offset = OSPF_V3_LINK_LSA_BASE_LEN;
    size_t i;

    if (lsa->body == NULL || lsa->body_len < OSPF_V3_LINK_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    prefix_count = spf_get_u32(lsa->body + 20);
    for (i = 0; i < prefix_count; i++) {
        const uint8_t *entry;
        libospf_err_t err =
            spf_v3_prefix_entry_next(lsa->body, lsa->body_len, &offset,
                                     &entry);

        if (err != LIBOSPF_OK)
            return err;
    }

    return offset == lsa->body_len ? LIBOSPF_OK : LIBOSPF_ERR_BAD_LEN;
}

static libospf_err_t spf_v3_resolve_next_hop(
    libospf_addr_t *next_hop, const libospf_lsa_t **links, size_t link_count,
    uint32_t first_hop_router, uint32_t first_hop_interface, int *resolved)
{
    size_t link_index;
    const libospf_lsa_t *link_lsa;
    libospf_err_t err;

    spf_ipv6_zero(next_hop);
    *resolved = 1;
    if (first_hop_router == 0u || first_hop_interface == 0u)
        return LIBOSPF_OK;

    link_index = spf_v3_find_link_lsa_index(links, link_count,
                                            first_hop_interface,
                                            first_hop_router);
    if (link_index == link_count) {
        *resolved = 0;
        return LIBOSPF_OK;
    }

    link_lsa = links[link_index];
    err = spf_v3_link_lsa_validate_prefixes(link_lsa);
    if (err != LIBOSPF_OK)
        return err;

    memcpy(next_hop->bytes.ipv6, link_lsa->body + 4, 16u);
    return LIBOSPF_OK;
}

static libospf_err_t
spf_v3_router_lsa_next_link(const libospf_lsa_t *lsa, size_t *offset,
                            const uint8_t **link)
{
    if (lsa->body == NULL || lsa->body_len < OSPF_V3_ROUTER_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (*offset > lsa->body_len ||
        lsa->body_len - *offset < OSPF_V3_ROUTER_LSA_LINK_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    *link = lsa->body + *offset;
    *offset += OSPF_V3_ROUTER_LSA_LINK_LEN;
    return LIBOSPF_OK;
}

static libospf_err_t
spf_v3_router_lsa_finish_links(const libospf_lsa_t *lsa, size_t offset)
{
    return offset == lsa->body_len ? LIBOSPF_OK : LIBOSPF_ERR_BAD_LEN;
}

static libospf_err_t spf_v3_router_lsa_validate(const libospf_lsa_t *lsa)
{
    size_t offset = OSPF_V3_ROUTER_LSA_BASE_LEN;

    if (lsa->body == NULL || lsa->body_len < OSPF_V3_ROUTER_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    while (offset < lsa->body_len) {
        const uint8_t *link;
        libospf_err_t err =
            spf_v3_router_lsa_next_link(lsa, &offset, &link);

        if (err != LIBOSPF_OK)
            return err;
    }

    return spf_v3_router_lsa_finish_links(lsa, offset);
}

static libospf_err_t spf_v3_router_lsa_find_p2p_link(
    const libospf_lsa_t *lsa, uint32_t peer_router_id,
    uint32_t peer_interface_id, int *has_link, uint32_t *interface_id)
{
    size_t offset = OSPF_V3_ROUTER_LSA_BASE_LEN;

    *has_link = 0;
    while (offset < lsa->body_len) {
        const uint8_t *link;
        libospf_err_t err =
            spf_v3_router_lsa_next_link(lsa, &offset, &link);

        if (err != LIBOSPF_OK)
            return err;

        if (link[0] == OSPF_V3_ROUTER_LINK_TYPE_P2P &&
            spf_get_u32(link + 12) == peer_router_id &&
            spf_get_u32(link + 8) == peer_interface_id) {
            *has_link = 1;
            if (interface_id != NULL)
                *interface_id = spf_get_u32(link + 4);
        }
    }

    return spf_v3_router_lsa_finish_links(lsa, offset);
}

static libospf_err_t spf_v3_router_lsa_find_transit_link(
    const libospf_lsa_t *lsa, uint32_t network_id, uint32_t network_adv_router,
    int *has_link, uint32_t *interface_id)
{
    size_t offset = OSPF_V3_ROUTER_LSA_BASE_LEN;

    *has_link = 0;
    while (offset < lsa->body_len) {
        const uint8_t *link;
        libospf_err_t err =
            spf_v3_router_lsa_next_link(lsa, &offset, &link);

        if (err != LIBOSPF_OK)
            return err;

        if (link[0] == OSPF_V3_ROUTER_LINK_TYPE_TRANSIT &&
            spf_get_u32(link + 8) == network_id &&
            spf_get_u32(link + 12) == network_adv_router) {
            *has_link = 1;
            if (interface_id != NULL)
                *interface_id = spf_get_u32(link + 4);
        }
    }

    return spf_v3_router_lsa_finish_links(lsa, offset);
}

static libospf_err_t
spf_v3_network_lsa_has_attached_router(const libospf_lsa_t *lsa,
                                       uint32_t router_id, int *attached)
{
    size_t offset;

    if (lsa->body == NULL || lsa->body_len < OSPF_V3_NETWORK_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (((lsa->body_len - OSPF_V3_NETWORK_LSA_BASE_LEN) % 4u) != 0u)
        return LIBOSPF_ERR_BAD_LEN;

    *attached = 0;
    for (offset = OSPF_V3_NETWORK_LSA_BASE_LEN; offset < lsa->body_len;
         offset += 4u) {
        if (spf_get_u32(lsa->body + offset) == router_id) {
            *attached = 1;
            break;
        }
    }

    return LIBOSPF_OK;
}

static libospf_err_t spf_v3_network_lsa_validate(const libospf_lsa_t *lsa)
{
    if (lsa->body == NULL || lsa->body_len < OSPF_V3_NETWORK_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (((lsa->body_len - OSPF_V3_NETWORK_LSA_BASE_LEN) % 4u) != 0u)
        return LIBOSPF_ERR_BAD_LEN;

    return LIBOSPF_OK;
}

static libospf_err_t spf_v3_compute_distances(
    const libospf_lsa_t **routers, size_t router_count,
    const libospf_lsa_t **networks, size_t network_count,
    uint32_t root_router_id, uint32_t *router_distances,
    uint32_t *network_distances, size_t *router_parent,
    size_t *network_parent, uint32_t *router_first_hop_router,
    uint32_t *router_first_hop_interface,
    uint32_t *network_first_hop_router,
    uint32_t *network_first_hop_interface)
{
    int *done;
    size_t total = router_count + network_count;
    size_t root;
    size_t i;

    root = spf_v3_find_router_index(routers, router_count, root_router_id);
    for (i = 0; i < router_count; i++) {
        router_distances[i] = UINT32_MAX;
        router_parent[i] = total;
        router_first_hop_router[i] = 0u;
        router_first_hop_interface[i] = 0u;
    }
    for (i = 0; i < network_count; i++) {
        network_distances[i] = UINT32_MAX;
        network_parent[i] = total;
        network_first_hop_router[i] = 0u;
        network_first_hop_interface[i] = 0u;
    }

    if (root == router_count)
        return LIBOSPF_OK;

    done = libospf_calloc(total, sizeof(*done));
    if (done == NULL)
        return LIBOSPF_ERR_NOMEM;

    router_distances[root] = 0u;
    for (;;) {
        size_t v = total;
        uint32_t best = UINT32_MAX;

        for (i = 0; i < router_count; i++) {
            if (!done[i] && router_distances[i] < best) {
                best = router_distances[i];
                v = i;
            }
        }
        for (i = 0; i < network_count; i++) {
            size_t index = router_count + i;

            if (!done[index] && network_distances[i] < best) {
                best = network_distances[i];
                v = index;
            }
        }

        if (v == total)
            break;

        done[v] = 1;

        if (v < router_count) {
            const libospf_lsa_t *lsa = routers[v];
            size_t offset = OSPF_V3_ROUTER_LSA_BASE_LEN;

            if (lsa->body == NULL ||
                lsa->body_len < OSPF_V3_ROUTER_LSA_BASE_LEN) {
                libospf_free(done);
                return LIBOSPF_ERR_BAD_LEN;
            }

            while (offset < lsa->body_len) {
                const uint8_t *link;
                uint16_t metric;
                libospf_err_t err =
                    spf_v3_router_lsa_next_link(lsa, &offset, &link);

                if (err != LIBOSPF_OK) {
                    libospf_free(done);
                    return err;
                }

                metric = spf_get_u16(link + 2);
                if (link[0] == OSPF_V3_ROUTER_LINK_TYPE_P2P) {
                    uint32_t peer_router_id = spf_get_u32(link + 12);
                    uint32_t peer_interface_id = spf_get_u32(link + 8);
                    uint32_t local_interface_id = spf_get_u32(link + 4);
                    size_t w = spf_v3_find_router_index(
                        routers, router_count, peer_router_id);
                    int reverse = 0;
                    uint32_t reverse_interface_id = 0u;

                    if (w == router_count || done[w])
                        continue;

                    err = spf_v3_router_lsa_find_p2p_link(
                        routers[w], lsa->adv_router, local_interface_id,
                        &reverse, &reverse_interface_id);
                    if (err != LIBOSPF_OK) {
                        libospf_free(done);
                        return err;
                    }
                    if (!reverse || reverse_interface_id != peer_interface_id)
                        continue;

                    if (UINT32_MAX - best >= metric &&
                        best + metric < router_distances[w]) {
                        router_distances[w] = best + metric;
                        router_parent[w] = v;
                        if (v == root) {
                            router_first_hop_router[w] = peer_router_id;
                            router_first_hop_interface[w] = peer_interface_id;
                        } else {
                            router_first_hop_router[w] =
                                router_first_hop_router[v];
                            router_first_hop_interface[w] =
                                router_first_hop_interface[v];
                        }
                    }
                } else if (link[0] == OSPF_V3_ROUTER_LINK_TYPE_TRANSIT) {
                    uint32_t network_id = spf_get_u32(link + 8);
                    uint32_t network_adv_router = spf_get_u32(link + 12);
                    size_t w = spf_v3_find_network_index(
                        networks, network_count, network_id,
                        network_adv_router);
                    int attached = 0;

                    if (w == network_count || done[router_count + w])
                        continue;

                    err = spf_v3_network_lsa_has_attached_router(
                        networks[w], lsa->adv_router, &attached);
                    if (err != LIBOSPF_OK) {
                        libospf_free(done);
                        return err;
                    }
                    if (!attached)
                        continue;

                    if (UINT32_MAX - best >= metric &&
                        best + metric < network_distances[w]) {
                        network_distances[w] = best + metric;
                        network_parent[w] = v;
                        if (v == root) {
                            network_first_hop_router[w] = 0u;
                            network_first_hop_interface[w] = 0u;
                        } else {
                            network_first_hop_router[w] =
                                router_first_hop_router[v];
                            network_first_hop_interface[w] =
                                router_first_hop_interface[v];
                        }
                    }
                }
            }

            if (spf_v3_router_lsa_finish_links(lsa, offset) != LIBOSPF_OK) {
                libospf_free(done);
                return LIBOSPF_ERR_BAD_LEN;
            }
        } else {
            size_t n = v - router_count;
            const libospf_lsa_t *lsa = networks[n];
            size_t offset;

            if (lsa->body == NULL ||
                lsa->body_len < OSPF_V3_NETWORK_LSA_BASE_LEN ||
                ((lsa->body_len - OSPF_V3_NETWORK_LSA_BASE_LEN) % 4u) != 0u) {
                libospf_free(done);
                return LIBOSPF_ERR_BAD_LEN;
            }

            for (offset = OSPF_V3_NETWORK_LSA_BASE_LEN;
                 offset < lsa->body_len; offset += 4u) {
                uint32_t router_id = spf_get_u32(lsa->body + offset);
                size_t w =
                    spf_v3_find_router_index(routers, router_count, router_id);
                int reverse = 0;
                uint32_t interface_id = 0u;
                libospf_err_t err;

                if (w == router_count || done[w])
                    continue;

                err = spf_v3_router_lsa_find_transit_link(
                    routers[w], lsa->id, lsa->adv_router, &reverse,
                    &interface_id);
                if (err != LIBOSPF_OK) {
                    libospf_free(done);
                    return err;
                }
                if (reverse && best < router_distances[w]) {
                    router_distances[w] = best;
                    router_parent[w] = v;
                    if (network_parent[n] == root) {
                        router_first_hop_router[w] = router_id;
                        router_first_hop_interface[w] = interface_id;
                    } else {
                        router_first_hop_router[w] =
                            network_first_hop_router[n];
                        router_first_hop_interface[w] =
                            network_first_hop_interface[n];
                    }
                }
            }
        }
    }

    libospf_free(done);
    return LIBOSPF_OK;
}

static libospf_err_t spf_v3_intra_prefix_ref_cost(
    const libospf_lsa_t *lsa, const libospf_lsa_t **routers,
    size_t router_count, const libospf_lsa_t **networks, size_t network_count,
    const uint32_t *router_distances, const uint32_t *network_distances,
    const uint32_t *router_first_hop_router,
    const uint32_t *router_first_hop_interface,
    const uint32_t *network_first_hop_router,
    const uint32_t *network_first_hop_interface, uint32_t *base_cost,
    uint32_t *first_hop_router, uint32_t *first_hop_interface, int *reachable)
{
    uint16_t ref_type;
    uint32_t ref_id;
    uint32_t ref_adv_router;

    if (lsa->body == NULL ||
        lsa->body_len < OSPF_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    ref_type = spf_get_u16(lsa->body + 2);
    ref_id = spf_get_u32(lsa->body + 4);
    ref_adv_router = spf_get_u32(lsa->body + 8);
    *reachable = 0;

    if (!spf_v3_intra_prefix_ref_type_valid(ref_type))
        return LIBOSPF_ERR_BAD_LEN;

    if (ref_type == OSPF_V3_ROUTER_LSA_RAW_TYPE) {
        size_t router_index = spf_v3_find_router_ref_index(
            routers, router_count, ref_id, ref_adv_router);

        if (router_index == router_count ||
            router_distances[router_index] == UINT32_MAX)
            return LIBOSPF_OK;

        *base_cost = router_distances[router_index];
        *first_hop_router = router_first_hop_router[router_index];
        *first_hop_interface = router_first_hop_interface[router_index];
        *reachable = 1;
    } else if (ref_type == OSPF_V3_NETWORK_LSA_RAW_TYPE) {
        size_t network_index = spf_v3_find_network_index(
            networks, network_count, ref_id, ref_adv_router);

        if (network_index == network_count ||
            network_distances[network_index] == UINT32_MAX)
            return LIBOSPF_OK;

        *base_cost = network_distances[network_index];
        *first_hop_router = network_first_hop_router[network_index];
        *first_hop_interface = network_first_hop_interface[network_index];
        *reachable = 1;
    }

    return LIBOSPF_OK;
}

static libospf_err_t spf_v3_count_intra_prefix_routes(
    const libospf_lsa_t *lsa, size_t *count)
{
    uint16_t prefix_count;
    size_t offset = OSPF_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN;
    size_t i;

    if (lsa->body == NULL ||
        lsa->body_len < OSPF_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN)
        return LIBOSPF_ERR_BAD_LEN;

    if (!spf_v3_intra_prefix_ref_type_valid(spf_get_u16(lsa->body + 2)))
        return LIBOSPF_ERR_BAD_LEN;

    prefix_count = spf_get_u16(lsa->body);
    for (i = 0; i < prefix_count; i++) {
        const uint8_t *entry;
        libospf_err_t err =
            spf_v3_prefix_entry_next(lsa->body, lsa->body_len, &offset,
                                     &entry);

        if (err != LIBOSPF_OK)
            return err;
    }

    if (offset != lsa->body_len)
        return LIBOSPF_ERR_BAD_LEN;

    *count = prefix_count;
    return LIBOSPF_OK;
}

static libospf_err_t spf_v3_append_intra_prefix_routes(
    ospf_spf_impl_t *impl, const libospf_lsa_t *lsa, uint32_t base_cost,
    uint32_t first_hop_router, uint32_t first_hop_interface,
    const libospf_lsa_t **links, size_t link_count)
{
    uint16_t prefix_count = spf_get_u16(lsa->body);
    size_t offset = OSPF_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN;
    size_t i;

    for (i = 0; i < prefix_count; i++) {
        const uint8_t *entry;
        size_t prefix_bytes;
        uint8_t prefix[16];
        uint32_t prefix_metric;
        libospf_addr_t next_hop;
        libospf_route_t *route;
        int next_hop_resolved = 0;
        libospf_err_t err =
            spf_v3_prefix_entry_next(lsa->body, lsa->body_len, &offset,
                                     &entry);

        if (err != LIBOSPF_OK)
            return err;

        err = spf_v3_prefix_bytes(entry[0], &prefix_bytes);
        if (err != LIBOSPF_OK)
            return err;

        memset(prefix, 0, sizeof(prefix));
        if (prefix_bytes != 0u)
            memcpy(prefix, entry + 4, prefix_bytes);

        prefix_metric = spf_get_u16(entry + 2);
        if (UINT32_MAX - base_cost < prefix_metric)
            continue;

        err = spf_v3_resolve_next_hop(&next_hop, links, link_count,
                                      first_hop_router, first_hop_interface,
                                      &next_hop_resolved);
        if (err != LIBOSPF_OK)
            return err;
        if (!next_hop_resolved)
            continue;

        route = &impl->routes[impl->route_count++];
        memset(route, 0, sizeof(*route));
        spf_ipv6_prefix_set(&route->prefix, prefix, entry[0]);
        spf_ipv6_mask_set(&route->mask, entry[0]);
        route->prefix_len = entry[0];
        route->metric = base_cost + prefix_metric;
        route->adv_router = lsa->adv_router;
        route->path_type = LIBOSPF_ROUTE_PATH_INTRA_AREA;
        route->next_hop = next_hop;
    }

    return offset == lsa->body_len ? LIBOSPF_OK : LIBOSPF_ERR_BAD_LEN;
}

static libospf_err_t spf_v3_validate_lsas(
    const libospf_lsa_t **routers, size_t router_count,
    const libospf_lsa_t **networks, size_t network_count,
    const libospf_lsa_t **links, size_t link_count,
    const libospf_lsa_t **prefixes, size_t prefix_count)
{
    size_t i;

    for (i = 0; i < router_count; i++) {
        libospf_err_t err = spf_v3_router_lsa_validate(routers[i]);

        if (err != LIBOSPF_OK)
            return err;
    }

    for (i = 0; i < network_count; i++) {
        libospf_err_t err = spf_v3_network_lsa_validate(networks[i]);

        if (err != LIBOSPF_OK)
            return err;
    }

    for (i = 0; i < link_count; i++) {
        libospf_err_t err = spf_v3_link_lsa_validate_prefixes(links[i]);

        if (err != LIBOSPF_OK)
            return err;
    }

    for (i = 0; i < prefix_count; i++) {
        size_t lsa_route_count = 0;
        libospf_err_t err =
            spf_v3_count_intra_prefix_routes(prefixes[i], &lsa_route_count);

        if (err != LIBOSPF_OK)
            return err;
    }

    return LIBOSPF_OK;
}

static libospf_err_t spf_run_v3(ospf_spf_impl_t *impl)
{
    const libospf_lsa_t **routers = NULL;
    const libospf_lsa_t **networks = NULL;
    const libospf_lsa_t **links = NULL;
    const libospf_lsa_t **prefixes = NULL;
    uint32_t *router_distances = NULL;
    uint32_t *network_distances = NULL;
    size_t *router_parent = NULL;
    size_t *network_parent = NULL;
    uint32_t *router_first_hop_router = NULL;
    uint32_t *router_first_hop_interface = NULL;
    uint32_t *network_first_hop_router = NULL;
    uint32_t *network_first_hop_interface = NULL;
    size_t router_count = 0;
    size_t network_count = 0;
    size_t link_count = 0;
    size_t prefix_count = 0;
    size_t route_capacity = 0;
    size_t i;
    libospf_err_t err = LIBOSPF_OK;

    for (i = 0; i < impl->snapshot_count; i++) {
        const libospf_lsa_t *lsa = impl->snapshot_items[i];

        if (spf_lsa_is_v3_area_router_lsa(lsa))
            router_count++;
        else if (spf_lsa_is_v3_area_network_lsa(lsa))
            network_count++;
        else if (spf_lsa_is_v3_link_lsa(lsa))
            link_count++;
        else if (spf_lsa_is_v3_area_intra_prefix_lsa(lsa))
            prefix_count++;
    }

    if (router_count != 0u) {
        routers = libospf_calloc(router_count, sizeof(*routers));
        router_distances =
            libospf_calloc(router_count, sizeof(*router_distances));
        router_parent = libospf_calloc(router_count, sizeof(*router_parent));
        router_first_hop_router =
            libospf_calloc(router_count, sizeof(*router_first_hop_router));
        router_first_hop_interface =
            libospf_calloc(router_count, sizeof(*router_first_hop_interface));
    }
    if (network_count != 0u) {
        networks = libospf_calloc(network_count, sizeof(*networks));
        network_distances =
            libospf_calloc(network_count, sizeof(*network_distances));
        network_parent =
            libospf_calloc(network_count, sizeof(*network_parent));
        network_first_hop_router =
            libospf_calloc(network_count, sizeof(*network_first_hop_router));
        network_first_hop_interface = libospf_calloc(
            network_count, sizeof(*network_first_hop_interface));
    }
    if (link_count != 0u)
        links = libospf_calloc(link_count, sizeof(*links));
    if (prefix_count != 0u)
        prefixes = libospf_calloc(prefix_count, sizeof(*prefixes));

    if ((router_count != 0u &&
         (routers == NULL || router_distances == NULL ||
          router_parent == NULL || router_first_hop_router == NULL ||
          router_first_hop_interface == NULL)) ||
        (network_count != 0u &&
         (networks == NULL || network_distances == NULL ||
          network_parent == NULL || network_first_hop_router == NULL ||
          network_first_hop_interface == NULL)) ||
        (link_count != 0u && links == NULL) ||
        (prefix_count != 0u && prefixes == NULL)) {
        err = LIBOSPF_ERR_NOMEM;
        goto cleanup;
    }

    router_count = 0;
    network_count = 0;
    link_count = 0;
    prefix_count = 0;
    for (i = 0; i < impl->snapshot_count; i++) {
        const libospf_lsa_t *lsa = impl->snapshot_items[i];

        if (spf_lsa_is_v3_area_router_lsa(lsa))
            routers[router_count++] = lsa;
        else if (spf_lsa_is_v3_area_network_lsa(lsa))
            networks[network_count++] = lsa;
        else if (spf_lsa_is_v3_link_lsa(lsa))
            links[link_count++] = lsa;
        else if (spf_lsa_is_v3_area_intra_prefix_lsa(lsa))
            prefixes[prefix_count++] = lsa;
    }

    err = spf_v3_validate_lsas(routers, router_count, networks, network_count,
                               links, link_count, prefixes, prefix_count);
    if (err != LIBOSPF_OK)
        goto cleanup;

    if (router_count == 0u)
        goto cleanup;

    err = spf_v3_compute_distances(
        routers, router_count, networks, network_count, impl->cfg.router_id,
        router_distances, network_distances, router_parent, network_parent,
        router_first_hop_router, router_first_hop_interface,
        network_first_hop_router, network_first_hop_interface);
    if (err != LIBOSPF_OK)
        goto cleanup;

    for (i = 0; i < prefix_count; i++) {
        uint32_t base_cost = 0u;
        uint32_t first_hop_router = 0u;
        uint32_t first_hop_interface = 0u;
        size_t lsa_route_count = 0;
        int reachable = 0;

        err = spf_v3_intra_prefix_ref_cost(
            prefixes[i], routers, router_count, networks, network_count,
            router_distances, network_distances, router_first_hop_router,
            router_first_hop_interface, network_first_hop_router,
            network_first_hop_interface, &base_cost, &first_hop_router,
            &first_hop_interface, &reachable);
        if (err != LIBOSPF_OK)
            goto cleanup;
        if (!reachable)
            continue;

        err = spf_v3_count_intra_prefix_routes(prefixes[i], &lsa_route_count);
        if (err != LIBOSPF_OK)
            goto cleanup;
        if (SIZE_MAX - route_capacity < lsa_route_count) {
            err = LIBOSPF_ERR_NOMEM;
            goto cleanup;
        }
        route_capacity += lsa_route_count;
    }

    if (route_capacity == 0u)
        goto cleanup;

    impl->routes = libospf_calloc(route_capacity, sizeof(*impl->routes));
    if (impl->routes == NULL) {
        err = LIBOSPF_ERR_NOMEM;
        goto cleanup;
    }

    for (i = 0; i < prefix_count; i++) {
        uint32_t base_cost = 0u;
        uint32_t first_hop_router = 0u;
        uint32_t first_hop_interface = 0u;
        int reachable = 0;

        err = spf_v3_intra_prefix_ref_cost(
            prefixes[i], routers, router_count, networks, network_count,
            router_distances, network_distances, router_first_hop_router,
            router_first_hop_interface, network_first_hop_router,
            network_first_hop_interface, &base_cost, &first_hop_router,
            &first_hop_interface, &reachable);
        if (err != LIBOSPF_OK)
            goto cleanup_error_routes;
        if (!reachable)
            continue;

        err = spf_v3_append_intra_prefix_routes(
            impl, prefixes[i], base_cost, first_hop_router,
            first_hop_interface, links, link_count);
        if (err != LIBOSPF_OK)
            goto cleanup_error_routes;
    }

    goto cleanup;

cleanup_error_routes:
    spf_clear_routes(impl);

cleanup:
    libospf_free(routers);
    libospf_free(networks);
    libospf_free(links);
    libospf_free(prefixes);
    libospf_free(router_distances);
    libospf_free(network_distances);
    libospf_free(router_parent);
    libospf_free(network_parent);
    libospf_free(router_first_hop_router);
    libospf_free(router_first_hop_interface);
    libospf_free(network_first_hop_router);
    libospf_free(network_first_hop_interface);
    return err;
}

static int spf_version_is_valid(libospf_version_t version)
{
    return version == LIBOSPF_VERSION_2 || version == LIBOSPF_VERSION_3;
}

libospf_err_t libospf_spf_init(libospf_spf_context_t *spf,
                               const libospf_spf_config_t *cfg)
{
    ospf_spf_impl_t *impl;

    if (spf == NULL || cfg == NULL)
        return LIBOSPF_ERR_INVALID;

    if (spf->impl != NULL)
        return LIBOSPF_ERR_EXISTS;

    if (!spf_version_is_valid(cfg->version))
        return LIBOSPF_ERR_INVALID;

    impl = libospf_calloc(1, sizeof(*impl));
    if (impl == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->cfg = *cfg;
    spf->impl = impl;
    return LIBOSPF_OK;
}

void libospf_spf_destroy(libospf_spf_context_t *spf)
{
    ospf_spf_impl_t *impl;

    if (spf == NULL || spf->impl == NULL)
        return;

    impl = spf->impl;
    spf_clear_snapshot(impl);
    spf_clear_routes(impl);
    libospf_free(impl);
    spf->impl = NULL;
}

libospf_err_t
libospf_spf_load_lsdb_snapshot(libospf_spf_context_t *spf,
                               const libospf_lsdb_snapshot_t *snapshot)
{
    ospf_spf_impl_t *impl;

    if (spf == NULL || spf->impl == NULL || snapshot == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = spf->impl;
    spf_clear_snapshot(impl);
    spf_clear_routes(impl);

    if (snapshot->count != 0u) {
        impl->snapshot_items =
            libospf_calloc(snapshot->count, sizeof(*impl->snapshot_items));
        if (impl->snapshot_items == NULL)
            return LIBOSPF_ERR_NOMEM;

        memcpy(impl->snapshot_items, snapshot->items,
               snapshot->count * sizeof(*impl->snapshot_items));
    }

    impl->snapshot_count = snapshot->count;
    return LIBOSPF_OK;
}

libospf_err_t libospf_spf_run(libospf_spf_context_t *spf)
{
    ospf_spf_impl_t *impl;
    const libospf_lsa_t **routers = NULL;
    const libospf_lsa_t **networks = NULL;
    const libospf_lsa_t **summaries = NULL;
    const libospf_lsa_t **asbr_summaries = NULL;
    const libospf_lsa_t **externals = NULL;
    uint32_t *router_distances = NULL;
    uint32_t *network_distances = NULL;
    size_t *router_parent = NULL;
    size_t *network_parent = NULL;
    uint32_t *router_first_hop = NULL;
    uint32_t *network_first_hop = NULL;
    size_t router_count = 0;
    size_t network_count = 0;
    size_t summary_count = 0;
    size_t asbr_summary_count = 0;
    size_t external_count = 0;
    size_t route_capacity = 0;
    size_t i;
    libospf_err_t err;

    if (spf == NULL || spf->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = spf->impl;
    spf_clear_routes(impl);

    if (impl->cfg.version == LIBOSPF_VERSION_3)
        return spf_run_v3(impl);

    if (impl->cfg.version != LIBOSPF_VERSION_2)
        return LIBOSPF_ERR_UNSUPPORTED;

    for (i = 0; i < impl->snapshot_count; i++) {
        const libospf_lsa_t *lsa = impl->snapshot_items[i];

        if (spf_lsa_is_v2_area_router_lsa(lsa))
            router_count++;
        else if (spf_lsa_is_v2_area_network_lsa(lsa))
            network_count++;
        else if (spf_lsa_is_v2_area_summary_lsa(lsa))
            summary_count++;
        else if (spf_lsa_is_v2_area_asbr_summary_lsa(lsa))
            asbr_summary_count++;
        else if (spf_lsa_is_v2_as_external_lsa(lsa))
            external_count++;
    }

    if (router_count == 0u)
        return LIBOSPF_OK;

    routers = libospf_calloc(router_count, sizeof(*routers));
    router_distances = libospf_calloc(router_count, sizeof(*router_distances));
    router_parent = libospf_calloc(router_count, sizeof(*router_parent));
    router_first_hop =
        libospf_calloc(router_count, sizeof(*router_first_hop));
    if (network_count != 0u) {
        networks = libospf_calloc(network_count, sizeof(*networks));
        network_distances =
            libospf_calloc(network_count, sizeof(*network_distances));
        network_parent =
            libospf_calloc(network_count, sizeof(*network_parent));
        network_first_hop =
            libospf_calloc(network_count, sizeof(*network_first_hop));
    }
    if (summary_count != 0u)
        summaries = libospf_calloc(summary_count, sizeof(*summaries));
    if (asbr_summary_count != 0u)
        asbr_summaries =
            libospf_calloc(asbr_summary_count, sizeof(*asbr_summaries));
    if (external_count != 0u)
        externals = libospf_calloc(external_count, sizeof(*externals));
    if (routers == NULL || router_distances == NULL ||
        router_parent == NULL || router_first_hop == NULL ||
        (network_count != 0u &&
         (networks == NULL || network_distances == NULL ||
          network_parent == NULL || network_first_hop == NULL)) ||
        (summary_count != 0u && summaries == NULL) ||
        (asbr_summary_count != 0u && asbr_summaries == NULL) ||
        (external_count != 0u && externals == NULL)) {
        libospf_free(routers);
        libospf_free(networks);
        libospf_free(summaries);
        libospf_free(asbr_summaries);
        libospf_free(externals);
        libospf_free(router_distances);
        libospf_free(network_distances);
        libospf_free(router_parent);
        libospf_free(network_parent);
        libospf_free(router_first_hop);
        libospf_free(network_first_hop);
        return LIBOSPF_ERR_NOMEM;
    }

    router_count = 0;
    network_count = 0;
    summary_count = 0;
    asbr_summary_count = 0;
    external_count = 0;
    for (i = 0; i < impl->snapshot_count; i++) {
        const libospf_lsa_t *lsa = impl->snapshot_items[i];

        if (spf_lsa_is_v2_area_router_lsa(lsa))
            routers[router_count++] = lsa;
        else if (spf_lsa_is_v2_area_network_lsa(lsa))
            networks[network_count++] = lsa;
        else if (spf_lsa_is_v2_area_summary_lsa(lsa))
            summaries[summary_count++] = lsa;
        else if (spf_lsa_is_v2_area_asbr_summary_lsa(lsa))
            asbr_summaries[asbr_summary_count++] = lsa;
        else if (spf_lsa_is_v2_as_external_lsa(lsa))
            externals[external_count++] = lsa;
    }

    err = spf_compute_distances(routers, router_count, networks, network_count,
                                impl->cfg.router_id, router_distances,
                                network_distances, router_parent,
                                network_parent, router_first_hop,
                                network_first_hop);
    if (err != LIBOSPF_OK) {
        libospf_free(routers);
        libospf_free(networks);
        libospf_free(summaries);
        libospf_free(asbr_summaries);
        libospf_free(externals);
        libospf_free(router_distances);
        libospf_free(network_distances);
        libospf_free(router_parent);
        libospf_free(network_parent);
        libospf_free(router_first_hop);
        libospf_free(network_first_hop);
        return err;
    }

    for (i = 0; i < network_count; i++) {
        uint8_t prefix_len;

        if (network_distances[i] == UINT32_MAX)
            continue;

        if (networks[i]->body == NULL ||
            networks[i]->body_len < OSPF_V2_NETWORK_LSA_BASE_LEN ||
            ((networks[i]->body_len - OSPF_V2_NETWORK_LSA_BASE_LEN) % 4u) !=
                0u) {
            libospf_free(routers);
            libospf_free(networks);
            libospf_free(summaries);
            libospf_free(asbr_summaries);
            libospf_free(externals);
            libospf_free(router_distances);
            libospf_free(network_distances);
            libospf_free(router_parent);
            libospf_free(network_parent);
            libospf_free(router_first_hop);
            libospf_free(network_first_hop);
            return LIBOSPF_ERR_BAD_LEN;
        }

        if (spf_mask_prefix_len(spf_get_u32(networks[i]->body), &prefix_len))
            route_capacity++;
    }

    for (i = 0; i < router_count; i++) {
        size_t lsa_route_count = 0;

        if (router_distances[i] == UINT32_MAX)
            continue;

        err = spf_count_router_routes(routers[i], &lsa_route_count);
        if (err != LIBOSPF_OK) {
            libospf_free(routers);
            libospf_free(networks);
            libospf_free(summaries);
            libospf_free(asbr_summaries);
            libospf_free(externals);
            libospf_free(router_distances);
            libospf_free(network_distances);
            libospf_free(router_parent);
            libospf_free(network_parent);
            libospf_free(router_first_hop);
            libospf_free(network_first_hop);
            return err;
        }

        route_capacity += lsa_route_count;
    }

    for (i = 0; i < summary_count; i++) {
        uint32_t prefix;
        uint32_t mask;
        uint32_t metric;
        uint8_t prefix_len;

        err = spf_summary_lsa_route_fields(summaries[i], &prefix, &mask,
                                           &prefix_len, &metric);
        if (err == LIBOSPF_ERR_NOT_FOUND)
            continue;
        if (err != LIBOSPF_OK) {
            libospf_free(routers);
            libospf_free(networks);
            libospf_free(summaries);
            libospf_free(asbr_summaries);
            libospf_free(externals);
            libospf_free(router_distances);
            libospf_free(network_distances);
            libospf_free(router_parent);
            libospf_free(network_parent);
            libospf_free(router_first_hop);
            libospf_free(network_first_hop);
            return err;
        }

        route_capacity++;
    }

    for (i = 0; i < asbr_summary_count; i++) {
        uint32_t metric;

        err = spf_asbr_summary_lsa_route_fields(asbr_summaries[i], &metric);
        if (err != LIBOSPF_OK) {
            libospf_free(routers);
            libospf_free(networks);
            libospf_free(summaries);
            libospf_free(asbr_summaries);
            libospf_free(externals);
            libospf_free(router_distances);
            libospf_free(network_distances);
            libospf_free(router_parent);
            libospf_free(network_parent);
            libospf_free(router_first_hop);
            libospf_free(network_first_hop);
            return err;
        }
    }

    for (i = 0; i < external_count; i++) {
        uint32_t prefix;
        uint32_t mask;
        uint32_t metric;
        uint8_t prefix_len;
        libospf_route_path_type_t path_type;
        int type2_metric;

        err = spf_external_lsa_route_fields(externals[i], &prefix, &mask,
                                            &prefix_len, &metric, &path_type,
                                            &type2_metric);
        if (err == LIBOSPF_ERR_NOT_FOUND)
            continue;
        if (err != LIBOSPF_OK) {
            libospf_free(routers);
            libospf_free(networks);
            libospf_free(summaries);
            libospf_free(asbr_summaries);
            libospf_free(externals);
            libospf_free(router_distances);
            libospf_free(network_distances);
            libospf_free(router_parent);
            libospf_free(network_parent);
            libospf_free(router_first_hop);
            libospf_free(network_first_hop);
            return err;
        }

        route_capacity++;
    }

    if (route_capacity == 0u) {
        libospf_free(routers);
        libospf_free(networks);
        libospf_free(summaries);
        libospf_free(asbr_summaries);
        libospf_free(externals);
        libospf_free(router_distances);
        libospf_free(network_distances);
        libospf_free(router_parent);
        libospf_free(network_parent);
        libospf_free(router_first_hop);
        libospf_free(network_first_hop);
        return LIBOSPF_OK;
    }

    impl->routes = libospf_calloc(route_capacity, sizeof(*impl->routes));
    impl->route_external_type2 =
        libospf_calloc(route_capacity, sizeof(*impl->route_external_type2));
    if (impl->routes == NULL || impl->route_external_type2 == NULL) {
        spf_clear_routes(impl);
        libospf_free(routers);
        libospf_free(networks);
        libospf_free(summaries);
        libospf_free(asbr_summaries);
        libospf_free(externals);
        libospf_free(router_distances);
        libospf_free(network_distances);
        libospf_free(router_parent);
        libospf_free(network_parent);
        libospf_free(router_first_hop);
        libospf_free(network_first_hop);
        return LIBOSPF_ERR_NOMEM;
    }

    for (i = 0; i < network_count; i++) {
        if (network_distances[i] == UINT32_MAX)
            continue;

        err = spf_append_network_route(
            impl, networks[i], network_distances[i],
            network_parent[i] < router_count &&
                    routers[network_parent[i]]->id == impl->cfg.router_id
                ? 0u
                : network_first_hop[i]);
        if (err != LIBOSPF_OK) {
            spf_clear_routes(impl);
            libospf_free(routers);
            libospf_free(networks);
            libospf_free(summaries);
            libospf_free(asbr_summaries);
            libospf_free(externals);
            libospf_free(router_distances);
            libospf_free(network_distances);
            libospf_free(router_parent);
            libospf_free(network_parent);
            libospf_free(router_first_hop);
            libospf_free(network_first_hop);
            return err;
        }
    }

    for (i = 0; i < router_count; i++) {
        if (router_distances[i] == UINT32_MAX)
            continue;

        err = spf_append_router_routes(impl, routers[i], router_distances[i],
                                       router_first_hop[i]);
        if (err != LIBOSPF_OK) {
            spf_clear_routes(impl);
            libospf_free(routers);
            libospf_free(networks);
            libospf_free(summaries);
            libospf_free(asbr_summaries);
            libospf_free(externals);
            libospf_free(router_distances);
            libospf_free(network_distances);
            libospf_free(router_parent);
            libospf_free(network_parent);
            libospf_free(router_first_hop);
            libospf_free(network_first_hop);
            return err;
        }
    }

    for (i = 0; i < summary_count; i++) {
        err = spf_append_summary_route(impl, summaries[i]);
        if (err != LIBOSPF_OK) {
            spf_clear_routes(impl);
            libospf_free(routers);
            libospf_free(networks);
            libospf_free(summaries);
            libospf_free(asbr_summaries);
            libospf_free(externals);
            libospf_free(router_distances);
            libospf_free(network_distances);
            libospf_free(router_parent);
            libospf_free(network_parent);
            libospf_free(router_first_hop);
            libospf_free(network_first_hop);
            return err;
        }
    }

    for (i = 0; i < external_count; i++) {
        err = spf_append_external_route(
            impl, externals[i], routers, router_count, asbr_summaries,
            asbr_summary_count, router_distances, router_first_hop);
        if (err != LIBOSPF_OK) {
            spf_clear_routes(impl);
            libospf_free(routers);
            libospf_free(networks);
            libospf_free(summaries);
            libospf_free(asbr_summaries);
            libospf_free(externals);
            libospf_free(router_distances);
            libospf_free(network_distances);
            libospf_free(router_parent);
            libospf_free(network_parent);
            libospf_free(router_first_hop);
            libospf_free(network_first_hop);
            return err;
        }
    }

    libospf_free(routers);
    libospf_free(networks);
    libospf_free(summaries);
    libospf_free(asbr_summaries);
    libospf_free(externals);
    libospf_free(router_distances);
    libospf_free(network_distances);
    libospf_free(router_parent);
    libospf_free(network_parent);
    libospf_free(router_first_hop);
    libospf_free(network_first_hop);
    return LIBOSPF_OK;
}

libospf_err_t libospf_spf_pop_route(libospf_spf_context_t *spf,
                                    libospf_route_t *route)
{
    if (spf == NULL || spf->impl == NULL || route == NULL)
        return LIBOSPF_ERR_INVALID;

    ospf_spf_impl_t *impl = spf->impl;

    if (impl->route_next >= impl->route_count)
        return LIBOSPF_ERR_NOT_FOUND;

    *route = impl->routes[impl->route_next++];
    return LIBOSPF_OK;
}
