#include "spf_internal.h"

#include <libospf/alloc.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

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

static libospf_err_t spf_heap_push(ospf_spf_heap_t *heap, size_t vertex,
                                   uint32_t distance)
{
    size_t index;

    if (heap == NULL)
        return LIBOSPF_ERR_INVALID;
    if (heap->count == heap->capacity) {
        size_t capacity = heap->capacity == 0u ? 16u : heap->capacity * 2u;
        ospf_spf_heap_node_t *nodes;

        if (capacity < heap->capacity)
            return LIBOSPF_ERR_NOMEM;
        nodes = libospf_realloc(heap->nodes, capacity * sizeof(*nodes));
        if (nodes == NULL)
            return LIBOSPF_ERR_NOMEM;
        heap->nodes = nodes;
        heap->capacity = capacity;
    }

    index = heap->count++;
    while (index > 0u) {
        size_t parent = (index - 1u) / 2u;

        if (heap->nodes[parent].distance < distance ||
            (heap->nodes[parent].distance == distance &&
             heap->nodes[parent].vertex <= vertex))
            break;
        heap->nodes[index] = heap->nodes[parent];
        index = parent;
    }
    heap->nodes[index].vertex = vertex;
    heap->nodes[index].distance = distance;
    return LIBOSPF_OK;
}

static int spf_heap_pop(ospf_spf_heap_t *heap, size_t *vertex,
                        uint32_t *distance)
{
    ospf_spf_heap_node_t root;
    ospf_spf_heap_node_t last;
    size_t index = 0u;

    if (heap == NULL || vertex == NULL || distance == NULL ||
        heap->count == 0u)
        return 0;

    root = heap->nodes[0];
    last = heap->nodes[--heap->count];
    while (index * 2u + 1u < heap->count) {
        size_t child = index * 2u + 1u;
        size_t right = child + 1u;

        if (right < heap->count &&
            (heap->nodes[right].distance < heap->nodes[child].distance ||
             (heap->nodes[right].distance == heap->nodes[child].distance &&
              heap->nodes[right].vertex < heap->nodes[child].vertex)))
            child = right;
        if (last.distance < heap->nodes[child].distance ||
            (last.distance == heap->nodes[child].distance &&
             last.vertex <= heap->nodes[child].vertex))
            break;
        heap->nodes[index] = heap->nodes[child];
        index = child;
    }
    if (heap->count != 0u)
        heap->nodes[index] = last;

    *vertex = root.vertex;
    *distance = root.distance;
    return 1;
}

static void spf_heap_destroy(ospf_spf_heap_t *heap)
{
    if (heap == NULL)
        return;
    libospf_free(heap->nodes);
    heap->nodes = NULL;
    heap->count = 0u;
    heap->capacity = 0u;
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

typedef struct spf_router_index_entry {
    uint32_t router_id;
    size_t index;
} spf_router_index_entry_t;

typedef struct spf_network_index_entry {
    uint32_t link_state_id;
    size_t index;
} spf_network_index_entry_t;

static int spf_router_index_compare(const void *a, const void *b)
{
    const spf_router_index_entry_t *left = a;
    const spf_router_index_entry_t *right = b;

    if (left->router_id < right->router_id)
        return -1;
    if (left->router_id > right->router_id)
        return 1;
    return 0;
}

static int spf_network_index_compare(const void *a, const void *b)
{
    const spf_network_index_entry_t *left = a;
    const spf_network_index_entry_t *right = b;

    if (left->link_state_id < right->link_state_id)
        return -1;
    if (left->link_state_id > right->link_state_id)
        return 1;
    return 0;
}

static libospf_err_t spf_build_router_index(
    const libospf_lsa_t **routers, size_t router_count,
    spf_router_index_entry_t **index_out)
{
    spf_router_index_entry_t *index;

    *index_out = NULL;
    if (router_count == 0u)
        return LIBOSPF_OK;

    index = libospf_calloc(router_count, sizeof(*index));
    if (index == NULL)
        return LIBOSPF_ERR_NOMEM;
    for (size_t i = 0; i < router_count; i++) {
        index[i].router_id = routers[i]->id;
        index[i].index = i;
    }
    qsort(index, router_count, sizeof(*index), spf_router_index_compare);
    *index_out = index;
    return LIBOSPF_OK;
}

static libospf_err_t spf_build_network_index(
    const libospf_lsa_t **networks, size_t network_count,
    spf_network_index_entry_t **index_out)
{
    spf_network_index_entry_t *index;

    *index_out = NULL;
    if (network_count == 0u)
        return LIBOSPF_OK;

    index = libospf_calloc(network_count, sizeof(*index));
    if (index == NULL)
        return LIBOSPF_ERR_NOMEM;
    for (size_t i = 0; i < network_count; i++) {
        index[i].link_state_id = networks[i]->id;
        index[i].index = i;
    }
    qsort(index, network_count, sizeof(*index), spf_network_index_compare);
    *index_out = index;
    return LIBOSPF_OK;
}

static size_t spf_router_index_lookup(const spf_router_index_entry_t *index,
                                      size_t router_count,
                                      uint32_t router_id)
{
    size_t lo = 0;
    size_t hi = router_count;

    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;

        if (index[mid].router_id < router_id)
            lo = mid + 1u;
        else
            hi = mid;
    }
    if (lo < router_count && index[lo].router_id == router_id)
        return index[lo].index;
    return router_count;
}

static size_t spf_network_index_lookup(const spf_network_index_entry_t *index,
                                       size_t network_count,
                                       uint32_t link_state_id)
{
    size_t lo = 0;
    size_t hi = network_count;

    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;

        if (index[mid].link_state_id < link_state_id)
            lo = mid + 1u;
        else
            hi = mid;
    }
    if (lo < network_count && index[lo].link_state_id == link_state_id)
        return index[lo].index;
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
                      const spf_router_index_entry_t *router_index,
                      const spf_network_index_entry_t *network_index,
                      uint32_t root_router_id, uint32_t *router_distances,
                      uint32_t *network_distances, size_t *router_parent,
                      size_t *network_parent, uint32_t *router_first_hop,
                      uint32_t *network_first_hop)
{
    ospf_spf_heap_t heap = {0};
    int *done;
    size_t total = router_count + network_count;
    size_t root;
    size_t i;
    libospf_err_t rc;

    root = spf_router_index_lookup(router_index, router_count, root_router_id);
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
    rc = spf_heap_push(&heap, root, 0u);
    if (rc != LIBOSPF_OK)
        goto done;
    for (;;) {
        size_t v;
        uint32_t best;

        if (!spf_heap_pop(&heap, &v, &best))
            break;

        if (done[v])
            continue;

        done[v] = 1;

        if (v < router_count) {
            const libospf_lsa_t *lsa = routers[v];
            uint16_t links;
            size_t offset = OSPF_V2_ROUTER_LSA_BASE_LEN;

            if (lsa->body == NULL ||
                lsa->body_len < OSPF_V2_ROUTER_LSA_BASE_LEN) {
                rc = LIBOSPF_ERR_BAD_LEN;
                goto done;
            }

            links = spf_get_u16(lsa->body + 2);
            for (i = 0; i < links; i++) {
                const uint8_t *link;
                uint16_t metric;
                libospf_err_t err =
                    spf_router_lsa_next_link(lsa, &offset, &link);

                if (err != LIBOSPF_OK) {
                    rc = err;
                    goto done;
                }

                metric = spf_get_u16(link + 10);
                if (link[8] == OSPF_V2_ROUTER_LINK_TYPE_P2P) {
                    size_t w = spf_router_index_lookup(
                        router_index, router_count, spf_get_u32(link));
                    int reverse = 0;
                    uint32_t reverse_link_data = 0u;

                    if (w == router_count || done[w])
                        continue;

                    err = spf_router_lsa_find_p2p_link_data(
                        routers[w], lsa->id, &reverse, &reverse_link_data);
                    if (err != LIBOSPF_OK) {
                        rc = err;
                        goto done;
                    }
                    if (!reverse)
                        continue;

                    if (UINT32_MAX - best >= metric &&
                        best + metric < router_distances[w]) {
                        uint32_t candidate = best + metric;

                        router_distances[w] = candidate;
                        router_parent[w] = v;
                        router_first_hop[w] =
                            v == root ? spf_get_u32(link + 4)
                                      : router_first_hop[v];
                        rc = spf_heap_push(&heap, w, candidate);
                        if (rc != LIBOSPF_OK)
                            goto done;
                    }
                } else if (link[8] == OSPF_V2_ROUTER_LINK_TYPE_TRANSIT) {
                    size_t w = spf_network_index_lookup(
                        network_index, network_count, spf_get_u32(link));
                    int attached = 0;

                    if (w == network_count || done[router_count + w])
                        continue;

                    err = spf_network_lsa_has_attached_router(
                        networks[w], lsa->id, &attached);
                    if (err != LIBOSPF_OK) {
                        rc = err;
                        goto done;
                    }
                    if (!attached)
                        continue;

                    if (UINT32_MAX - best >= metric &&
                        best + metric < network_distances[w]) {
                        uint32_t candidate = best + metric;

                        network_distances[w] = candidate;
                        network_parent[w] = v;
                        network_first_hop[w] =
                            v == root ? spf_get_u32(link)
                                      : router_first_hop[v];
                        rc = spf_heap_push(&heap, router_count + w,
                                           candidate);
                        if (rc != LIBOSPF_OK)
                            goto done;
                    }
                }
            }

            if (spf_router_lsa_finish_links(lsa, offset) != LIBOSPF_OK) {
                rc = LIBOSPF_ERR_BAD_LEN;
                goto done;
            }
        } else {
            size_t n = v - router_count;
            const libospf_lsa_t *lsa = networks[n];
            size_t offset;

            if (lsa->body == NULL ||
                lsa->body_len < OSPF_V2_NETWORK_LSA_BASE_LEN ||
                ((lsa->body_len - OSPF_V2_NETWORK_LSA_BASE_LEN) % 4u) != 0u) {
                rc = LIBOSPF_ERR_BAD_LEN;
                goto done;
            }

            for (offset = OSPF_V2_NETWORK_LSA_BASE_LEN;
                 offset < lsa->body_len; offset += 4u) {
                uint32_t router_id = spf_get_u32(lsa->body + offset);
                size_t w = spf_router_index_lookup(router_index, router_count,
                                                   router_id);
                int reverse = 0;
                uint32_t reverse_link_data = 0u;
                libospf_err_t err;

                if (w == router_count || done[w])
                    continue;

                err = spf_router_lsa_find_transit_link_data(
                    routers[w], lsa->id, &reverse, &reverse_link_data);
                if (err != LIBOSPF_OK) {
                    rc = err;
                    goto done;
                }
                if (reverse && best < router_distances[w]) {
                    router_distances[w] = best;
                    router_parent[w] = v;
                    router_first_hop[w] =
                        network_parent[n] == root ? reverse_link_data
                                                  : network_first_hop[n];
                    rc = spf_heap_push(&heap, w, best);
                    if (rc != LIBOSPF_OK)
                        goto done;
                }
            }
        }
    }

    rc = LIBOSPF_OK;
done:
    spf_heap_destroy(&heap);
    libospf_free(done);
    return rc;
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
        libospf_addr_t next_hop;
        libospf_route_t *mergeable;
        libospf_route_t route;

        if (err != LIBOSPF_OK)
            return err;

        if (link[8] != OSPF_V2_ROUTER_LINK_TYPE_STUB)
            continue;

        network = spf_get_u32(link);
        mask = spf_get_u32(link + 4);
        if (!spf_mask_prefix_len(mask, &prefix_len))
            continue;
        if (UINT32_MAX - base_cost < spf_get_u16(link + 10))
            continue;

        spf_ipv4_set(&next_hop, first_hop);
        mergeable = ospf_route_find_mergeable_ipv4(
            impl, network & mask, mask, base_cost + spf_get_u16(link + 10),
            LIBOSPF_ROUTE_PATH_INTRA_AREA, LIBOSPF_ROUTE_DEST_NETWORK);
        if (mergeable != NULL) {
            err = ospf_route_add_next_hop(mergeable, &next_hop, lsa->adv_router);
            if (err != LIBOSPF_OK)
                return err;
            continue;
        }

        libospf_route_init(&route);
        spf_ipv4_set(&route.prefix, network & mask);
        spf_ipv4_set(&route.mask, mask);
        route.destination_type = LIBOSPF_ROUTE_DEST_NETWORK;
        route.prefix_len = prefix_len;
        err = ospf_route_set_single_next_hop(&route, &next_hop, lsa->adv_router);
        if (err != LIBOSPF_OK)
            return err;
        route.metric = base_cost + spf_get_u16(link + 10);
        route.area_id = 0u;
        route.adv_router = lsa->adv_router;
        route.origin.raw_type = lsa->raw_type;
        route.origin.id = lsa->id;
        route.origin.adv_router = lsa->adv_router;
        route.path_type = LIBOSPF_ROUTE_PATH_INTRA_AREA;
        err = ospf_route_append(impl, &route);
        libospf_route_destroy(&route);
        if (err != LIBOSPF_OK)
            return err;
    }

    return spf_router_lsa_finish_links(lsa, offset);
}

static libospf_err_t
spf_append_network_route(ospf_spf_impl_t *impl, const libospf_lsa_t *network_lsa,
                         uint32_t cost, uint32_t first_hop)
{
    uint32_t mask;
    uint8_t prefix_len;
    libospf_addr_t next_hop;
    libospf_route_t route;
    libospf_err_t err;

    mask = spf_get_u32(network_lsa->body);
    if (!spf_mask_prefix_len(mask, &prefix_len))
        return LIBOSPF_OK;

    libospf_route_init(&route);
    spf_ipv4_set(&route.prefix, network_lsa->id & mask);
    spf_ipv4_set(&route.mask, mask);
    route.destination_type = LIBOSPF_ROUTE_DEST_NETWORK;
    route.prefix_len = prefix_len;
    spf_ipv4_set(&next_hop, first_hop);
    err = ospf_route_set_single_next_hop(&route, &next_hop,
                                        network_lsa->adv_router);
    if (err != LIBOSPF_OK)
        return err;
    route.metric = cost;
    route.area_id = 0u;
    route.adv_router = network_lsa->adv_router;
    route.origin.raw_type = network_lsa->raw_type;
    route.origin.id = network_lsa->id;
    route.origin.adv_router = network_lsa->adv_router;
    route.path_type = LIBOSPF_ROUTE_PATH_INTRA_AREA;
    err = ospf_route_append(impl, &route);
    libospf_route_destroy(&route);

    return err;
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

static libospf_err_t
spf_append_summary_route(ospf_spf_impl_t *impl, const libospf_lsa_t *lsa,
                         const libospf_lsa_t **routers, size_t router_count,
                         const uint32_t *router_distances,
                         const uint32_t *router_first_hop)
{
    uint32_t prefix;
    uint32_t mask;
    uint32_t metric;
    uint32_t abr_cost;
    uint32_t route_metric;
    uint8_t prefix_len;
    size_t abr_index;
    libospf_addr_t next_hop;
    libospf_route_t route;
    libospf_err_t err;

    err = spf_summary_lsa_route_fields(lsa, &prefix, &mask, &prefix_len,
                                       &metric);
    if (err == LIBOSPF_ERR_NOT_FOUND)
        return LIBOSPF_OK;
    if (err != LIBOSPF_OK)
        return err;

    abr_index = spf_find_router_index(routers, router_count, lsa->adv_router);
    if (abr_index == router_count || router_distances[abr_index] == UINT32_MAX)
        return LIBOSPF_OK;
    abr_cost = router_distances[abr_index];
    if (UINT32_MAX - abr_cost < metric)
        return LIBOSPF_OK;
    route_metric = abr_cost + metric;

    if (ospf_route_exists_ipv4(impl, prefix, mask))
        return LIBOSPF_OK;

    libospf_route_init(&route);
    spf_ipv4_set(&route.prefix, prefix);
    spf_ipv4_set(&route.mask, mask);
    route.destination_type = LIBOSPF_ROUTE_DEST_NETWORK;
    route.prefix_len = prefix_len;
    spf_ipv4_set(&next_hop, router_first_hop[abr_index]);
    err = ospf_route_set_single_next_hop(&route, &next_hop, lsa->adv_router);
    if (err != LIBOSPF_OK)
        return err;
    route.metric = route_metric;
    route.area_id = 0u;
    route.adv_router = lsa->adv_router;
    route.origin.raw_type = lsa->raw_type;
    route.origin.id = lsa->id;
    route.origin.adv_router = lsa->adv_router;
    route.path_type = LIBOSPF_ROUTE_PATH_INTER_AREA;
    err = ospf_route_append(impl, &route);
    libospf_route_destroy(&route);

    return err;
}

static libospf_err_t
spf_external_lsa_route_fields(const libospf_lsa_t *lsa, uint32_t *prefix,
                              uint32_t *mask, uint8_t *prefix_len,
                              uint32_t *metric,
                              libospf_route_path_type_t *path_type,
                              int *type2_metric, uint32_t *tag)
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
    *tag = spf_get_u32(lsa->body + 12);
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
    uint32_t tag;
    uint8_t prefix_len;
    libospf_route_path_type_t path_type;
    libospf_addr_t next_hop;
    libospf_route_t *route;
    libospf_route_t candidate;
    int reachable;
    int type2_metric;
    libospf_err_t err;

    err = spf_external_lsa_route_fields(lsa, &prefix, &mask, &prefix_len,
                                        &external_metric, &path_type,
                                        &type2_metric, &tag);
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

    route = ospf_route_find_ipv4(impl, prefix, mask);
    if (route != NULL) {
        if (!ospf_route_path_type_is_external(route->path_type))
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
        if (!ospf_route_external_is_better(
                route, path_type, type2_metric, route_metric, asbr_cost,
                lsa->adv_router, first_hop,
                ospf_route_external_type2_at(impl, route), current_asbr_cost,
                current_first_hop))
            return LIBOSPF_OK;
    }

    libospf_route_init(&candidate);
    spf_ipv4_set(&candidate.prefix, prefix);
    spf_ipv4_set(&candidate.mask, mask);
    candidate.destination_type = LIBOSPF_ROUTE_DEST_NETWORK;
    candidate.prefix_len = prefix_len;
    spf_ipv4_set(&next_hop, first_hop);
    err = ospf_route_set_single_next_hop(&candidate, &next_hop, lsa->adv_router);
    if (err != LIBOSPF_OK)
        return err;
    candidate.metric = route_metric;
    candidate.type2_metric = type2_metric ? external_metric : 0u;
    candidate.tag = tag;
    candidate.area_id = 0u;
    candidate.adv_router = lsa->adv_router;
    candidate.origin.raw_type = lsa->raw_type;
    candidate.origin.id = lsa->id;
    candidate.origin.adv_router = lsa->adv_router;
    candidate.path_type = path_type;

    if (route != NULL) {
        libospf_route_t replacement;

        libospf_route_init(&replacement);
        err = ospf_route_copy(&replacement, &candidate);
        libospf_route_destroy(&candidate);
        if (err != LIBOSPF_OK)
            return err;
        libospf_route_destroy(route);
        *route = replacement;
        ospf_route_set_external_type2(impl, route, type2_metric);
        return LIBOSPF_OK;
    }

    err = ospf_route_append(impl, &candidate);
    if (err == LIBOSPF_OK && type2_metric) {
        route = ospf_route_find_ipv4(impl, prefix, mask);
        ospf_route_set_external_type2(impl, route, type2_metric);
    }
    libospf_route_destroy(&candidate);
    return err;
}

static uint32_t spf_router_first_hop_router(
    const libospf_lsa_t **routers, size_t router_count, size_t root,
    const size_t *router_parent, const size_t *network_parent,
    size_t network_count, size_t router_index)
{
    size_t total = router_count + network_count;
    size_t current = router_index;
    size_t parent = router_parent[current];
    uint32_t first_hop = routers[current]->id;

    while (parent != total) {
        if (parent < router_count) {
            if (parent == root)
                return first_hop;
            first_hop = routers[parent]->id;
            current = parent;
            parent = router_parent[current];
        } else {
            size_t network_index = parent - router_count;
            parent = network_parent[network_index];
            if (parent == root)
                return first_hop;
            if (parent < router_count) {
                first_hop = routers[parent]->id;
                current = parent;
                parent = router_parent[current];
            } else {
                break;
            }
        }
    }

    return first_hop;
}

static libospf_err_t spf_record_router_reachability(
    ospf_spf_impl_t *impl, const libospf_lsa_t **routers, size_t router_count,
    size_t network_count,
    uint32_t root_router_id, const uint32_t *router_distances,
    const size_t *router_parent, const size_t *network_parent)
{
    uint32_t *router_ids = NULL;
    uint32_t *metrics = NULL;
    uint32_t *first_hops = NULL;
    size_t count = 0;
    size_t root;
    size_t i;
    libospf_err_t err;

    root = spf_find_router_index(routers, router_count, root_router_id);
    if (root == router_count)
        return ospf_spf_set_router_reachability(impl, NULL, NULL, NULL, 0u);

    for (i = 0; i < router_count; i++) {
        if (routers[i]->id != root_router_id &&
            router_distances[i] != UINT32_MAX)
            count++;
    }
    if (count == 0u)
        return ospf_spf_set_router_reachability(impl, NULL, NULL, NULL, 0u);

    router_ids = libospf_calloc(count, sizeof(*router_ids));
    metrics = libospf_calloc(count, sizeof(*metrics));
    first_hops = libospf_calloc(count, sizeof(*first_hops));
    if (router_ids == NULL || metrics == NULL || first_hops == NULL) {
        libospf_free(router_ids);
        libospf_free(metrics);
        libospf_free(first_hops);
        return LIBOSPF_ERR_NOMEM;
    }

    count = 0;
    for (i = 0; i < router_count; i++) {
        if (routers[i]->id == root_router_id ||
            router_distances[i] == UINT32_MAX)
            continue;
        router_ids[count] = routers[i]->id;
        metrics[count] = router_distances[i];
        first_hops[count] = spf_router_first_hop_router(
            routers, router_count, root, router_parent, network_parent,
            network_count, i);
        count++;
    }

    err = ospf_spf_set_router_reachability(impl, router_ids, metrics,
                                           first_hops, count);
    libospf_free(router_ids);
    libospf_free(metrics);
    libospf_free(first_hops);
    return err;
}

libospf_err_t ospf_spf_run_v2(ospf_spf_impl_t *impl)
{
    const libospf_lsa_t **routers = NULL;
    const libospf_lsa_t **networks = NULL;
    const libospf_lsa_t **summaries = NULL;
    const libospf_lsa_t **asbr_summaries = NULL;
    const libospf_lsa_t **externals = NULL;
    spf_router_index_entry_t *router_index = NULL;
    spf_network_index_entry_t *network_index = NULL;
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
    size_t i;
    libospf_err_t err;


    for (i = 0; i < ospf_spf_snapshot_count(impl); i++) {
        const libospf_lsa_t *lsa = ospf_spf_snapshot_items(impl)[i];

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
    for (i = 0; i < ospf_spf_snapshot_count(impl); i++) {
        const libospf_lsa_t *lsa = ospf_spf_snapshot_items(impl)[i];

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

    err = spf_build_router_index(routers, router_count, &router_index);
    if (err == LIBOSPF_OK)
        err = spf_build_network_index(networks, network_count,
                                      &network_index);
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
        libospf_free(router_index);
        libospf_free(network_index);
        return err;
    }

    err = spf_compute_distances(routers, router_count, networks, network_count,
                                router_index, network_index,
                                ospf_spf_config(impl)->router_id, router_distances,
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

    err = spf_record_router_reachability(
        impl, routers, router_count, network_count,
        ospf_spf_config(impl)->router_id, router_distances, router_parent,
        network_parent);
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

        (void)prefix_len;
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

        (void)lsa_route_count;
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
        uint32_t tag;
        uint8_t prefix_len;
        libospf_route_path_type_t path_type;
        int type2_metric;

        err = spf_external_lsa_route_fields(externals[i], &prefix, &mask,
                                            &prefix_len, &metric, &path_type,
                                            &type2_metric, &tag);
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

    }


    for (i = 0; i < network_count; i++) {
        if (network_distances[i] == UINT32_MAX)
            continue;

        err = spf_append_network_route(
            impl, networks[i], network_distances[i],
            network_parent[i] < router_count &&
                    routers[network_parent[i]]->id == ospf_spf_config(impl)->router_id
                ? 0u
                : network_first_hop[i]);
        if (err != LIBOSPF_OK) {
            ospf_spf_clear_routes(impl);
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
            ospf_spf_clear_routes(impl);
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
        err = spf_append_summary_route(impl, summaries[i], routers,
                                       router_count, router_distances,
                                       router_first_hop);
        if (err != LIBOSPF_OK) {
            ospf_spf_clear_routes(impl);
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
            ospf_spf_clear_routes(impl);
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

#ifdef LIBOSPF_ENABLE_TEST_API
unsigned int ospf_spf_v2_test_static_branch_coverage(void)
/* GCOVR_EXCL_START */
{
    unsigned int hits = 0u;
    ospf_spf_heap_t heap = {0};
    size_t vertex = 0u;
    uint32_t distance = 0u;
    uint8_t body[32] = {0};
    libospf_lsa_t lsa;
    libospf_lsa_t other;
    const libospf_lsa_t *items[2];
    spf_router_index_entry_t *router_index = NULL;
    spf_network_index_entry_t *network_index = NULL;
    uint8_t prefix_len = 0u;
    uint32_t prefix = 0u;
    uint32_t mask = 0u;
    uint32_t metric = 0u;
    uint32_t tag = 0u;
    uint32_t cost = 0u;
    uint32_t first_hop = 0u;
    const uint8_t *link = NULL;
    size_t offset;
    int attached = 0;
    int has_link = 0;
    int reachable = 0;
    int type2_metric = 0;
    uint32_t link_data = 0u;
    libospf_route_path_type_t path_type = LIBOSPF_ROUTE_PATH_INTRA_AREA;
    libospf_addr_t addr;

    if (spf_get_u16((const uint8_t *)"\x12\x34") == 0x1234u)
        hits++;
    if (spf_get_u32((const uint8_t *)"\x12\x34\x56\x78") ==
        0x12345678u)
        hits++;
    spf_ipv4_set(&addr, 0xc0a80101u);
    if (addr.family == LIBOSPF_ADDR_FAMILY_IPV4 && addr.bytes.ipv4[0] == 0xc0u)
        hits++;

    if (spf_heap_push(NULL, 1u, 1u) == LIBOSPF_ERR_INVALID)
        hits++;
    if (!spf_heap_pop(NULL, &vertex, &distance))
        hits++;
    if (!spf_heap_pop(&heap, NULL, &distance))
        hits++;
    if (!spf_heap_pop(&heap, &vertex, NULL))
        hits++;
    if (!spf_heap_pop(&heap, &vertex, &distance))
        hits++;
    if (spf_heap_push(&heap, 3u, 30u) == LIBOSPF_OK &&
        spf_heap_push(&heap, 1u, 10u) == LIBOSPF_OK &&
        spf_heap_push(&heap, 2u, 10u) == LIBOSPF_OK &&
        spf_heap_push(&heap, 4u, 20u) == LIBOSPF_OK &&
        spf_heap_pop(&heap, &vertex, &distance) && vertex == 1u &&
        distance == 10u)
        hits++;
    spf_heap_destroy(NULL);
    spf_heap_destroy(&heap);

    if (!spf_mask_prefix_len(0xffffffffu, NULL))
        hits++;
    if (spf_mask_prefix_len(0xffffff00u, &prefix_len) && prefix_len == 24u)
        hits++;
    if (spf_mask_prefix_len(0u, &prefix_len) && prefix_len == 0u)
        hits++;
    if (!spf_mask_prefix_len(0xff00ff00u, &prefix_len))
        hits++;

    memset(&lsa, 0, sizeof(lsa));
    lsa.version = LIBOSPF_VERSION_2;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.type = LIBOSPF_LSA_ROUTER;
    if (spf_lsa_is_v2_area_router_lsa(&lsa) &&
        !spf_lsa_is_v2_area_router_lsa(NULL))
        hits++;
    lsa.type = LIBOSPF_LSA_NETWORK;
    if (spf_lsa_is_v2_area_network_lsa(&lsa))
        hits++;
    lsa.type = LIBOSPF_LSA_SUMMARY;
    if (spf_lsa_is_v2_area_summary_lsa(&lsa))
        hits++;
    lsa.type = LIBOSPF_LSA_ASBR_SUMMARY;
    if (spf_lsa_is_v2_area_asbr_summary_lsa(&lsa))
        hits++;
    lsa.type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    if (spf_lsa_is_v2_as_external_lsa(&lsa))
        hits++;
    lsa.type = LIBOSPF_LSA_NSSA;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    if (spf_lsa_is_v2_as_external_lsa(&lsa))
        hits++;

    memset(&lsa, 0, sizeof(lsa));
    lsa.body = body;
    lsa.body_len = sizeof(body);
    body[3] = 2u;
    body[4] = 0x0a;
    body[7] = 1u;
    body[8] = 0x0a;
    body[11] = 2u;
    body[12] = OSPF_V2_ROUTER_LINK_TYPE_P2P;
    body[13] = 1u;
    body[14] = 0u;
    body[15] = 5u;
    body[16] = 1u;
    body[19] = 50u;
    body[20] = 0x0a;
    body[23] = 3u;
    body[24] = 0x0a;
    body[27] = 4u;
    body[28] = OSPF_V2_ROUTER_LINK_TYPE_TRANSIT;
    body[30] = 0u;
    body[31] = 7u;
    offset = OSPF_V2_ROUTER_LSA_BASE_LEN;
    if (spf_router_lsa_next_link(&lsa, &offset, &link) == LIBOSPF_OK &&
        offset == 20u && spf_router_lsa_next_link(&lsa, &offset, &link) ==
                           LIBOSPF_OK &&
        spf_router_lsa_finish_links(&lsa, offset) == LIBOSPF_OK)
        hits++;
    offset = 33u;
    if (spf_router_lsa_next_link(&lsa, &offset, &link) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    body[13] = 4u;
    offset = OSPF_V2_ROUTER_LSA_BASE_LEN;
    if (spf_router_lsa_next_link(&lsa, &offset, &link) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    body[13] = 0u;
    if (spf_router_lsa_find_p2p_link_data(&lsa, 0x0a000001u, &has_link,
                                          &link_data) == LIBOSPF_OK &&
        has_link && link_data == 0x0a000002u)
        hits++;
    if (spf_router_lsa_find_transit_link_data(&lsa, 0x0a000003u, &has_link,
                                              NULL) == LIBOSPF_OK && has_link)
        hits++;

    memset(body, 0, sizeof(body));
    lsa.body_len = 12u;
    body[7] = 1u;
    body[8] = 2u;
    body[11] = 2u;
    if (spf_network_lsa_has_attached_router(&lsa, 0x00000002u, &attached) ==
            LIBOSPF_OK &&
        attached)
        hits++;
    if (spf_network_lsa_has_attached_router(&lsa, 0x00000003u, &attached) ==
            LIBOSPF_OK &&
        !attached)
        hits++;
    lsa.body_len = 7u;
    if (spf_network_lsa_has_attached_router(&lsa, 0u, &attached) ==
        LIBOSPF_ERR_BAD_LEN)
        hits++;

    memset(&lsa, 0, sizeof(lsa));
    memset(&other, 0, sizeof(other));
    lsa.id = 2u;
    lsa.adv_router = 2u;
    other.id = 1u;
    other.adv_router = 1u;
    items[0] = &lsa;
    items[1] = &other;
    if (spf_find_router_index(items, 2u, 1u) == 1u &&
        spf_find_router_index(items, 2u, 3u) == 2u)
        hits++;
    if (spf_build_router_index(items, 2u, &router_index) == LIBOSPF_OK &&
        spf_router_index_lookup(router_index, 2u, 1u) == 1u &&
        spf_router_index_lookup(router_index, 2u, 4u) == 2u)
        hits++;
    if (spf_build_network_index(items, 2u, &network_index) == LIBOSPF_OK &&
        spf_network_index_lookup(network_index, 2u, 2u) == 0u &&
        spf_network_index_lookup(network_index, 2u, 4u) == 2u)
        hits++;
    libospf_free(router_index);
    libospf_free(network_index);
    router_index = NULL;
    network_index = NULL;
    if (spf_build_router_index(items, 0u, &router_index) == LIBOSPF_OK &&
        router_index == NULL)
        hits++;
    if (spf_build_network_index(items, 0u, &network_index) == LIBOSPF_OK &&
        network_index == NULL)
        hits++;
    {
        spf_router_index_entry_t left = {.router_id = 1u};
        spf_router_index_entry_t right = {.router_id = 2u};
        spf_network_index_entry_t nleft = {.link_state_id = 3u};
        spf_network_index_entry_t nright = {.link_state_id = 2u};

        if (spf_router_index_compare(&left, &right) < 0 &&
            spf_router_index_compare(&right, &left) > 0 &&
            spf_router_index_compare(&left, &left) == 0 &&
            spf_network_index_compare(&nleft, &nright) > 0 &&
            spf_network_index_compare(&nright, &nleft) < 0 &&
            spf_network_index_compare(&nleft, &nleft) == 0)
            hits++;
    }

    memset(body, 0, sizeof(body));
    lsa.body = body;
    lsa.body_len = OSPF_V2_SUMMARY_LSA_BODY_LEN;
    lsa.id = 0x0a010203u;
    body[0] = 0xffu;
    body[1] = 0xffu;
    body[2] = 0xffu;
    body[5] = 0x01u;
    body[6] = 0x02u;
    body[7] = 0x03u;
    if (spf_summary_lsa_route_fields(&lsa, &prefix, &mask, &prefix_len,
                                     &metric) == LIBOSPF_OK &&
        prefix == 0x0a010200u && mask == 0xffffff00u && prefix_len == 24u &&
        metric == 0x010203u)
        hits++;
    body[0] = 0xffu;
    body[1] = 0x00u;
    body[2] = 0xffu;
    if (spf_summary_lsa_route_fields(&lsa, &prefix, &mask, &prefix_len,
                                     &metric) == LIBOSPF_ERR_NOT_FOUND)
        hits++;
    lsa.body_len = 7u;
    if (spf_summary_lsa_route_fields(&lsa, &prefix, &mask, &prefix_len,
                                     &metric) == LIBOSPF_ERR_BAD_LEN)
        hits++;

    memset(body, 0, sizeof(body));
    lsa.body = body;
    lsa.body_len = OSPF_V2_SUMMARY_LSA_BODY_LEN;
    body[7] = 9u;
    if (spf_asbr_summary_lsa_route_fields(&lsa, &metric) == LIBOSPF_OK &&
        metric == 9u)
        hits++;
    body[3] = 1u;
    if (spf_asbr_summary_lsa_route_fields(&lsa, &metric) ==
        LIBOSPF_ERR_BAD_LEN)
        hits++;

    memset(body, 0, sizeof(body));
    lsa.body = body;
    lsa.body_len = OSPF_V2_EXTERNAL_LSA_MIN_BODY_LEN;
    lsa.id = 0x0a020304u;
    lsa.type = LIBOSPF_LSA_AS_EXTERNAL;
    body[0] = 0xffu;
    body[1] = 0xffu;
    body[2] = 0x00u;
    body[5] = 7u;
    body[15] = 0x44u;
    if (spf_external_lsa_route_fields(&lsa, &prefix, &mask, &prefix_len,
                                      &metric, &path_type, &type2_metric,
                                      &tag) == LIBOSPF_OK &&
        prefix == 0x0a020000u && metric == 7u &&
        path_type == LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1 && !type2_metric &&
        tag == 0x44u)
        hits++;
    body[4] = OSPF_V2_EXTERNAL_TYPE2_FLAG;
    if (spf_external_lsa_route_fields(&lsa, &prefix, &mask, &prefix_len,
                                      &metric, &path_type, &type2_metric,
                                      &tag) == LIBOSPF_OK &&
        path_type == LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2 && type2_metric)
        hits++;
    lsa.type = LIBOSPF_LSA_NSSA;
    if (spf_external_lsa_route_fields(&lsa, &prefix, &mask, &prefix_len,
                                      &metric, &path_type, &type2_metric,
                                      &tag) == LIBOSPF_OK &&
        path_type == LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL)
        hits++;
    body[0] = 0xffu;
    body[1] = 0x00u;
    body[2] = 0xffu;
    if (spf_external_lsa_route_fields(&lsa, &prefix, &mask, &prefix_len,
                                      &metric, &path_type, &type2_metric,
                                      &tag) == LIBOSPF_ERR_NOT_FOUND)
        hits++;
    lsa.body_len = 17u;
    if (spf_external_lsa_route_fields(&lsa, &prefix, &mask, &prefix_len,
                                      &metric, &path_type, &type2_metric,
                                      &tag) == LIBOSPF_ERR_BAD_LEN)
        hits++;

    {
        const libospf_lsa_t *routers[2];
        const libospf_lsa_t *summaries[3];
        libospf_lsa_t root;
        libospf_lsa_t asbr;
        libospf_lsa_t summary_a;
        libospf_lsa_t summary_b;
        uint8_t summary_body_a[8] = {0};
        uint8_t summary_body_b[8] = {0};
        uint32_t distances[2] = {5u, UINT32_MAX};
        uint32_t hops[2] = {0x01010101u, 0x02020202u};

        memset(&root, 0, sizeof(root));
        memset(&asbr, 0, sizeof(asbr));
        memset(&summary_a, 0, sizeof(summary_a));
        memset(&summary_b, 0, sizeof(summary_b));
        root.id = root.adv_router = 1u;
        asbr.id = asbr.adv_router = 2u;
        routers[0] = &root;
        routers[1] = &asbr;
        if (spf_resolve_asbr(routers, 2u, NULL, 0u, distances, hops, 1u, 0,
                             &cost, &first_hop, &reachable) == LIBOSPF_OK &&
            reachable && cost == 5u && first_hop == hops[0])
            hits++;
        if (spf_resolve_asbr(routers, 2u, NULL, 0u, distances, hops, 2u, 0,
                             &cost, &first_hop, &reachable) == LIBOSPF_OK &&
            !reachable)
            hits++;

        summary_a.id = 9u;
        summary_a.adv_router = 1u;
        summary_a.body = summary_body_a;
        summary_a.body_len = sizeof(summary_body_a);
        summary_body_a[7] = 4u;
        summary_b.id = 2u;
        summary_b.adv_router = 1u;
        summary_b.body = summary_body_b;
        summary_b.body_len = sizeof(summary_body_b);
        summary_body_b[7] = 6u;
        summaries[0] = &summary_a;
        summaries[1] = &summary_b;
        distances[1] = UINT32_MAX;
        if (spf_resolve_asbr(routers, 2u, summaries, 2u, distances, hops, 2u,
                             1, &cost, &first_hop, &reachable) ==
                LIBOSPF_OK &&
            reachable && cost == 11u)
            hits++;
        summary_b.body_len = 7u;
        summaries[0] = &summary_b;
        if (spf_resolve_asbr(routers, 2u, summaries, 1u, distances, hops, 2u,
                             1, &cost, &first_hop, &reachable) ==
            LIBOSPF_ERR_BAD_LEN)
            hits++;
    }

    return hits;
}
/* GCOVR_EXCL_STOP */
#endif
