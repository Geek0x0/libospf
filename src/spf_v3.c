#include "spf_internal.h"

#include <libospf/alloc.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define OSPF_V3_ROUTER_LSA_BASE_LEN 4u
#define OSPF_V3_ROUTER_LSA_LINK_LEN 16u
#define OSPF_V3_NETWORK_LSA_BASE_LEN 4u
#define OSPF_V3_LINK_LSA_BASE_LEN 24u
#define OSPF_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN 12u
#define OSPF_V3_INTER_AREA_PREFIX_LSA_MIN_BODY_LEN 8u
#define OSPF_V3_INTER_AREA_ROUTER_LSA_BODY_LEN 12u
#define OSPF_V3_EXTERNAL_LSA_MIN_BODY_LEN 8u
#define OSPF_V3_PREFIX_ENTRY_BASE_LEN 4u
#define OSPF_V3_AREA_SCOPE_BITS 0x2000u
#define OSPF_V3_AS_SCOPE_BITS 0x4000u
#define OSPF_V3_ROUTER_LSA_RAW_TYPE                                           \
    (OSPF_V3_AREA_SCOPE_BITS | LIBOSPF_LSA_ROUTER)
#define OSPF_V3_NETWORK_LSA_RAW_TYPE                                          \
    (OSPF_V3_AREA_SCOPE_BITS | LIBOSPF_LSA_NETWORK)
#define OSPF_V3_INTER_AREA_PREFIX_LSA_RAW_TYPE                                \
    (OSPF_V3_AREA_SCOPE_BITS | LIBOSPF_LSA_V3_INTER_AREA_PREFIX)
#define OSPF_V3_INTER_AREA_ROUTER_LSA_RAW_TYPE                                \
    (OSPF_V3_AREA_SCOPE_BITS | LIBOSPF_LSA_V3_INTER_AREA_ROUTER)
#define OSPF_V3_AS_EXTERNAL_LSA_RAW_TYPE                                      \
    (OSPF_V3_AS_SCOPE_BITS | LIBOSPF_LSA_V3_AS_EXTERNAL)
#define OSPF_V3_NSSA_LSA_RAW_TYPE                                             \
    (OSPF_V3_AREA_SCOPE_BITS | LIBOSPF_LSA_V3_NSSA)
#define OSPF_V3_ROUTER_LINK_TYPE_P2P 1u
#define OSPF_V3_ROUTER_LINK_TYPE_TRANSIT 2u
#define OSPF_V3_EXTERNAL_TYPE2_FLAG 0x40u
#define OSPF_V3_EXTERNAL_FORWARDING_ADDR_FLAG 0x20u
#define OSPF_V3_EXTERNAL_TAG_FLAG 0x10u

static uint16_t spf_get_u16(const uint8_t *p)
{
    return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static uint32_t spf_get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t spf_get_u24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) |
           (uint32_t)p[2];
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

static int spf_lsa_is_v3_inter_area_prefix_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_3 &&
           lsa->type == LIBOSPF_LSA_V3_INTER_AREA_PREFIX &&
           lsa->scope == LIBOSPF_LSA_SCOPE_AREA;
}

static int spf_lsa_is_v3_inter_area_router_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_3 &&
           lsa->type == LIBOSPF_LSA_V3_INTER_AREA_ROUTER &&
           lsa->scope == LIBOSPF_LSA_SCOPE_AREA;
}

static int spf_lsa_is_v3_external_lsa(const libospf_lsa_t *lsa)
{
    return lsa != NULL && lsa->version == LIBOSPF_VERSION_3 &&
           ((lsa->type == LIBOSPF_LSA_V3_AS_EXTERNAL &&
             lsa->scope == LIBOSPF_LSA_SCOPE_AS) ||
            (lsa->type == LIBOSPF_LSA_V3_NSSA &&
             lsa->scope == LIBOSPF_LSA_SCOPE_AREA));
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

typedef struct spf_v3_index_entry {
    uint32_t first;
    uint32_t second;
    size_t index;
} spf_v3_index_entry_t;

static int spf_v3_index_compare(const void *a, const void *b)
{
    const spf_v3_index_entry_t *left = a;
    const spf_v3_index_entry_t *right = b;

    if (left->first < right->first)
        return -1;
    if (left->first > right->first)
        return 1;
    if (left->second < right->second)
        return -1;
    if (left->second > right->second)
        return 1;
    return 0;
}

static libospf_err_t spf_v3_build_index(
    const libospf_lsa_t **items, size_t count, int router_by_adv,
    spf_v3_index_entry_t **index_out)
{
    spf_v3_index_entry_t *index;

    *index_out = NULL;
    if (count == 0u)
        return LIBOSPF_OK;

    index = libospf_calloc(count, sizeof(*index));
    if (index == NULL)
        return LIBOSPF_ERR_NOMEM;
    for (size_t i = 0; i < count; i++) {
        index[i].first = router_by_adv ? items[i]->adv_router : items[i]->id;
        index[i].second = router_by_adv ? 0u : items[i]->adv_router;
        index[i].index = i;
    }
    qsort(index, count, sizeof(*index), spf_v3_index_compare);
    *index_out = index;
    return LIBOSPF_OK;
}

static size_t spf_v3_index_lookup(const spf_v3_index_entry_t *index,
                                  size_t count, uint32_t first,
                                  uint32_t second)
{
    size_t lo = 0;
    size_t hi = count;

    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;

        if (index[mid].first < first ||
            (index[mid].first == first && index[mid].second < second))
            lo = mid + 1u;
        else
            hi = mid;
    }
    if (lo < count && index[lo].first == first && index[lo].second == second)
        return index[lo].index;
    return count;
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
    const spf_v3_index_entry_t *router_index,
    const spf_v3_index_entry_t *network_index,
    uint32_t root_router_id, uint32_t *router_distances,
    uint32_t *network_distances, size_t *router_parent,
    size_t *network_parent, uint32_t *router_first_hop_router,
    uint32_t *router_first_hop_interface,
    uint32_t *network_first_hop_router,
    uint32_t *network_first_hop_interface)
{
    ospf_spf_heap_t heap = {0};
    int *done;
    size_t total = router_count + network_count;
    size_t root;
    size_t i;
    libospf_err_t rc;

    root = spf_v3_index_lookup(router_index, router_count, root_router_id, 0u);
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
            size_t offset = OSPF_V3_ROUTER_LSA_BASE_LEN;

            if (lsa->body == NULL ||
                lsa->body_len < OSPF_V3_ROUTER_LSA_BASE_LEN) {
                rc = LIBOSPF_ERR_BAD_LEN;
                goto done;
            }

            while (offset < lsa->body_len) {
                const uint8_t *link;
                uint16_t metric;
                libospf_err_t err =
                    spf_v3_router_lsa_next_link(lsa, &offset, &link);

                if (err != LIBOSPF_OK) {
                    rc = err;
                    goto done;
                }

                metric = spf_get_u16(link + 2);
                if (link[0] == OSPF_V3_ROUTER_LINK_TYPE_P2P) {
                    uint32_t peer_router_id = spf_get_u32(link + 12);
                    uint32_t peer_interface_id = spf_get_u32(link + 8);
                    uint32_t local_interface_id = spf_get_u32(link + 4);
                    size_t w = spf_v3_index_lookup(
                        router_index, router_count, peer_router_id, 0u);
                    int reverse = 0;
                    uint32_t reverse_interface_id = 0u;

                    if (w == router_count || done[w])
                        continue;

                    err = spf_v3_router_lsa_find_p2p_link(
                        routers[w], lsa->adv_router, local_interface_id,
                        &reverse, &reverse_interface_id);
                    if (err != LIBOSPF_OK) {
                        rc = err;
                        goto done;
                    }
                    if (!reverse || reverse_interface_id != peer_interface_id)
                        continue;

                    if (UINT32_MAX - best >= metric &&
                        best + metric < router_distances[w]) {
                        uint32_t candidate = best + metric;

                        router_distances[w] = candidate;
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
                        rc = spf_heap_push(&heap, w, candidate);
                        if (rc != LIBOSPF_OK)
                            goto done;
                    }
                } else if (link[0] == OSPF_V3_ROUTER_LINK_TYPE_TRANSIT) {
                    uint32_t network_id = spf_get_u32(link + 8);
                    uint32_t network_adv_router = spf_get_u32(link + 12);
                    size_t w = spf_v3_index_lookup(
                        network_index, network_count, network_id,
                        network_adv_router);
                    int attached = 0;

                    if (w == network_count || done[router_count + w])
                        continue;

                    err = spf_v3_network_lsa_has_attached_router(
                        networks[w], lsa->adv_router, &attached);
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
                        if (v == root) {
                            network_first_hop_router[w] = 0u;
                            network_first_hop_interface[w] = 0u;
                        } else {
                            network_first_hop_router[w] =
                                router_first_hop_router[v];
                            network_first_hop_interface[w] =
                                router_first_hop_interface[v];
                        }
                        rc = spf_heap_push(&heap, router_count + w,
                                           candidate);
                        if (rc != LIBOSPF_OK)
                            goto done;
                    }
                }
            }

            if (spf_v3_router_lsa_finish_links(lsa, offset) != LIBOSPF_OK) {
                rc = LIBOSPF_ERR_BAD_LEN;
                goto done;
            }
        } else {
            size_t n = v - router_count;
            const libospf_lsa_t *lsa = networks[n];
            size_t offset;

            if (lsa->body == NULL ||
                lsa->body_len < OSPF_V3_NETWORK_LSA_BASE_LEN ||
                ((lsa->body_len - OSPF_V3_NETWORK_LSA_BASE_LEN) % 4u) != 0u) {
                rc = LIBOSPF_ERR_BAD_LEN;
                goto done;
            }

            for (offset = OSPF_V3_NETWORK_LSA_BASE_LEN;
                 offset < lsa->body_len; offset += 4u) {
                uint32_t router_id = spf_get_u32(lsa->body + offset);
                size_t w = spf_v3_index_lookup(router_index, router_count,
                                               router_id, 0u);
                int reverse = 0;
                uint32_t interface_id = 0u;
                libospf_err_t err;

                if (w == router_count || done[w])
                    continue;

                err = spf_v3_router_lsa_find_transit_link(
                    routers[w], lsa->id, lsa->adv_router, &reverse,
                    &interface_id);
                if (err != LIBOSPF_OK) {
                    rc = err;
                    goto done;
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
        libospf_route_t route;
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

        libospf_route_init(&route);
        spf_ipv6_prefix_set(&route.prefix, prefix, entry[0]);
        spf_ipv6_mask_set(&route.mask, entry[0]);
        route.destination_type = LIBOSPF_ROUTE_DEST_NETWORK;
        route.prefix_len = entry[0];
        err = ospf_route_set_single_next_hop(&route, &next_hop, lsa->adv_router);
        if (err != LIBOSPF_OK)
            return err;
        route.metric = base_cost + prefix_metric;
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

    return offset == lsa->body_len ? LIBOSPF_OK : LIBOSPF_ERR_BAD_LEN;
}

static int spf_v3_route_matches_ipv6(const libospf_route_t *route,
                                     const libospf_addr_t *prefix,
                                     const libospf_addr_t *mask)
{
    return route->prefix.family == LIBOSPF_ADDR_FAMILY_IPV6 &&
           route->mask.family == LIBOSPF_ADDR_FAMILY_IPV6 &&
           memcmp(route->prefix.bytes.ipv6, prefix->bytes.ipv6, 16u) == 0 &&
           memcmp(route->mask.bytes.ipv6, mask->bytes.ipv6, 16u) == 0;
}

static libospf_route_t *spf_v3_route_find_ipv6(ospf_spf_impl_t *impl,
                                               const libospf_addr_t *prefix,
                                               const libospf_addr_t *mask)
{
    size_t i;

    for (i = 0; i < ospf_spf_route_count(impl); i++) {
        libospf_route_t *route = ospf_spf_route_at(impl, i);

        if (spf_v3_route_matches_ipv6(route, prefix, mask))
            return route;
    }

    return NULL;
}

static libospf_err_t spf_v3_parse_metric_prefix(
    const libospf_lsa_t *lsa, size_t min_body_len, uint8_t prefix_offset,
    int allow_external_optional_fields, uint32_t *metric, uint8_t *prefix_len,
    uint8_t prefix[16], libospf_addr_t *prefix_addr, libospf_addr_t *mask)
{
    size_t prefix_bytes;
    size_t expected_len;
    uint16_t ref_type;
    libospf_err_t err;

    if (lsa->body == NULL || lsa->body_len < min_body_len)
        return LIBOSPF_ERR_BAD_LEN;

    *metric = spf_get_u24(lsa->body + 1);
    *prefix_len = lsa->body[prefix_offset];
    err = spf_v3_prefix_bytes(*prefix_len, &prefix_bytes);
    if (err != LIBOSPF_OK)
        return err;

    expected_len = (size_t)prefix_offset + 4u + prefix_bytes;
    if (allow_external_optional_fields) {
        ref_type = spf_get_u16(lsa->body + prefix_offset + 2u);
        if ((lsa->body[0] & OSPF_V3_EXTERNAL_FORWARDING_ADDR_FLAG) != 0u)
            expected_len += 16u;
        if ((lsa->body[0] & OSPF_V3_EXTERNAL_TAG_FLAG) != 0u)
            expected_len += 4u;
        if (ref_type != 0u)
            expected_len += 4u;
    }
    if (lsa->body_len != expected_len)
        return LIBOSPF_ERR_BAD_LEN;

    memset(prefix, 0, 16u);
    if (prefix_bytes != 0u)
        memcpy(prefix, lsa->body + prefix_offset + 4u, prefix_bytes);
    spf_ipv6_prefix_set(prefix_addr, prefix, *prefix_len);
    spf_ipv6_mask_set(mask, *prefix_len);
    return LIBOSPF_OK;
}

static libospf_err_t spf_v3_append_or_replace_route(ospf_spf_impl_t *impl,
                                                    libospf_route_t *candidate,
                                                    int external_type2)
{
    libospf_route_t *route =
        spf_v3_route_find_ipv6(impl, &candidate->prefix, &candidate->mask);
    libospf_err_t err;

    if (route != NULL) {
        libospf_route_t replacement;

        if (!ospf_route_is_better(candidate, route))
            return LIBOSPF_OK;

        libospf_route_init(&replacement);
        err = ospf_route_copy(&replacement, candidate);
        if (err != LIBOSPF_OK)
            return err;
        libospf_route_destroy(route);
        *route = replacement;
        ospf_route_set_external_type2(impl, route, external_type2);
        return LIBOSPF_OK;
    }

    err = ospf_route_append(impl, candidate);
    if (err == LIBOSPF_OK && external_type2)
        ospf_route_set_external_type2(
            impl, spf_v3_route_find_ipv6(impl, &candidate->prefix,
                                         &candidate->mask),
            external_type2);
    return err;
}

static libospf_err_t spf_v3_append_inter_area_prefix_route(
    ospf_spf_impl_t *impl, const libospf_lsa_t *lsa,
    const libospf_lsa_t **routers, size_t router_count,
    const uint32_t *router_distances,
    const uint32_t *router_first_hop_router,
    const uint32_t *router_first_hop_interface, const libospf_lsa_t **links,
    size_t link_count)
{
    size_t abr_index = spf_v3_find_router_index(routers, router_count,
                                                lsa->adv_router);
    uint32_t prefix_metric;
    uint32_t route_metric;
    uint8_t prefix_len;
    uint8_t prefix[16];
    libospf_addr_t next_hop;
    libospf_route_t candidate;
    int next_hop_resolved = 0;
    libospf_err_t err;

    if (abr_index == router_count || router_distances[abr_index] == UINT32_MAX)
        return LIBOSPF_OK;

    libospf_route_init(&candidate);
    err = spf_v3_parse_metric_prefix(
        lsa, OSPF_V3_INTER_AREA_PREFIX_LSA_MIN_BODY_LEN, 4u, 0,
        &prefix_metric, &prefix_len, prefix, &candidate.prefix,
        &candidate.mask);
    if (err != LIBOSPF_OK)
        return err;
    if (UINT32_MAX - router_distances[abr_index] < prefix_metric)
        return LIBOSPF_OK;
    route_metric = router_distances[abr_index] + prefix_metric;

    err = spf_v3_resolve_next_hop(
        &next_hop, links, link_count, router_first_hop_router[abr_index],
        router_first_hop_interface[abr_index], &next_hop_resolved);
    if (err != LIBOSPF_OK)
        return err;
    if (!next_hop_resolved)
        return LIBOSPF_OK;

    candidate.destination_type = LIBOSPF_ROUTE_DEST_NETWORK;
    candidate.prefix_len = prefix_len;
    err = ospf_route_set_single_next_hop(&candidate, &next_hop,
                                         lsa->adv_router);
    if (err != LIBOSPF_OK)
        return err;
    candidate.metric = route_metric;
    candidate.area_id = 0u;
    candidate.adv_router = lsa->adv_router;
    candidate.origin.raw_type = lsa->raw_type;
    candidate.origin.id = lsa->id;
    candidate.origin.adv_router = lsa->adv_router;
    candidate.path_type = LIBOSPF_ROUTE_PATH_INTER_AREA;
    err = spf_v3_append_or_replace_route(impl, &candidate, 0);
    libospf_route_destroy(&candidate);
    return err;
}

static libospf_err_t spf_v3_inter_area_router_lsa_metric(
    const libospf_lsa_t *lsa, uint32_t *metric)
{
    if (lsa->body == NULL ||
        lsa->body_len != OSPF_V3_INTER_AREA_ROUTER_LSA_BODY_LEN)
        return LIBOSPF_ERR_BAD_LEN;
    if (spf_get_u32(lsa->body + 8) != lsa->id)
        return LIBOSPF_ERR_BAD_LEN;

    *metric = spf_get_u24(lsa->body + 5);
    return LIBOSPF_OK;
}

static libospf_err_t spf_v3_resolve_asbr(
    const libospf_lsa_t **routers, size_t router_count,
    const libospf_lsa_t **router_summaries, size_t router_summary_count,
    const uint32_t *router_distances,
    const uint32_t *router_first_hop_router,
    const uint32_t *router_first_hop_interface, uint32_t asbr,
    int allow_summary, uint32_t *cost, uint32_t *first_hop_router,
    uint32_t *first_hop_interface, int *reachable)
{
    size_t router_index;
    size_t i;
    uint32_t best_cost = UINT32_MAX;
    uint32_t best_adv_router = UINT32_MAX;
    uint32_t best_first_hop_router = 0u;
    uint32_t best_first_hop_interface = 0u;

    *reachable = 0;
    router_index = spf_v3_find_router_index(routers, router_count, asbr);
    if (router_index != router_count &&
        router_distances[router_index] != UINT32_MAX) {
        *cost = router_distances[router_index];
        *first_hop_router = router_first_hop_router[router_index];
        *first_hop_interface = router_first_hop_interface[router_index];
        *reachable = 1;
        return LIBOSPF_OK;
    }

    if (!allow_summary)
        return LIBOSPF_OK;

    for (i = 0; i < router_summary_count; i++) {
        size_t abr_index;
        uint32_t summary_metric;
        uint32_t candidate_cost;
        libospf_err_t err;

        if (router_summaries[i]->id != asbr)
            continue;
        err = spf_v3_inter_area_router_lsa_metric(router_summaries[i],
                                                  &summary_metric);
        if (err != LIBOSPF_OK)
            return err;
        abr_index = spf_v3_find_router_index(routers, router_count,
                                             router_summaries[i]->adv_router);
        if (abr_index == router_count ||
            router_distances[abr_index] == UINT32_MAX)
            continue;
        if (UINT32_MAX - router_distances[abr_index] < summary_metric)
            continue;
        candidate_cost = router_distances[abr_index] + summary_metric;
        if (candidate_cost < best_cost ||
            (candidate_cost == best_cost &&
             router_summaries[i]->adv_router < best_adv_router)) {
            best_cost = candidate_cost;
            best_adv_router = router_summaries[i]->adv_router;
            best_first_hop_router = router_first_hop_router[abr_index];
            best_first_hop_interface = router_first_hop_interface[abr_index];
        }
    }

    if (best_cost != UINT32_MAX) {
        *cost = best_cost;
        *first_hop_router = best_first_hop_router;
        *first_hop_interface = best_first_hop_interface;
        *reachable = 1;
    }

    return LIBOSPF_OK;
}

static libospf_err_t spf_v3_append_external_route(
    ospf_spf_impl_t *impl, const libospf_lsa_t *lsa,
    const libospf_lsa_t **routers, size_t router_count,
    const libospf_lsa_t **router_summaries, size_t router_summary_count,
    const uint32_t *router_distances,
    const uint32_t *router_first_hop_router,
    const uint32_t *router_first_hop_interface, const libospf_lsa_t **links,
    size_t link_count)
{
    uint32_t external_metric;
    uint32_t asbr_cost;
    uint32_t route_metric;
    uint32_t current_asbr_cost;
    uint32_t current_first_hop_router;
    uint32_t current_first_hop_interface;
    uint32_t first_hop_router;
    uint32_t first_hop_interface;
    uint8_t prefix_len;
    uint8_t prefix[16];
    int reachable = 0;
    int type2_metric;
    int next_hop_resolved = 0;
    libospf_route_path_type_t path_type;
    libospf_addr_t next_hop;
    libospf_route_t *route;
    libospf_route_t candidate;
    libospf_err_t err;

    libospf_route_init(&candidate);
    err = spf_v3_parse_metric_prefix(
        lsa, OSPF_V3_EXTERNAL_LSA_MIN_BODY_LEN, 4u, 1, &external_metric,
        &prefix_len, prefix, &candidate.prefix, &candidate.mask);
    if (err != LIBOSPF_OK)
        return err;

    type2_metric = (lsa->body[0] & OSPF_V3_EXTERNAL_TYPE2_FLAG) != 0u;
    path_type = lsa->type == LIBOSPF_LSA_V3_NSSA
                    ? LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL
                    : (type2_metric ? LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2
                                    : LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1);

    err = spf_v3_resolve_asbr(
        routers, router_count, router_summaries, router_summary_count,
        router_distances, router_first_hop_router, router_first_hop_interface,
        lsa->adv_router, lsa->type != LIBOSPF_LSA_V3_NSSA,
        &asbr_cost, &first_hop_router, &first_hop_interface, &reachable);
    if (err != LIBOSPF_OK)
        return err;
    if (!reachable)
        return LIBOSPF_OK;

    if (type2_metric) {
        route_metric = external_metric;
    } else {
        if (UINT32_MAX - asbr_cost < external_metric)
            return LIBOSPF_OK;
        route_metric = asbr_cost + external_metric;
    }

    err = spf_v3_resolve_next_hop(&next_hop, links, link_count,
                                  first_hop_router, first_hop_interface,
                                  &next_hop_resolved);
    if (err != LIBOSPF_OK)
        return err;
    if (!next_hop_resolved)
        return LIBOSPF_OK;

    route = spf_v3_route_find_ipv6(impl, &candidate.prefix, &candidate.mask);
    if (route != NULL) {
        if (!ospf_route_path_type_is_external(route->path_type))
            return LIBOSPF_OK;

        current_asbr_cost = UINT32_MAX;
        current_first_hop_router = 0u;
        current_first_hop_interface = 0u;
        if (route_metric == route->metric) {
            err = spf_v3_resolve_asbr(
                routers, router_count, router_summaries, router_summary_count,
                router_distances, router_first_hop_router,
                router_first_hop_interface, route->adv_router,
                route->path_type != LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL,
                &current_asbr_cost, &current_first_hop_router,
                &current_first_hop_interface, &reachable);
            if (err != LIBOSPF_OK)
                return err;
            if (!reachable)
                return LIBOSPF_OK;
        }

        if (!ospf_route_external_is_better(
                route, path_type, type2_metric, route_metric, asbr_cost,
                lsa->adv_router, first_hop_router,
                ospf_route_external_type2_at(impl, route), current_asbr_cost,
                current_first_hop_router))
            return LIBOSPF_OK;
    }

    candidate.destination_type = LIBOSPF_ROUTE_DEST_NETWORK;
    candidate.prefix_len = prefix_len;
    err = ospf_route_set_single_next_hop(&candidate, &next_hop,
                                         lsa->adv_router);
    if (err != LIBOSPF_OK)
        return err;
    candidate.metric = route_metric;
    candidate.type2_metric = type2_metric ? external_metric : 0u;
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
    if (err == LIBOSPF_OK && type2_metric)
        ospf_route_set_external_type2(
            impl, spf_v3_route_find_ipv6(impl, &candidate.prefix,
                                         &candidate.mask),
            type2_metric);
    libospf_route_destroy(&candidate);
    return err;
}

static libospf_err_t spf_v3_validate_lsas(
    const libospf_lsa_t **routers, size_t router_count,
    const libospf_lsa_t **networks, size_t network_count,
    const libospf_lsa_t **links, size_t link_count,
    const libospf_lsa_t **prefixes, size_t prefix_count,
    const libospf_lsa_t **inter_area_prefixes,
    size_t inter_area_prefix_count, const libospf_lsa_t **router_summaries,
    size_t router_summary_count, const libospf_lsa_t **externals,
    size_t external_count)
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

    for (i = 0; i < inter_area_prefix_count; i++) {
        uint32_t metric;
        uint8_t prefix_len;
        uint8_t prefix[16];
        libospf_addr_t prefix_addr;
        libospf_addr_t mask;
        libospf_err_t err = spf_v3_parse_metric_prefix(
            inter_area_prefixes[i], OSPF_V3_INTER_AREA_PREFIX_LSA_MIN_BODY_LEN,
            4u, 0, &metric, &prefix_len, prefix, &prefix_addr, &mask);

        if (err != LIBOSPF_OK)
            return err;
    }

    for (i = 0; i < router_summary_count; i++) {
        uint32_t metric;
        libospf_err_t err =
            spf_v3_inter_area_router_lsa_metric(router_summaries[i], &metric);

        if (err != LIBOSPF_OK)
            return err;
    }

    for (i = 0; i < external_count; i++) {
        uint32_t metric;
        uint8_t prefix_len;
        uint8_t prefix[16];
        libospf_addr_t prefix_addr;
        libospf_addr_t mask;
        libospf_err_t err = spf_v3_parse_metric_prefix(
            externals[i], OSPF_V3_EXTERNAL_LSA_MIN_BODY_LEN, 4u, 1, &metric,
            &prefix_len, prefix, &prefix_addr, &mask);

        if (err != LIBOSPF_OK)
            return err;
    }

    return LIBOSPF_OK;
}

libospf_err_t ospf_spf_run_v3(ospf_spf_impl_t *impl)
{
    const libospf_lsa_t **routers = NULL;
    const libospf_lsa_t **networks = NULL;
    const libospf_lsa_t **links = NULL;
    const libospf_lsa_t **prefixes = NULL;
    const libospf_lsa_t **inter_area_prefixes = NULL;
    const libospf_lsa_t **router_summaries = NULL;
    const libospf_lsa_t **externals = NULL;
    uint32_t *router_distances = NULL;
    uint32_t *network_distances = NULL;
    size_t *router_parent = NULL;
    size_t *network_parent = NULL;
    uint32_t *router_first_hop_router = NULL;
    uint32_t *router_first_hop_interface = NULL;
    uint32_t *network_first_hop_router = NULL;
    uint32_t *network_first_hop_interface = NULL;
    spf_v3_index_entry_t *router_index = NULL;
    spf_v3_index_entry_t *network_index = NULL;
    size_t router_count = 0;
    size_t network_count = 0;
    size_t link_count = 0;
    size_t prefix_count = 0;
    size_t inter_area_prefix_count = 0;
    size_t router_summary_count = 0;
    size_t external_count = 0;
    size_t i;
    libospf_err_t err = LIBOSPF_OK;

    for (i = 0; i < ospf_spf_snapshot_count(impl); i++) {
        const libospf_lsa_t *lsa = ospf_spf_snapshot_items(impl)[i];

        if (spf_lsa_is_v3_area_router_lsa(lsa))
            router_count++;
        else if (spf_lsa_is_v3_area_network_lsa(lsa))
            network_count++;
        else if (spf_lsa_is_v3_link_lsa(lsa))
            link_count++;
        else if (spf_lsa_is_v3_area_intra_prefix_lsa(lsa))
            prefix_count++;
        else if (spf_lsa_is_v3_inter_area_prefix_lsa(lsa))
            inter_area_prefix_count++;
        else if (spf_lsa_is_v3_inter_area_router_lsa(lsa))
            router_summary_count++;
        else if (spf_lsa_is_v3_external_lsa(lsa))
            external_count++;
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
    if (inter_area_prefix_count != 0u)
        inter_area_prefixes =
            libospf_calloc(inter_area_prefix_count,
                           sizeof(*inter_area_prefixes));
    if (router_summary_count != 0u)
        router_summaries =
            libospf_calloc(router_summary_count, sizeof(*router_summaries));
    if (external_count != 0u)
        externals = libospf_calloc(external_count, sizeof(*externals));

    if ((router_count != 0u &&
         (routers == NULL || router_distances == NULL ||
          router_parent == NULL || router_first_hop_router == NULL ||
          router_first_hop_interface == NULL)) ||
        (network_count != 0u &&
         (networks == NULL || network_distances == NULL ||
          network_parent == NULL || network_first_hop_router == NULL ||
          network_first_hop_interface == NULL)) ||
        (link_count != 0u && links == NULL) ||
        (prefix_count != 0u && prefixes == NULL) ||
        (inter_area_prefix_count != 0u && inter_area_prefixes == NULL) ||
        (router_summary_count != 0u && router_summaries == NULL) ||
        (external_count != 0u && externals == NULL)) {
        err = LIBOSPF_ERR_NOMEM;
        goto cleanup;
    }

    router_count = 0;
    network_count = 0;
    link_count = 0;
    prefix_count = 0;
    inter_area_prefix_count = 0;
    router_summary_count = 0;
    external_count = 0;
    for (i = 0; i < ospf_spf_snapshot_count(impl); i++) {
        const libospf_lsa_t *lsa = ospf_spf_snapshot_items(impl)[i];

        if (spf_lsa_is_v3_area_router_lsa(lsa))
            routers[router_count++] = lsa;
        else if (spf_lsa_is_v3_area_network_lsa(lsa))
            networks[network_count++] = lsa;
        else if (spf_lsa_is_v3_link_lsa(lsa))
            links[link_count++] = lsa;
        else if (spf_lsa_is_v3_area_intra_prefix_lsa(lsa))
            prefixes[prefix_count++] = lsa;
        else if (spf_lsa_is_v3_inter_area_prefix_lsa(lsa))
            inter_area_prefixes[inter_area_prefix_count++] = lsa;
        else if (spf_lsa_is_v3_inter_area_router_lsa(lsa))
            router_summaries[router_summary_count++] = lsa;
        else if (spf_lsa_is_v3_external_lsa(lsa))
            externals[external_count++] = lsa;
    }

    err = spf_v3_validate_lsas(routers, router_count, networks, network_count,
                               links, link_count, prefixes, prefix_count,
                               inter_area_prefixes, inter_area_prefix_count,
                               router_summaries, router_summary_count,
                               externals, external_count);
    if (err != LIBOSPF_OK)
        goto cleanup;

    if (router_count == 0u)
        goto cleanup;

    err = spf_v3_build_index(routers, router_count, 1, &router_index);
    if (err == LIBOSPF_OK)
        err = spf_v3_build_index(networks, network_count, 0, &network_index);
    if (err != LIBOSPF_OK)
        goto cleanup;

    err = spf_v3_compute_distances(
        routers, router_count, networks, network_count, router_index,
        network_index, ospf_spf_config(impl)->router_id,
        router_distances, network_distances, router_parent, network_parent,
        router_first_hop_router, router_first_hop_interface,
        network_first_hop_router, network_first_hop_interface);
    if (err != LIBOSPF_OK)
        goto cleanup;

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

    for (i = 0; i < inter_area_prefix_count; i++) {
        err = spf_v3_append_inter_area_prefix_route(
            impl, inter_area_prefixes[i], routers, router_count,
            router_distances, router_first_hop_router,
            router_first_hop_interface, links, link_count);
        if (err != LIBOSPF_OK)
            goto cleanup_error_routes;
    }

    for (i = 0; i < external_count; i++) {
        err = spf_v3_append_external_route(
            impl, externals[i], routers, router_count, router_summaries,
            router_summary_count, router_distances, router_first_hop_router,
            router_first_hop_interface, links, link_count);
        if (err != LIBOSPF_OK)
            goto cleanup_error_routes;
    }

    goto cleanup;

cleanup_error_routes:
    ospf_spf_clear_routes(impl);

cleanup:
    libospf_free(routers);
    libospf_free(networks);
    libospf_free(links);
    libospf_free(prefixes);
    libospf_free(inter_area_prefixes);
    libospf_free(router_summaries);
    libospf_free(externals);
    libospf_free(router_distances);
    libospf_free(network_distances);
    libospf_free(router_parent);
    libospf_free(network_parent);
    libospf_free(router_first_hop_router);
    libospf_free(router_first_hop_interface);
    libospf_free(network_first_hop_router);
    libospf_free(network_first_hop_interface);
    libospf_free(router_index);
    libospf_free(network_index);
    return err;
}

#ifdef LIBOSPF_ENABLE_TEST_API
unsigned int ospf_spf_v3_test_static_branch_coverage(void)
/* GCOVR_EXCL_START */
{
    unsigned int hits = 0u;
    ospf_spf_heap_t heap = {0};
    size_t vertex = 0u;
    uint32_t distance = 0u;
    uint8_t body[64] = {0};
    uint8_t prefix[16] = {0xff, 0x12, 0x34, 0x56};
    libospf_addr_t addr;
    libospf_addr_t mask_addr;
    libospf_lsa_t lsa;
    libospf_lsa_t other;
    const libospf_lsa_t *items[2];
    spf_v3_index_entry_t *index = NULL;
    size_t bytes = 0u;
    size_t offset = 0u;
    const uint8_t *entry = NULL;
    const uint8_t *link = NULL;
    uint32_t metric = 0u;
    uint32_t base_cost = 0u;
    uint32_t first_hop_router = 0u;
    uint32_t first_hop_interface = 0u;
    uint8_t prefix_len = 0u;
    size_t count = 0u;
    int resolved = 0;
    int has_link = 0;
    int attached = 0;
    int reachable = 0;
    uint32_t interface_id = 0u;

    if (spf_get_u16((const uint8_t *)"\x12\x34") == 0x1234u &&
        spf_get_u24((const uint8_t *)"\x12\x34\x56") == 0x123456u &&
        spf_get_u32((const uint8_t *)"\x12\x34\x56\x78") ==
            0x12345678u)
        hits++;
    spf_ipv6_prefix_set(&addr, prefix, 9u);
    if (addr.family == LIBOSPF_ADDR_FAMILY_IPV6 && addr.bytes.ipv6[0] == 0xffu &&
        addr.bytes.ipv6[1] == 0u)
        hits++;
    spf_ipv6_mask_set(&addr, 9u);
    if (addr.bytes.ipv6[0] == 0xffu && addr.bytes.ipv6[1] == 0x80u)
        hits++;
    spf_ipv6_mask_set(&addr, 128u);
    if (addr.bytes.ipv6[15] == 0xffu)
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

    memset(&lsa, 0, sizeof(lsa));
    lsa.version = LIBOSPF_VERSION_3;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.type = LIBOSPF_LSA_ROUTER;
    if (spf_lsa_is_v3_area_router_lsa(&lsa) &&
        !spf_lsa_is_v3_area_router_lsa(NULL))
        hits++;
    lsa.type = LIBOSPF_LSA_NETWORK;
    if (spf_lsa_is_v3_area_network_lsa(&lsa))
        hits++;
    lsa.type = LIBOSPF_LSA_V3_LINK;
    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    if (spf_lsa_is_v3_link_lsa(&lsa))
        hits++;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.type = LIBOSPF_LSA_V3_INTRA_AREA_PREFIX;
    if (spf_lsa_is_v3_area_intra_prefix_lsa(&lsa))
        hits++;
    lsa.type = LIBOSPF_LSA_V3_INTER_AREA_PREFIX;
    if (spf_lsa_is_v3_inter_area_prefix_lsa(&lsa))
        hits++;
    lsa.type = LIBOSPF_LSA_V3_INTER_AREA_ROUTER;
    if (spf_lsa_is_v3_inter_area_router_lsa(&lsa))
        hits++;
    lsa.type = LIBOSPF_LSA_V3_AS_EXTERNAL;
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    if (spf_lsa_is_v3_external_lsa(&lsa))
        hits++;
    lsa.type = LIBOSPF_LSA_V3_NSSA;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    if (spf_lsa_is_v3_external_lsa(&lsa))
        hits++;

    memset(&lsa, 0, sizeof(lsa));
    memset(&other, 0, sizeof(other));
    lsa.id = 20u;
    lsa.adv_router = 2u;
    other.id = 10u;
    other.adv_router = 1u;
    items[0] = &lsa;
    items[1] = &other;
    if (spf_v3_find_router_index(items, 2u, 1u) == 1u &&
        spf_v3_find_router_ref_index(items, 2u, 20u, 2u) == 0u &&
        spf_v3_find_network_index(items, 2u, 10u, 1u) == 1u &&
        spf_v3_find_link_lsa_index(items, 2u, 20u, 2u) == 0u &&
        spf_v3_find_link_lsa_index(items, 2u, 30u, 3u) == 2u)
        hits++;
    if (spf_v3_build_index(items, 2u, 1, &index) == LIBOSPF_OK &&
        spf_v3_index_lookup(index, 2u, 1u, 0u) == 1u &&
        spf_v3_index_lookup(index, 2u, 3u, 0u) == 2u)
        hits++;
    libospf_free(index);
    index = NULL;
    if (spf_v3_build_index(items, 2u, 0, &index) == LIBOSPF_OK &&
        spf_v3_index_lookup(index, 2u, 20u, 2u) == 0u)
        hits++;
    libospf_free(index);

    if (spf_v3_prefix_bytes(0u, &bytes) == LIBOSPF_OK && bytes == 0u &&
        spf_v3_prefix_bytes(128u, &bytes) == LIBOSPF_OK && bytes == 16u &&
        spf_v3_prefix_bytes(129u, &bytes) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    body[0] = 9u;
    offset = 0u;
    if (spf_v3_prefix_entry_next(body, 8u, &offset, &entry) == LIBOSPF_OK &&
        offset == 8u)
        hits++;
    offset = 9u;
    if (spf_v3_prefix_entry_next(body, 8u, &offset, &entry) ==
        LIBOSPF_ERR_BAD_LEN)
        hits++;
    offset = 0u;
    body[0] = 129u;
    if (spf_v3_prefix_entry_next(body, 8u, &offset, &entry) ==
        LIBOSPF_ERR_BAD_LEN)
        hits++;
    if (spf_v3_intra_prefix_ref_type_valid(OSPF_V3_ROUTER_LSA_RAW_TYPE) &&
        spf_v3_intra_prefix_ref_type_valid(OSPF_V3_NETWORK_LSA_RAW_TYPE) &&
        !spf_v3_intra_prefix_ref_type_valid(0u))
        hits++;

    memset(&lsa, 0, sizeof(lsa));
    memset(body, 0, sizeof(body));
    lsa.body = body;
    lsa.body_len = 32u;
    body[23] = 1u;
    body[24] = 9u;
    if (spf_v3_link_lsa_validate_prefixes(&lsa) == LIBOSPF_OK)
        hits++;
    lsa.body_len = 25u;
    if (spf_v3_link_lsa_validate_prefixes(&lsa) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    lsa.body_len = 32u;
    body[23] = 0u;
    if (spf_v3_link_lsa_validate_prefixes(&lsa) == LIBOSPF_ERR_BAD_LEN)
        hits++;
    body[23] = 1u;
    if (spf_v3_resolve_next_hop(&addr, items, 0u, 0u, 0u, &resolved) ==
            LIBOSPF_OK &&
        resolved)
        hits++;
    if (spf_v3_resolve_next_hop(&addr, items, 0u, 1u, 1u, &resolved) ==
            LIBOSPF_OK &&
        !resolved)
        hits++;

    memset(body, 0, sizeof(body));
    lsa.body = body;
    lsa.body_len = 36u;
    body[0] = OSPF_V3_ROUTER_LINK_TYPE_P2P;
    body[3] = 5u;
    body[7] = 11u;
    body[11] = 22u;
    body[15] = 2u;
    body[16] = OSPF_V3_ROUTER_LINK_TYPE_TRANSIT;
    body[19] = 7u;
    body[23] = 33u;
    body[27] = 44u;
    body[31] = 3u;
    offset = OSPF_V3_ROUTER_LSA_BASE_LEN;
    if (spf_v3_router_lsa_next_link(&lsa, &offset, &link) == LIBOSPF_OK &&
        spf_v3_router_lsa_next_link(&lsa, &offset, &link) == LIBOSPF_OK &&
        spf_v3_router_lsa_finish_links(&lsa, offset) == LIBOSPF_OK)
        hits++;
    if (spf_v3_router_lsa_validate(&lsa) == LIBOSPF_OK)
        hits++;
    if (spf_v3_router_lsa_find_p2p_link(&lsa, 2u, 22u, &has_link,
                                        &interface_id) == LIBOSPF_OK &&
        has_link && interface_id == 11u)
        hits++;
    if (spf_v3_router_lsa_find_transit_link(&lsa, 44u, 3u, &has_link,
                                            NULL) == LIBOSPF_OK && has_link)
        hits++;
    offset = 37u;
    if (spf_v3_router_lsa_next_link(&lsa, &offset, &link) ==
        LIBOSPF_ERR_BAD_LEN)
        hits++;

    memset(body, 0, sizeof(body));
    lsa.body_len = 12u;
    body[7] = 1u;
    body[11] = 2u;
    if (spf_v3_network_lsa_has_attached_router(&lsa, 2u, &attached) ==
            LIBOSPF_OK &&
        attached)
        hits++;
    if (spf_v3_network_lsa_has_attached_router(&lsa, 3u, &attached) ==
            LIBOSPF_OK &&
        !attached)
        hits++;
    if (spf_v3_network_lsa_validate(&lsa) == LIBOSPF_OK)
        hits++;
    lsa.body_len = 7u;
    if (spf_v3_network_lsa_has_attached_router(&lsa, 0u, &attached) ==
            LIBOSPF_ERR_BAD_LEN &&
        spf_v3_network_lsa_validate(&lsa) == LIBOSPF_ERR_BAD_LEN)
        hits++;

    memset(body, 0, sizeof(body));
    lsa.body = body;
    lsa.body_len = OSPF_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN + 8u;
    lsa.id = 10u;
    lsa.adv_router = 1u;
    body[1] = 1u;
    body[2] = (uint8_t)(OSPF_V3_ROUTER_LSA_RAW_TYPE >> 8);
    body[3] = (uint8_t)OSPF_V3_ROUTER_LSA_RAW_TYPE;
    body[11] = 1u;
    body[12] = 9u;
    body[15] = 3u;
    if (spf_v3_count_intra_prefix_routes(&lsa, &count) == LIBOSPF_OK &&
        count == 1u)
        hits++;
    if (spf_v3_intra_prefix_ref_cost(&lsa, items, 2u, items, 2u,
                                     (uint32_t[]){7u, UINT32_MAX},
                                     (uint32_t[]){UINT32_MAX, 9u},
                                     (uint32_t[]){11u, 22u},
                                     (uint32_t[]){33u, 44u},
                                     (uint32_t[]){55u, 66u},
                                     (uint32_t[]){77u, 88u}, &base_cost,
                                     &first_hop_router, &first_hop_interface,
                                     &reachable) == LIBOSPF_OK &&
        reachable && base_cost == 7u && first_hop_router == 11u &&
        first_hop_interface == 33u)
        hits++;
    body[2] = (uint8_t)(OSPF_V3_NETWORK_LSA_RAW_TYPE >> 8);
    body[3] = (uint8_t)OSPF_V3_NETWORK_LSA_RAW_TYPE;
    body[7] = other.id;
    body[11] = other.adv_router;
    if (spf_v3_intra_prefix_ref_cost(&lsa, items, 2u, items, 2u,
                                     (uint32_t[]){UINT32_MAX, UINT32_MAX},
                                     (uint32_t[]){UINT32_MAX, 9u},
                                     (uint32_t[]){11u, 22u},
                                     (uint32_t[]){33u, 44u},
                                     (uint32_t[]){55u, 66u},
                                     (uint32_t[]){77u, 88u}, &base_cost,
                                     &first_hop_router, &first_hop_interface,
                                     &reachable) == LIBOSPF_OK &&
        reachable && base_cost == 9u && first_hop_router == 66u &&
        first_hop_interface == 88u)
        hits++;
    body[2] = 0u;
    body[3] = 1u;
    if (spf_v3_count_intra_prefix_routes(&lsa, &count) ==
        LIBOSPF_ERR_BAD_LEN)
        hits++;
    lsa.body_len = OSPF_V3_INTRA_AREA_PREFIX_LSA_BASE_LEN + 9u;
    body[2] = (uint8_t)(OSPF_V3_ROUTER_LSA_RAW_TYPE >> 8);
    body[3] = (uint8_t)OSPF_V3_ROUTER_LSA_RAW_TYPE;
    if (spf_v3_count_intra_prefix_routes(&lsa, &count) ==
        LIBOSPF_ERR_BAD_LEN)
        hits++;
    lsa.body_len = 4u;
    if (spf_v3_intra_prefix_ref_cost(&lsa, items, 2u, items, 2u,
                                     (uint32_t[]){0u, 0u},
                                     (uint32_t[]){0u, 0u},
                                     (uint32_t[]){0u, 0u},
                                     (uint32_t[]){0u, 0u},
                                     (uint32_t[]){0u, 0u},
                                     (uint32_t[]){0u, 0u}, &base_cost,
                                     &first_hop_router, &first_hop_interface,
                                     &reachable) == LIBOSPF_ERR_BAD_LEN)
        hits++;

    memset(body, 0, sizeof(body));
    lsa.body = body;
    lsa.body_len = OSPF_V3_INTER_AREA_PREFIX_LSA_MIN_BODY_LEN + 4u;
    body[1] = 0x01u;
    body[2] = 0x02u;
    body[3] = 0x03u;
    body[4] = 9u;
    body[8] = 0xffu;
    if (spf_v3_parse_metric_prefix(&lsa,
                                   OSPF_V3_INTER_AREA_PREFIX_LSA_MIN_BODY_LEN,
                                   4u, 0, &metric, &prefix_len, prefix, &addr,
                                   &mask_addr) == LIBOSPF_OK &&
        metric == 0x010203u && prefix_len == 9u &&
        addr.bytes.ipv6[0] == 0xffu && mask_addr.bytes.ipv6[1] == 0x80u)
        hits++;
    lsa.body_len = OSPF_V3_INTER_AREA_PREFIX_LSA_MIN_BODY_LEN;
    body[4] = 129u;
    if (spf_v3_parse_metric_prefix(&lsa,
                                   OSPF_V3_INTER_AREA_PREFIX_LSA_MIN_BODY_LEN,
                                   4u, 0, &metric, &prefix_len, prefix, &addr,
                                   &mask_addr) == LIBOSPF_ERR_BAD_LEN)
        hits++;

    memset(body, 0, sizeof(body));
    lsa.body = body;
    lsa.body_len = OSPF_V3_EXTERNAL_LSA_MIN_BODY_LEN + 16u + 4u + 4u;
    body[0] = OSPF_V3_EXTERNAL_FORWARDING_ADDR_FLAG |
              OSPF_V3_EXTERNAL_TAG_FLAG;
    body[4] = 0u;
    body[6] = (uint8_t)(OSPF_V3_ROUTER_LSA_RAW_TYPE >> 8);
    body[7] = (uint8_t)OSPF_V3_ROUTER_LSA_RAW_TYPE;
    if (spf_v3_parse_metric_prefix(&lsa, OSPF_V3_EXTERNAL_LSA_MIN_BODY_LEN,
                                   4u, 1, &metric, &prefix_len, prefix, &addr,
                                   &mask_addr) == LIBOSPF_OK &&
        prefix_len == 0u)
        hits++;
    lsa.body_len--;
    if (spf_v3_parse_metric_prefix(&lsa, OSPF_V3_EXTERNAL_LSA_MIN_BODY_LEN,
                                   4u, 1, &metric, &prefix_len, prefix, &addr,
                                   &mask_addr) == LIBOSPF_ERR_BAD_LEN)
        hits++;

    memset(body, 0, sizeof(body));
    lsa.body = body;
    lsa.body_len = OSPF_V3_INTER_AREA_ROUTER_LSA_BODY_LEN;
    lsa.id = 0x01020304u;
    body[5] = 0x05u;
    body[6] = 0x06u;
    body[7] = 0x07u;
    body[8] = 0x01u;
    body[9] = 0x02u;
    body[10] = 0x03u;
    body[11] = 0x04u;
    if (spf_v3_inter_area_router_lsa_metric(&lsa, &metric) == LIBOSPF_OK &&
        metric == 0x050607u)
        hits++;
    body[11] = 0x05u;
    if (spf_v3_inter_area_router_lsa_metric(&lsa, &metric) ==
        LIBOSPF_ERR_BAD_LEN)
        hits++;

    {
        const libospf_lsa_t *routers[2];
        const libospf_lsa_t *summaries[2];
        libospf_lsa_t root;
        libospf_lsa_t asbr;
        libospf_lsa_t summary;
        uint8_t summary_body[12] = {0};
        uint32_t distances[2] = {5u, UINT32_MAX};
        uint32_t hop_routers[2] = {11u, 22u};
        uint32_t hop_ifaces[2] = {33u, 44u};

        memset(&root, 0, sizeof(root));
        memset(&asbr, 0, sizeof(asbr));
        memset(&summary, 0, sizeof(summary));
        root.id = 10u;
        root.adv_router = 1u;
        asbr.id = 20u;
        asbr.adv_router = 2u;
        routers[0] = &root;
        routers[1] = &asbr;
        if (spf_v3_resolve_asbr(routers, 2u, NULL, 0u, distances,
                                hop_routers, hop_ifaces, 1u, 0, &base_cost,
                                &first_hop_router, &first_hop_interface,
                                &reachable) == LIBOSPF_OK &&
            reachable && base_cost == 5u)
            hits++;
        if (spf_v3_resolve_asbr(routers, 2u, NULL, 0u, distances,
                                hop_routers, hop_ifaces, 2u, 0, &base_cost,
                                &first_hop_router, &first_hop_interface,
                                &reachable) == LIBOSPF_OK &&
            !reachable)
            hits++;
        summary.id = 2u;
        summary.adv_router = 1u;
        summary.body = summary_body;
        summary.body_len = sizeof(summary_body);
        summary_body[7] = 6u;
        summary_body[11] = 2u;
        summaries[0] = &summary;
        if (spf_v3_resolve_asbr(routers, 2u, summaries, 1u, distances,
                                hop_routers, hop_ifaces, 2u, 1, &base_cost,
                                &first_hop_router, &first_hop_interface,
                                &reachable) == LIBOSPF_OK &&
            reachable && base_cost == 11u)
            hits++;
        summary.body_len = 11u;
        if (spf_v3_resolve_asbr(routers, 2u, summaries, 1u, distances,
                                hop_routers, hop_ifaces, 2u, 1, &base_cost,
                                &first_hop_router, &first_hop_interface,
                                &reachable) == LIBOSPF_ERR_BAD_LEN)
            hits++;
    }

    return hits;
}
/* GCOVR_EXCL_STOP */
#endif
