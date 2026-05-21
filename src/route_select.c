#include "spf_internal.h"

#include <libospf/alloc.h>

#include <string.h>

void libospf_route_init(libospf_route_t *route)
{
    if (route != NULL)
        memset(route, 0, sizeof(*route));
}

void libospf_route_destroy(libospf_route_t *route)
{
    if (route == NULL)
        return;
    libospf_free(route->next_hops);
    memset(route, 0, sizeof(*route));
}

static int ospf_route_next_hop_compare(const libospf_route_next_hop_t *lhs,
                                       const libospf_route_next_hop_t *rhs)
{
    int addr_cmp = memcmp(&lhs->addr, &rhs->addr, sizeof(lhs->addr));

    if (addr_cmp != 0)
        return addr_cmp;
    if (lhs->adv_router < rhs->adv_router)
        return -1;
    if (lhs->adv_router > rhs->adv_router)
        return 1;
    if (lhs->if_id < rhs->if_id)
        return -1;
    if (lhs->if_id > rhs->if_id)
        return 1;
    return 0;
}

static int ospf_route_has_next_hop(const libospf_route_t *route,
                                   const libospf_route_next_hop_t *next_hop)
{
    size_t i;

    for (i = 0; i < route->next_hop_count; i++) {
        if (ospf_route_next_hop_compare(&route->next_hops[i], next_hop) == 0)
            return 1;
    }

    return 0;
}

libospf_err_t ospf_route_add_next_hop(libospf_route_t *route,
                                      const libospf_addr_t *addr,
                                      uint32_t adv_router)
{
    libospf_route_next_hop_t *next_hops;
    libospf_route_next_hop_t next_hop;
    size_t insert;
    size_t move_count;

    memset(&next_hop, 0, sizeof(next_hop));
    next_hop.addr = *addr;
    next_hop.adv_router = adv_router;

    if (ospf_route_has_next_hop(route, &next_hop))
        return LIBOSPF_OK;

    next_hops = libospf_realloc(
        route->next_hops,
        (route->next_hop_count + 1u) * sizeof(*route->next_hops));
    if (next_hops == NULL)
        return LIBOSPF_ERR_NOMEM;

    route->next_hops = next_hops;
    insert = route->next_hop_count;
    while (insert > 0u &&
           ospf_route_next_hop_compare(&next_hop,
                                       &route->next_hops[insert - 1u]) < 0)
        insert--;

    move_count = route->next_hop_count - insert;
    if (move_count != 0u) {
        memmove(&route->next_hops[insert + 1u], &route->next_hops[insert],
                move_count * sizeof(*route->next_hops));
    }
    route->next_hops[insert] = next_hop;
    route->next_hop_count++;
    return LIBOSPF_OK;
}

libospf_err_t ospf_route_set_single_next_hop(libospf_route_t *route,
                                             const libospf_addr_t *addr,
                                             uint32_t adv_router)
{
    return ospf_route_add_next_hop(route, addr, adv_router);
}

libospf_err_t ospf_route_copy(libospf_route_t *dst, const libospf_route_t *src)
{
    libospf_route_t tmp = {0};

    tmp = *src;
    tmp.next_hops = NULL;
    tmp.next_hop_count = 0u;

    if (src->next_hop_count != 0u) {
        tmp.next_hops = libospf_calloc(src->next_hop_count,
                                       sizeof(*tmp.next_hops));
        if (tmp.next_hops == NULL) {
            libospf_route_destroy(&tmp);
            return LIBOSPF_ERR_NOMEM;
        }

        memcpy(tmp.next_hops, src->next_hops,
               src->next_hop_count * sizeof(*tmp.next_hops));
        tmp.next_hop_count = src->next_hop_count;
    }

    *dst = tmp;
    return LIBOSPF_OK;
}

libospf_err_t ospf_route_append(ospf_spf_impl_t *impl,
                                const libospf_route_t *route)
{
    if (impl == NULL || route == NULL)
        return LIBOSPF_ERR_INVALID;

    return ospf_spf_add_route_slot(
        impl, route, route->path_type == LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2);
}

static uint32_t ospf_route_addr_u32(const libospf_addr_t *addr)
{
    return ((uint32_t)addr->bytes.ipv4[0] << 24) |
           ((uint32_t)addr->bytes.ipv4[1] << 16) |
           ((uint32_t)addr->bytes.ipv4[2] << 8) | (uint32_t)addr->bytes.ipv4[3];
}

static int ospf_route_matches_ipv4(const libospf_route_t *route,
                                   uint32_t prefix, uint32_t mask)
{
    return route->prefix.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
           route->mask.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
           ospf_route_addr_u32(&route->prefix) == prefix &&
           ospf_route_addr_u32(&route->mask) == mask;
}

libospf_route_t *ospf_route_find_ipv4(ospf_spf_impl_t *impl, uint32_t prefix,
                                      uint32_t mask)
{
    libospf_route_t *indexed;
    size_t i;

    indexed = ospf_spf_route_find_ipv4(impl, prefix, mask);
    if (indexed != NULL)
        return indexed;

    for (i = 0; i < ospf_spf_route_count(impl); i++) {
        libospf_route_t *route = ospf_spf_route_at(impl, i);

        if (ospf_route_matches_ipv4(route, prefix, mask))
            return route;
    }

    return NULL;
}

libospf_route_t *ospf_route_find_mergeable_ipv4(
    ospf_spf_impl_t *impl, uint32_t prefix, uint32_t mask, uint32_t metric,
    libospf_route_path_type_t path_type,
    libospf_route_destination_type_t dest_type)
{
    libospf_route_t *indexed;
    size_t i;

    indexed = ospf_spf_route_find_ipv4(impl, prefix, mask);
    if (indexed != NULL && indexed->destination_type == dest_type &&
        indexed->metric == metric && indexed->path_type == path_type)
        return indexed;

    for (i = 0; i < ospf_spf_route_count(impl); i++) {
        libospf_route_t *route = ospf_spf_route_at(impl, i);

        if (ospf_route_matches_ipv4(route, prefix, mask) &&
            route->destination_type == dest_type && route->metric == metric &&
            route->path_type == path_type)
            return route;
    }

    return NULL;
}

int ospf_route_exists_ipv4(ospf_spf_impl_t *impl, uint32_t prefix,
                           uint32_t mask)
{
    return ospf_route_find_ipv4(impl, prefix, mask) != NULL;
}

int ospf_route_path_type_is_external(libospf_route_path_type_t path_type)
{
    return path_type == LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1 ||
           path_type == LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2 ||
           path_type == LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL;
}

int ospf_route_external_is_better(const libospf_route_t *current,
                                  libospf_route_path_type_t path_type,
                                  int type2_metric, uint32_t metric,
                                  uint32_t asbr_cost, uint32_t adv_router,
                                  uint32_t first_hop,
                                  int current_type2_metric,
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

int ospf_route_external_type2_at(const ospf_spf_impl_t *impl,
                                 const libospf_route_t *route)
{
    size_t i;

    for (i = 0; i < ospf_spf_route_count(impl); i++) {
        if (ospf_spf_route_at((ospf_spf_impl_t *)impl, i) == route)
            return ospf_spf_route_external_type2_at(impl, i);
    }

    return 0;
}

void ospf_route_set_external_type2(ospf_spf_impl_t *impl,
                                   const libospf_route_t *route,
                                   int external_type2)
{
    size_t i;

    for (i = 0; i < ospf_spf_route_count(impl); i++) {
        if (ospf_spf_route_at(impl, i) == route) {
            ospf_spf_set_route_external_type2_at(impl, i, external_type2);
            return;
        }
    }
}

int ospf_route_is_better(const libospf_route_t *candidate,
                         const libospf_route_t *current)
{
    if (current == NULL)
        return 1;
    if (candidate->path_type != current->path_type)
        return candidate->path_type < current->path_type;
    if (candidate->metric != current->metric)
        return candidate->metric < current->metric;
    if (candidate->path_type == LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2 &&
        candidate->type2_metric != current->type2_metric)
        return candidate->type2_metric < current->type2_metric;
    return 0;
}

libospf_err_t ospf_route_merge_ecmp(libospf_route_t *route,
                                    const libospf_route_t *candidate)
{
    size_t i;

    if (route == NULL || candidate == NULL)
        return LIBOSPF_ERR_INVALID;

    for (i = 0; i < candidate->next_hop_count; i++) {
        libospf_err_t err = ospf_route_add_next_hop(
            route, &candidate->next_hops[i].addr,
            candidate->next_hops[i].adv_router);

        if (err != LIBOSPF_OK)
            return err;
    }

    return LIBOSPF_OK;
}

#ifdef LIBOSPF_ENABLE_TEST_API
unsigned int ospf_route_select_test_static_branch_coverage(void)
/* GCOVR_EXCL_START */
{
    unsigned int hits = 0u;
    libospf_route_t route;
    libospf_route_t candidate;
    libospf_route_next_hop_t lhs;
    libospf_route_next_hop_t rhs;
    libospf_addr_t addr;

    libospf_route_init(&route);
    libospf_route_init(&candidate);
    memset(&lhs, 0, sizeof(lhs));
    memset(&rhs, 0, sizeof(rhs));
    memset(&addr, 0, sizeof(addr));
    addr.family = LIBOSPF_ADDR_FAMILY_IPV4;
    addr.bytes.ipv4[0] = 10u;
    addr.bytes.ipv4[3] = 1u;

    lhs.addr = addr;
    rhs.addr = addr;
    lhs.adv_router = 1u;
    rhs.adv_router = 2u;
    if (ospf_route_next_hop_compare(&lhs, &rhs) < 0)
        hits++;
    lhs.adv_router = 2u;
    rhs.adv_router = 1u;
    if (ospf_route_next_hop_compare(&lhs, &rhs) > 0)
        hits++;
    lhs.adv_router = rhs.adv_router;
    lhs.if_id = 1u;
    rhs.if_id = 2u;
    if (ospf_route_next_hop_compare(&lhs, &rhs) < 0)
        hits++;
    lhs.if_id = 2u;
    rhs.if_id = 1u;
    if (ospf_route_next_hop_compare(&lhs, &rhs) > 0)
        hits++;
    lhs.if_id = rhs.if_id;
    if (ospf_route_next_hop_compare(&lhs, &rhs) == 0)
        hits++;
    rhs.addr.bytes.ipv4[3] = 2u;
    if (ospf_route_next_hop_compare(&lhs, &rhs) != 0)
        hits++;

    if (ospf_route_add_next_hop(&route, &addr, 2u) == LIBOSPF_OK &&
        ospf_route_add_next_hop(&route, &addr, 1u) == LIBOSPF_OK &&
        ospf_route_add_next_hop(&route, &addr, 1u) == LIBOSPF_OK &&
        route.next_hop_count == 2u)
        hits++;
    if (ospf_route_has_next_hop(&route, &route.next_hops[0]))
        hits++;
    if (ospf_route_set_single_next_hop(&route, &addr, 3u) == LIBOSPF_OK &&
        route.next_hop_count == 3u)
        hits++;

    route.prefix = addr;
    route.mask = addr;
    if (ospf_route_addr_u32(&addr) == 0x0a000001u &&
        ospf_route_matches_ipv4(&route, 0x0a000001u, 0x0a000001u) &&
        !ospf_route_matches_ipv4(&route, 0x0a000002u, 0x0a000001u))
        hits++;
    route.prefix.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if (!ospf_route_matches_ipv4(&route, 0x0a000001u, 0x0a000001u))
        hits++;
    route.prefix = addr;
    route.mask.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if (!ospf_route_matches_ipv4(&route, 0x0a000001u, 0x0a000001u))
        hits++;

    if (ospf_route_path_type_is_external(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1) &&
        ospf_route_path_type_is_external(LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2) &&
        ospf_route_path_type_is_external(LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL) &&
        !ospf_route_path_type_is_external(LIBOSPF_ROUTE_PATH_INTRA_AREA))
        hits++;

    route.path_type = LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2;
    route.metric = 100u;
    route.adv_router = 5u;
    if (ospf_route_external_is_better(&route,
                                      LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1, 0,
                                      200u, 20u, 5u, 5u, 1, 10u, 5u))
        hits++;
    if (!ospf_route_external_is_better(&route,
                                       LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1,
                                       100u, 30u, 5u, 5u, 0, 10u, 5u))
        hits++;
    if (ospf_route_external_is_better(&route,
                                      LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1,
                                      100u, 5u, 5u, 5u, 1, 10u, 5u))
        hits++;
    if (ospf_route_external_is_better(&route,
                                      LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1,
                                      100u, 10u, 4u, 5u, 1, 10u, 5u))
        hits++;
    if (ospf_route_external_is_better(&route,
                                      LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1,
                                      100u, 10u, 5u, 4u, 1, 10u, 5u))
        hits++;
    if (!ospf_route_external_is_better(&route,
                                       LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2, 1,
                                       101u, 10u, 5u, 5u, 1, 10u, 5u))
        hits++;

    candidate = route;
    candidate.path_type = LIBOSPF_ROUTE_PATH_INTRA_AREA;
    if (ospf_route_is_better(&candidate, NULL) &&
        ospf_route_is_better(&candidate, &route))
        hits++;
    route.path_type = candidate.path_type;
    route.metric = 200u;
    candidate.metric = 100u;
    if (ospf_route_is_better(&candidate, &route))
        hits++;
    route.metric = candidate.metric;
    route.path_type = LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2;
    candidate.path_type = route.path_type;
    route.type2_metric = 20u;
    candidate.type2_metric = 10u;
    if (ospf_route_is_better(&candidate, &route))
        hits++;
    candidate.type2_metric = route.type2_metric;
    if (!ospf_route_is_better(&candidate, &route))
        hits++;

    candidate.next_hops = route.next_hops;
    candidate.next_hop_count = route.next_hop_count;
    if (ospf_route_merge_ecmp(&route, NULL) == LIBOSPF_ERR_INVALID &&
        ospf_route_merge_ecmp(NULL, &candidate) == LIBOSPF_ERR_INVALID &&
        ospf_route_merge_ecmp(&route, &candidate) == LIBOSPF_OK)
        hits++;
    candidate.next_hops = NULL;
    candidate.next_hop_count = 0u;

    libospf_route_destroy(&route);
    return hits;
}
/* GCOVR_EXCL_STOP */
#endif
