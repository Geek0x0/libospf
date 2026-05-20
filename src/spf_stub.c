#include <libospf/alloc.h>
#include <libospf/spf.h>

#include "spf_internal.h"

#include <string.h>

typedef struct ospf_spf_route_index_entry {
    uint32_t prefix;
    uint32_t mask;
    size_t route_index;
    int occupied;
} ospf_spf_route_index_entry_t;

struct ospf_spf_impl {
    libospf_spf_config_t cfg;
    const libospf_lsa_t **snapshot_items;
    size_t snapshot_count;
    libospf_route_t *routes;
    int *route_external_type2;
    ospf_spf_route_index_entry_t *route_ipv4_index;
    size_t route_ipv4_index_capacity;
    size_t route_count;
    size_t route_next;
    ospf_spf_router_reachability_t *router_reachability;
    size_t router_reachability_count;
};

static uint32_t spf_route_addr_u32(const libospf_addr_t *addr)
{
    return ((uint32_t)addr->bytes.ipv4[0] << 24) |
           ((uint32_t)addr->bytes.ipv4[1] << 16) |
           ((uint32_t)addr->bytes.ipv4[2] << 8) | (uint32_t)addr->bytes.ipv4[3];
}

static int spf_route_is_ipv4(const libospf_route_t *route)
{
    return route->prefix.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
           route->mask.family == LIBOSPF_ADDR_FAMILY_IPV4;
}

static uint64_t spf_route_hash_ipv4(uint32_t prefix, uint32_t mask)
{
    uint64_t h = 1469598103934665603ull;

    h = (h ^ prefix) * 1099511628211ull;
    h = (h ^ mask) * 1099511628211ull;
    return h;
}

static libospf_err_t spf_route_index_insert(ospf_spf_impl_t *impl,
                                            size_t route_index)
{
    const libospf_route_t *route = &impl->routes[route_index];
    uint32_t prefix;
    uint32_t mask_value;
    size_t mask;
    size_t pos;

    if (!spf_route_is_ipv4(route))
        return LIBOSPF_OK;

    prefix = spf_route_addr_u32(&route->prefix);
    mask_value = spf_route_addr_u32(&route->mask);
    mask = impl->route_ipv4_index_capacity - 1u;
    pos = (size_t)spf_route_hash_ipv4(prefix, mask_value) & mask;
    for (size_t probe = 0; probe < impl->route_ipv4_index_capacity; probe++) {
        ospf_spf_route_index_entry_t *entry = &impl->route_ipv4_index[pos];

        if (!entry->occupied ||
            (entry->prefix == prefix && entry->mask == mask_value)) {
            entry->prefix = prefix;
            entry->mask = mask_value;
            entry->route_index = route_index;
            entry->occupied = 1;
            return LIBOSPF_OK;
        }
        pos = (pos + 1u) & mask;
    }
    return LIBOSPF_ERR_NOMEM;
}

static libospf_err_t spf_route_index_rebuild(ospf_spf_impl_t *impl,
                                             size_t capacity)
{
    ospf_spf_route_index_entry_t *index;
    ospf_spf_route_index_entry_t *old_index = impl->route_ipv4_index;
    size_t old_capacity = impl->route_ipv4_index_capacity;
    libospf_err_t rc = LIBOSPF_OK;

    index = libospf_calloc(capacity, sizeof(*index));
    if (index == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->route_ipv4_index = index;
    impl->route_ipv4_index_capacity = capacity;
    for (size_t i = 0; i < impl->route_count; i++) {
        rc = spf_route_index_insert(impl, i);
        if (rc != LIBOSPF_OK)
            break;
    }
    if (rc != LIBOSPF_OK) {
        libospf_free(index);
        impl->route_ipv4_index = old_index;
        impl->route_ipv4_index_capacity = old_capacity;
        return rc;
    }
    libospf_free(old_index);
    return LIBOSPF_OK;
}

static libospf_err_t spf_route_index_ensure(ospf_spf_impl_t *impl,
                                            size_t next_count)
{
    size_t capacity = impl->route_ipv4_index_capacity == 0u
                          ? 16u
                          : impl->route_ipv4_index_capacity;

    if (impl->route_ipv4_index_capacity == 0u)
        return spf_route_index_rebuild(impl, capacity);
    if (capacity > next_count * 2u)
        return LIBOSPF_OK;
    while (capacity <= next_count * 2u) {
        if (capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        capacity *= 2u;
    }
    return spf_route_index_rebuild(impl, capacity);
}

const libospf_spf_config_t *ospf_spf_config(const ospf_spf_impl_t *impl)
{
    return &impl->cfg;
}

const libospf_lsa_t *const *ospf_spf_snapshot_items(
    const ospf_spf_impl_t *impl)
{
    return impl->snapshot_items;
}

size_t ospf_spf_snapshot_count(const ospf_spf_impl_t *impl)
{
    return impl->snapshot_count;
}

size_t ospf_spf_route_count(const ospf_spf_impl_t *impl)
{
    return impl->route_count;
}

libospf_route_t *ospf_spf_route_at(ospf_spf_impl_t *impl, size_t index)
{
    return &impl->routes[index];
}

libospf_route_t *ospf_spf_route_find_ipv4(ospf_spf_impl_t *impl,
                                          uint32_t prefix, uint32_t mask_value)
{
    size_t mask;
    size_t pos;

    if (impl == NULL || impl->route_ipv4_index_capacity == 0u)
        return NULL;

    mask = impl->route_ipv4_index_capacity - 1u;
    pos = (size_t)spf_route_hash_ipv4(prefix, mask_value) & mask;
    for (size_t probe = 0; probe < impl->route_ipv4_index_capacity; probe++) {
        const ospf_spf_route_index_entry_t *entry =
            &impl->route_ipv4_index[pos];

        if (!entry->occupied)
            return NULL;
        if (entry->prefix == prefix && entry->mask == mask_value &&
            entry->route_index < impl->route_count)
            return &impl->routes[entry->route_index];
        pos = (pos + 1u) & mask;
    }
    return NULL;
}

size_t ospf_spf_router_reachability_count(const ospf_spf_impl_t *impl)
{
    return impl->router_reachability_count;
}

const ospf_spf_router_reachability_t *
ospf_spf_router_reachability_at(const ospf_spf_impl_t *impl, size_t index)
{
    if (index >= impl->router_reachability_count)
        return NULL;
    return &impl->router_reachability[index];
}

static void ospf_spf_clear_router_reachability(ospf_spf_impl_t *impl)
{
    libospf_free(impl->router_reachability);
    impl->router_reachability = NULL;
    impl->router_reachability_count = 0;
}

libospf_err_t ospf_spf_set_router_reachability(
    ospf_spf_impl_t *impl, const uint32_t *router_ids,
    const uint32_t *metrics, const uint32_t *first_hops, size_t count)
{
    ospf_spf_router_reachability_t *reachability;
    size_t i;

    ospf_spf_clear_router_reachability(impl);
    if (count == 0u)
        return LIBOSPF_OK;

    reachability = libospf_calloc(count, sizeof(*reachability));
    if (reachability == NULL)
        return LIBOSPF_ERR_NOMEM;

    for (i = 0; i < count; i++) {
        reachability[i].router_id = router_ids[i];
        reachability[i].metric = metrics[i];
        reachability[i].first_hop = first_hops[i];
    }
    impl->router_reachability = reachability;
    impl->router_reachability_count = count;
    return LIBOSPF_OK;
}

libospf_err_t ospf_spf_add_route_slot(ospf_spf_impl_t *impl,
                                      const libospf_route_t *source,
                                      int external_type2)
{
    libospf_route_t *routes;
    int *route_external_type2;
    libospf_route_t copy;
    libospf_err_t err;

    libospf_route_init(&copy);
    err = ospf_route_copy(&copy, source);
    if (err != LIBOSPF_OK)
        return err;

    err = spf_route_index_ensure(impl, impl->route_count + 1u);
    if (err != LIBOSPF_OK) {
        libospf_route_destroy(&copy);
        return err;
    }

    routes = libospf_realloc(impl->routes,
                             (impl->route_count + 1u) * sizeof(*routes));
    if (routes == NULL) {
        libospf_route_destroy(&copy);
        return LIBOSPF_ERR_NOMEM;
    }
    impl->routes = routes;

    route_external_type2 = libospf_realloc(
        impl->route_external_type2,
        (impl->route_count + 1u) * sizeof(*route_external_type2));
    if (route_external_type2 == NULL) {
        libospf_route_destroy(&copy);
        return LIBOSPF_ERR_NOMEM;
    }
    impl->route_external_type2 = route_external_type2;

    impl->routes[impl->route_count] = copy;
    impl->route_external_type2[impl->route_count] = external_type2;
    err = spf_route_index_insert(impl, impl->route_count);
    if (err != LIBOSPF_OK) {
        libospf_route_destroy(&impl->routes[impl->route_count]);
        return err;
    }
    impl->route_count++;
    return LIBOSPF_OK;
}

int ospf_spf_route_external_type2_at(const ospf_spf_impl_t *impl,
                                     size_t index)
{
    return impl->route_external_type2[index];
}

void ospf_spf_set_route_external_type2_at(ospf_spf_impl_t *impl, size_t index,
                                          int external_type2)
{
    impl->route_external_type2[index] = external_type2;
}

static void spf_clear_snapshot(ospf_spf_impl_t *impl)
{
    libospf_free(impl->snapshot_items);
    impl->snapshot_items = NULL;
    impl->snapshot_count = 0;
}

void ospf_spf_clear_routes(ospf_spf_impl_t *impl)
{
    size_t i;

    for (i = 0; i < impl->route_count; i++)
        libospf_route_destroy(&impl->routes[i]);
    libospf_free(impl->routes);
    libospf_free(impl->route_external_type2);
    libospf_free(impl->route_ipv4_index);
    impl->routes = NULL;
    impl->route_external_type2 = NULL;
    impl->route_ipv4_index = NULL;
    impl->route_ipv4_index_capacity = 0;
    impl->route_count = 0;
    impl->route_next = 0;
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
    ospf_spf_clear_routes(impl);
    ospf_spf_clear_router_reachability(impl);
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
    ospf_spf_clear_routes(impl);
    ospf_spf_clear_router_reachability(impl);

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

    if (spf == NULL || spf->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = spf->impl;
    ospf_spf_clear_routes(impl);
    ospf_spf_clear_router_reachability(impl);

    if (impl->cfg.version == LIBOSPF_VERSION_2)
        return ospf_spf_run_v2(impl);
    if (impl->cfg.version == LIBOSPF_VERSION_3)
        return ospf_spf_run_v3(impl);

    return LIBOSPF_ERR_UNSUPPORTED;
}

libospf_err_t libospf_spf_pop_route(libospf_spf_context_t *spf,
                                    libospf_route_t *route)
{
    if (spf == NULL || spf->impl == NULL || route == NULL)
        return LIBOSPF_ERR_INVALID;

    ospf_spf_impl_t *impl = spf->impl;

    if (impl->route_next >= impl->route_count)
        return LIBOSPF_ERR_NOT_FOUND;

    libospf_err_t err = ospf_route_copy(route, &impl->routes[impl->route_next]);
    if (err != LIBOSPF_OK)
        return err;

    impl->route_next++;
    return LIBOSPF_OK;
}
