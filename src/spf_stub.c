#include <libospf/alloc.h>
#include <libospf/spf.h>

#include "spf_internal.h"

#include <string.h>

struct ospf_spf_impl {
    libospf_spf_config_t cfg;
    const libospf_lsa_t **snapshot_items;
    size_t snapshot_count;
    libospf_route_t *routes;
    int *route_external_type2;
    size_t route_count;
    size_t route_next;
    ospf_spf_router_reachability_t *router_reachability;
    size_t router_reachability_count;
};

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
    impl->routes = NULL;
    impl->route_external_type2 = NULL;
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
