#include <libospf/area.h>
#include <libospf/alloc.h>
#include <libospf/spf.h>

#include "internal.h"
#include "spf_internal.h"

#include <stdint.h>

#define OSPF_V2_LSA_MAX_AGE 3600u

static libospf_err_t nssa_flush_translated_type5s(ospf_engine_impl_t *impl,
                                                  ospf_area_t *area,
                                                  ospf_interface_t *iface);
static void nssa_translator_reset(ospf_area_t *area);
static libospf_err_t
ospf_area_refresh_virtual_links_from_spf(ospf_engine_impl_t *impl,
                                         uint32_t source_area_id,
                                         const ospf_spf_impl_t *spf);

int ospf_area_type_valid(libospf_area_type_t type)
{
    return type == LIBOSPF_AREA_NORMAL || type == LIBOSPF_AREA_STUB ||
           type == LIBOSPF_AREA_TOTALLY_STUB || type == LIBOSPF_AREA_NSSA;
}

static int nssa_translator_role_valid(libospf_nssa_translator_role_t role)
{
    return role == LIBOSPF_NSSA_TRANSLATOR_DISABLED ||
           role == LIBOSPF_NSSA_TRANSLATOR_CANDIDATE ||
           role == LIBOSPF_NSSA_TRANSLATOR_ALWAYS;
}

static int summary_lsa_is_default_route(const libospf_lsa_t *lsa)
{
    if (lsa->version == LIBOSPF_VERSION_3)
        return lsa->type == LIBOSPF_LSA_V3_INTER_AREA_PREFIX &&
               lsa->body_len >= 8u && lsa->body != NULL &&
               lsa->body[4] == 0u;

    return lsa->id == 0u && lsa->body_len >= 4u && lsa->body != NULL &&
           lsa->body[0] == 0u && lsa->body[1] == 0u &&
           lsa->body[2] == 0u && lsa->body[3] == 0u;
}

ospf_area_t *ospf_area_find(ospf_engine_impl_t *impl, uint32_t area_id)
{
    size_t i;

    for (i = 0; i < impl->area_count; i++) {
        if (impl->areas[i].id == area_id)
            return &impl->areas[i];
    }

    return NULL;
}

const ospf_area_t *ospf_area_find_const(const ospf_engine_impl_t *impl,
                                        uint32_t area_id)
{
    size_t i;

    for (i = 0; i < impl->area_count; i++) {
        if (impl->areas[i].id == area_id)
            return &impl->areas[i];
    }

    return NULL;
}

int ospf_area_lsa_allowed(const ospf_area_t *area, const libospf_lsa_t *lsa)
{
    if (lsa == NULL)
        return 0;
    if (area == NULL)
        return 1;

    if ((area->type == LIBOSPF_AREA_STUB ||
         area->type == LIBOSPF_AREA_TOTALLY_STUB ||
         area->type == LIBOSPF_AREA_NSSA) &&
        lsa->type == LIBOSPF_LSA_AS_EXTERNAL)
        return 0;

    if (area->type != LIBOSPF_AREA_NSSA && lsa->type == LIBOSPF_LSA_NSSA)
        return 0;

    if ((area->type == LIBOSPF_AREA_STUB ||
         area->type == LIBOSPF_AREA_TOTALLY_STUB) &&
        lsa->type == LIBOSPF_LSA_ASBR_SUMMARY)
        return 0;

    if (area->type == LIBOSPF_AREA_TOTALLY_STUB &&
        lsa->type == LIBOSPF_LSA_SUMMARY &&
        !summary_lsa_is_default_route(lsa))
        return 0;

    return 1;
}

static ospf_interface_t *area_find_v2_target_iface(ospf_engine_impl_t *impl,
                                                   uint32_t area_id)
{
    size_t i;

    for (i = 0; i < impl->interface_count; i++) {
        ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->config.version == LIBOSPF_VERSION_2 &&
            iface->config.area_id == area_id)
            return iface;
    }

    return NULL;
}

static uint32_t area_ipv4_to_u32(const libospf_addr_t *addr)
{
    return ((uint32_t)addr->bytes.ipv4[0] << 24) |
           ((uint32_t)addr->bytes.ipv4[1] << 16) |
           ((uint32_t)addr->bytes.ipv4[2] << 8) |
           (uint32_t)addr->bytes.ipv4[3];
}

static int abr_summary_route_allowed_for_target(const ospf_area_t *target_area,
                                                uint32_t prefix)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_2;
    lsa.type = LIBOSPF_LSA_SUMMARY;
    lsa.raw_type = LIBOSPF_LSA_SUMMARY;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.id = prefix;

    return ospf_area_lsa_allowed(target_area, &lsa);
}

static int abr_summary_candidate_route(const libospf_route_t *route)
{
    return route->destination_type == LIBOSPF_ROUTE_DEST_NETWORK &&
           route->path_type == LIBOSPF_ROUTE_PATH_INTRA_AREA &&
           route->prefix.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
           route->mask.family == LIBOSPF_ADDR_FAMILY_IPV4 &&
           route->metric <= 0x00ffffffu;
}

typedef struct abr_summary_candidate {
    uint32_t target_area_id;
    uint32_t prefix;
    uint32_t mask;
    uint32_t metric;
} abr_summary_candidate_t;

static libospf_err_t
abr_summary_candidate_add(abr_summary_candidate_t **candidates,
                          size_t *candidate_count, uint32_t target_area_id,
                          uint32_t prefix, uint32_t mask, uint32_t metric)
{
    abr_summary_candidate_t *grown;
    size_t i;

    for (i = 0; i < *candidate_count; i++) {
        abr_summary_candidate_t *candidate = &(*candidates)[i];

        if (candidate->target_area_id == target_area_id &&
            candidate->prefix == prefix && candidate->mask == mask) {
            if (metric < candidate->metric)
                candidate->metric = metric;
            return LIBOSPF_OK;
        }
    }

    grown = libospf_realloc(*candidates,
                            (*candidate_count + 1u) * sizeof(*grown));
    if (grown == NULL)
        return LIBOSPF_ERR_NOMEM;
    *candidates = grown;
    (*candidates)[*candidate_count].target_area_id = target_area_id;
    (*candidates)[*candidate_count].prefix = prefix;
    (*candidates)[*candidate_count].mask = mask;
    (*candidates)[*candidate_count].metric = metric;
    (*candidate_count)++;
    return LIBOSPF_OK;
}

static int abr_source_can_advertise_to_target(uint32_t source_area_id,
                                              uint32_t target_area_id)
{
    if (source_area_id == target_area_id)
        return 0;
    if (source_area_id == 0u)
        return target_area_id != 0u;
    return target_area_id == 0u;
}

static libospf_err_t
collect_abr_summaries_for_source_area(ospf_engine_impl_t *impl,
                                      const ospf_area_t *source_area,
                                      abr_summary_candidate_t **candidates,
                                      size_t *candidate_count)
{
    libospf_spf_context_t spf = {0};
    libospf_spf_config_t spf_cfg;
    libospf_lsdb_snapshot_t snapshot = {0};
    libospf_route_t route;
    libospf_err_t rc;
    libospf_err_t pop_rc;
    size_t i;

    if (area_find_v2_target_iface(impl, source_area->id) == NULL)
        return LIBOSPF_OK;

    rc = libospf_lsdb_snapshot(&source_area->lsdb, &snapshot);
    if (rc != LIBOSPF_OK)
        return rc;

    memset(&spf_cfg, 0, sizeof(spf_cfg));
    spf_cfg.version = LIBOSPF_VERSION_2;
    spf_cfg.router_id = impl->config.router_id;
    rc = libospf_spf_init(&spf, &spf_cfg);
    if (rc == LIBOSPF_OK)
        rc = libospf_spf_load_lsdb_snapshot(&spf, &snapshot);
    if (rc == LIBOSPF_OK)
        rc = libospf_spf_run(&spf);
    libospf_lsdb_snapshot_destroy(&snapshot);
    if (rc != LIBOSPF_OK) {
        libospf_spf_destroy(&spf);
        return rc;
    }

    rc = ospf_area_refresh_virtual_links_from_spf(
        impl, source_area->id, (ospf_spf_impl_t *)spf.impl);
    if (rc != LIBOSPF_OK) {
        libospf_spf_destroy(&spf);
        return rc;
    }

    libospf_route_init(&route);
    while ((pop_rc = libospf_spf_pop_route(&spf, &route)) == LIBOSPF_OK) {
        uint32_t prefix;
        uint32_t mask;

        if (!abr_summary_candidate_route(&route)) {
            libospf_route_destroy(&route);
            libospf_route_init(&route);
            continue;
        }

        prefix = area_ipv4_to_u32(&route.prefix);
        mask = area_ipv4_to_u32(&route.mask);
        for (i = 0; i < impl->area_count; i++) {
            ospf_area_t *target_area = &impl->areas[i];

            if (!abr_source_can_advertise_to_target(source_area->id,
                                                    target_area->id) ||
                !abr_summary_route_allowed_for_target(target_area, prefix) ||
                area_find_v2_target_iface(impl, target_area->id) == NULL)
                continue;

            rc = abr_summary_candidate_add(candidates, candidate_count,
                                           target_area->id, prefix, mask,
                                           route.metric);
            if (rc != LIBOSPF_OK) {
                libospf_route_destroy(&route);
                libospf_spf_destroy(&spf);
                return rc;
            }
        }
        libospf_route_destroy(&route);
        libospf_route_init(&route);
    }
    libospf_route_destroy(&route);
    libospf_spf_destroy(&spf);
    return pop_rc == LIBOSPF_ERR_NOT_FOUND ? LIBOSPF_OK : pop_rc;
}

static int abr_summary_candidate_exists(
    const abr_summary_candidate_t *candidates, size_t candidate_count,
    uint32_t target_area_id, uint32_t prefix, uint32_t mask)
{
    size_t i;

    for (i = 0; i < candidate_count; i++) {
        if (candidates[i].target_area_id == target_area_id &&
            candidates[i].prefix == prefix && candidates[i].mask == mask)
            return 1;
    }

    return 0;
}

static libospf_err_t
refresh_collected_abr_summaries(ospf_engine_impl_t *impl,
                                const abr_summary_candidate_t *candidates,
                                size_t candidate_count)
{
    size_t i;

    for (i = 0; i < candidate_count; i++) {
        const abr_summary_candidate_t *candidate = &candidates[i];
        ospf_interface_t *target_iface =
            area_find_v2_target_iface(impl, candidate->target_area_id);
        libospf_err_t rc;

        if (target_iface == NULL)
            continue;

        rc = ospf_origin_refresh_v2_summary_lsa(
            impl, target_iface, candidate->prefix, candidate->mask,
            candidate->metric);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

static libospf_err_t
flush_stale_abr_summaries(ospf_engine_impl_t *impl,
                          const abr_summary_candidate_t *candidates,
                          size_t candidate_count)
{
    size_t i;

    for (i = 0; i < impl->area_count; i++) {
        ospf_area_t *area = &impl->areas[i];
        ospf_interface_t *target_iface =
            area_find_v2_target_iface(impl, area->id);
        libospf_lsdb_snapshot_t snapshot = {0};
        libospf_err_t rc;
        size_t j;

        if (target_iface == NULL)
            continue;

        rc = libospf_lsdb_snapshot(&area->lsdb, &snapshot);
        if (rc != LIBOSPF_OK)
            return rc;

        for (j = 0; j < snapshot.count; j++) {
            const libospf_lsa_t *lsa = snapshot.items[j];
            uint32_t mask;

            if (lsa->version != LIBOSPF_VERSION_2 ||
                lsa->type != LIBOSPF_LSA_SUMMARY ||
                lsa->adv_router != impl->config.router_id ||
                lsa->id == 0u || lsa->age == OSPF_V2_LSA_MAX_AGE ||
                lsa->body == NULL || lsa->body_len < 4u)
                continue;

            mask = ospf_get_u32(lsa->body);
            if (abr_summary_candidate_exists(candidates, candidate_count,
                                             area->id, lsa->id, mask))
                continue;

            rc = ospf_origin_flush_v2_summary_lsa(impl, target_iface, lsa);
            if (rc != LIBOSPF_OK) {
                libospf_lsdb_snapshot_destroy(&snapshot);
                return rc;
            }
        }
        libospf_lsdb_snapshot_destroy(&snapshot);
    }

    return LIBOSPF_OK;
}

static libospf_err_t ensure_area_capacity_for(ospf_engine_impl_t *impl,
                                              size_t min_count)
{
    ospf_area_t *grown;
    size_t new_capacity;

    if (min_count <= impl->area_capacity)
        return LIBOSPF_OK;

    if (impl->area_capacity == 0) {
        new_capacity = 4;
    } else {
        new_capacity = impl->area_capacity * 2u;
    }
    while (new_capacity < min_count) {
        if (new_capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        new_capacity *= 2u;
    }
    if (new_capacity > SIZE_MAX / sizeof(*impl->areas))
        return LIBOSPF_ERR_NOMEM;

    grown = libospf_realloc(impl->areas,
                            new_capacity * sizeof(*impl->areas));
    if (grown == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->areas = grown;
    impl->area_capacity = new_capacity;
    return LIBOSPF_OK;
}

static int interface_area_seen_before(const ospf_engine_impl_t *impl,
                                      size_t before, uint32_t area_id)
{
    size_t i;

    for (i = 0; i < before; i++) {
        if (impl->interfaces[i].config.area_id == area_id)
            return 1;
    }

    return 0;
}

static void destroy_areas_from(ospf_engine_impl_t *impl, size_t first)
{
    size_t i;

    for (i = first; i < impl->area_count; i++) {
        nssa_translator_reset(&impl->areas[i]);
        if (impl->areas[i].lsdb_initialized)
            libospf_lsdb_destroy(&impl->areas[i].lsdb);
        memset(&impl->areas[i], 0, sizeof(impl->areas[i]));
    }
    impl->area_count = first;
}

static libospf_err_t append_area(ospf_engine_impl_t *impl, uint32_t area_id,
                                 libospf_area_type_t type)
{
    ospf_area_t *area = &impl->areas[impl->area_count];
    libospf_err_t rc;

    memset(area, 0, sizeof(*area));
    area->id = area_id;
    area->type = type;
    area->nssa_translator_role = LIBOSPF_NSSA_TRANSLATOR_DISABLED;
    rc = libospf_lsdb_init(&area->lsdb);
    if (rc != LIBOSPF_OK) {
        memset(area, 0, sizeof(*area));
        return rc;
    }
    area->lsdb_initialized = 1;
    impl->area_count++;
    return LIBOSPF_OK;
}

ospf_area_t *ospf_area_ensure(ospf_engine_impl_t *impl, uint32_t area_id,
                              libospf_area_type_t type)
{
    ospf_area_t *area;
    libospf_err_t rc;

    if (impl == NULL || !ospf_area_type_valid(type))
        return NULL;

    area = ospf_area_find(impl, area_id);
    if (area != NULL)
        return area;

    rc = ensure_area_capacity_for(impl, impl->area_count + 1u);
    if (rc != LIBOSPF_OK)
        return NULL;
    rc = append_area(impl, area_id, type);
    if (rc != LIBOSPF_OK)
        return NULL;
    return &impl->areas[impl->area_count - 1u];
}

static int virtual_link_config_valid(const ospf_engine_impl_t *impl,
                                     const libospf_virtual_link_config_t *cfg)
{
    if (impl == NULL || cfg == NULL)
        return 0;
    if (impl->config.version_mode == LIBOSPF_ENGINE_VERSION_3)
        return 0;
    if (cfg->transit_area_id == 0u || cfg->endpoint_router_id == 0u ||
        cfg->endpoint_router_id == impl->config.router_id)
        return 0;

    return 1;
}

static int virtual_link_route_valid(const ospf_engine_impl_t *impl,
                                    const libospf_virtual_link_route_t *route)
{
    if (impl == NULL || route == NULL)
        return 0;
    if (route->transit_area_id == 0u || route->endpoint_router_id == 0u ||
        route->endpoint_router_id == impl->config.router_id)
        return 0;
    if (route->path_present && route->next_hop_router_id == 0u)
        return 0;

    return 1;
}

static libospf_err_t ensure_virtual_link_capacity(ospf_engine_impl_t *impl)
{
    ospf_virtual_link_t *grown;
    size_t new_capacity;

    if (impl->virtual_link_count < impl->virtual_link_capacity)
        return LIBOSPF_OK;

    if (impl->virtual_link_capacity == 0) {
        new_capacity = 2;
    } else {
        if (impl->virtual_link_capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        new_capacity = impl->virtual_link_capacity * 2u;
    }
    if (new_capacity > SIZE_MAX / sizeof(*impl->virtual_links))
        return LIBOSPF_ERR_NOMEM;

    grown = libospf_realloc(impl->virtual_links,
                            new_capacity * sizeof(*impl->virtual_links));
    if (grown == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->virtual_links = grown;
    impl->virtual_link_capacity = new_capacity;
    return LIBOSPF_OK;
}

static ospf_virtual_link_t *find_virtual_link(ospf_engine_impl_t *impl,
                                              uint32_t transit_area_id,
                                              uint32_t endpoint_router_id)
{
    size_t i;

    for (i = 0; i < impl->virtual_link_count; i++) {
        ospf_virtual_link_t *vl = &impl->virtual_links[i];

        if (vl->config.transit_area_id == transit_area_id &&
            vl->config.endpoint_router_id == endpoint_router_id)
            return vl;
    }

    return NULL;
}

static const ospf_virtual_link_t *
find_virtual_link_const(const ospf_engine_impl_t *impl,
                        uint32_t transit_area_id, uint32_t endpoint_router_id)
{
    size_t i;

    for (i = 0; i < impl->virtual_link_count; i++) {
        const ospf_virtual_link_t *vl = &impl->virtual_links[i];

        if (vl->config.transit_area_id == transit_area_id &&
            vl->config.endpoint_router_id == endpoint_router_id)
            return vl;
    }

    return NULL;
}

static void virtual_link_apply_interface_cost(ospf_engine_impl_t *impl,
                                              libospf_if_id_t if_id,
                                              uint32_t cost)
{
    size_t i;

    for (i = 0; i < impl->interface_count; i++) {
        ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->id == if_id) {
            iface->config.cost = cost;
            return;
        }
    }
}

static int virtual_link_refresh_has_physical_backbone_origin(
    const ospf_engine_impl_t *impl)
{
    size_t i;

    for (i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->config.version == LIBOSPF_VERSION_2 &&
            iface->config.area_id == 0u &&
            iface->config.type != LIBOSPF_IF_VIRTUAL_LINK)
            return 1;
    }

    return 0;
}

static libospf_err_t
update_virtual_link_route_locked(ospf_engine_impl_t *impl,
                                 const libospf_virtual_link_route_t *route,
                                 libospf_if_id_t *if_id)
{
    ospf_virtual_link_t *vl;
    libospf_err_t rc = LIBOSPF_OK;
    libospf_if_id_t old_if_id;
    uint32_t old_cost;

    vl = find_virtual_link(impl, route->transit_area_id,
                           route->endpoint_router_id);
    if (vl == NULL)
        return LIBOSPF_ERR_NOT_FOUND;

    old_if_id = vl->if_id;
    old_cost = vl->route.cost;
    if (route->path_present) {
        vl->route = *route;
        if (vl->if_id == 0u) {
            rc = ospf_interface_add_virtual_link(impl, &vl->config,
                                                 &vl->if_id);
            if (rc != LIBOSPF_OK)
                memset(&vl->route, 0, sizeof(vl->route));
        }
        if (rc == LIBOSPF_OK)
            virtual_link_apply_interface_cost(impl, vl->if_id, route->cost);
        if (rc == LIBOSPF_OK && if_id != NULL)
            *if_id = vl->if_id;
    } else {
        if (vl->if_id != 0u) {
            rc = ospf_interface_remove(impl, vl->if_id);
            if (rc == LIBOSPF_OK) {
                vl->if_id = 0u;
                memset(&vl->route, 0, sizeof(vl->route));
            }
        } else {
            memset(&vl->route, 0, sizeof(vl->route));
        }
        if (rc == LIBOSPF_OK && if_id != NULL)
            *if_id = 0u;
    }

    if (rc == LIBOSPF_OK &&
        (old_if_id != vl->if_id ||
         (vl->if_id != 0u && route->path_present && old_cost != route->cost)) &&
        virtual_link_refresh_has_physical_backbone_origin(impl))
        rc = ospf_origin_refresh_self_lsas(impl);

    return rc;
}

static int spf_find_router_reachability(const ospf_spf_impl_t *spf,
                                        uint32_t router_id,
                                        uint32_t *metric,
                                        uint32_t *first_hop)
{
    size_t i;

    for (i = 0; i < ospf_spf_router_reachability_count(spf); i++) {
        const ospf_spf_router_reachability_t *reachability =
            ospf_spf_router_reachability_at(spf, i);

        if (reachability != NULL && reachability->router_id == router_id) {
            *metric = reachability->metric;
            *first_hop = reachability->first_hop;
            return 1;
        }
    }

    return 0;
}

static libospf_err_t
ospf_area_refresh_virtual_links_from_spf(ospf_engine_impl_t *impl,
                                         uint32_t source_area_id,
                                         const ospf_spf_impl_t *spf)
{
    size_t i;

    for (i = 0; i < impl->virtual_link_count; i++) {
        ospf_virtual_link_t *vl = &impl->virtual_links[i];
        libospf_virtual_link_route_t route;
        uint32_t metric = 0u;
        uint32_t first_hop = 0u;
        libospf_err_t rc;

        if (vl->config.transit_area_id != source_area_id)
            continue;

        memset(&route, 0, sizeof(route));
        route.transit_area_id = vl->config.transit_area_id;
        route.endpoint_router_id = vl->config.endpoint_router_id;
        if (spf_find_router_reachability(spf, vl->config.endpoint_router_id,
                                         &metric, &first_hop) &&
            first_hop != 0u) {
            route.next_hop_router_id = first_hop;
            route.cost = metric;
            route.path_present = 1;
        }

        rc = update_virtual_link_route_locked(impl, &route, NULL);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

uint32_t ospf_virtual_link_endpoint_for_interface(
    const ospf_engine_impl_t *impl, libospf_if_id_t if_id)
{
    size_t i;

    if (impl == NULL || if_id == 0u)
        return 0u;

    for (i = 0; i < impl->virtual_link_count; i++) {
        const ospf_virtual_link_t *vl = &impl->virtual_links[i];

        if (vl->if_id == if_id)
            return vl->config.endpoint_router_id;
    }

    return 0u;
}

static libospf_err_t activate_area_registry_with_existing_interfaces(
    ospf_engine_impl_t *impl, uint32_t explicit_area_id,
    libospf_area_type_t explicit_type)
{
    size_t i;
    size_t old_count;
    size_t additional = 1;
    int explicit_area_imported = 0;
    libospf_err_t rc;

    for (i = 0; i < impl->interface_count; i++) {
        uint32_t area_id = impl->interfaces[i].config.area_id;

        if (interface_area_seen_before(impl, i, area_id))
            continue;
        if (area_id == explicit_area_id)
            explicit_area_imported = 1;
        else
            additional++;
    }

    rc = ensure_area_capacity_for(impl, impl->area_count + additional);
    if (rc != LIBOSPF_OK)
        return rc;

    old_count = impl->area_count;
    for (i = 0; i < impl->interface_count; i++) {
        uint32_t area_id = impl->interfaces[i].config.area_id;
        libospf_area_type_t type = LIBOSPF_AREA_NORMAL;

        if (interface_area_seen_before(impl, i, area_id))
            continue;
        if (area_id == explicit_area_id)
            type = explicit_type;
        if (ospf_area_find(impl, area_id) == NULL) {
            rc = append_area(impl, area_id, type);
            if (rc != LIBOSPF_OK) {
                destroy_areas_from(impl, old_count);
                return rc;
            }
        } else if (area_id == explicit_area_id) {
            ospf_area_find(impl, area_id)->type = explicit_type;
        }
    }

    if (!explicit_area_imported && ospf_area_find(impl, explicit_area_id) == NULL) {
        rc = append_area(impl, explicit_area_id, explicit_type);
        if (rc != LIBOSPF_OK) {
            destroy_areas_from(impl, old_count);
            return rc;
        }
    } else if (!explicit_area_imported) {
        ospf_area_find(impl, explicit_area_id)->type = explicit_type;
    }

    impl->area_registry_active = 1;
    return LIBOSPF_OK;
}

libospf_err_t libospf_engine_add_virtual_link(
    libospf_engine_t *engine, const libospf_virtual_link_config_t *cfg)
{
    ospf_engine_impl_t *impl;
    const ospf_area_t *area;
    ospf_virtual_link_t *vl;
    libospf_err_t rc;

    if (engine == NULL || engine->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    if (!virtual_link_config_valid(impl, cfg))
        return LIBOSPF_ERR_INVALID;

    ospf_lock_lock(&impl->lock);
    area = ospf_area_find_const(impl, cfg->transit_area_id);
    if (area == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }
    if (area->type != LIBOSPF_AREA_NORMAL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_INVALID;
    }
    if (find_virtual_link(impl, cfg->transit_area_id,
                          cfg->endpoint_router_id) != NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_EXISTS;
    }

    rc = ensure_virtual_link_capacity(impl);
    if (rc != LIBOSPF_OK) {
        ospf_lock_unlock(&impl->lock);
        return rc;
    }

    vl = &impl->virtual_links[impl->virtual_link_count++];
    memset(vl, 0, sizeof(*vl));
    vl->config = *cfg;
    ospf_lock_unlock(&impl->lock);

    return LIBOSPF_OK;
}

libospf_err_t libospf_engine_update_virtual_link_route(
    libospf_engine_t *engine, const libospf_virtual_link_route_t *route,
    libospf_if_id_t *if_id)
{
    ospf_engine_impl_t *impl;
    libospf_err_t rc;

    if (engine == NULL || engine->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    if (!virtual_link_route_valid(impl, route))
        return LIBOSPF_ERR_INVALID;

    ospf_lock_lock(&impl->lock);
    rc = update_virtual_link_route_locked(impl, route, if_id);
    ospf_lock_unlock(&impl->lock);

    return rc;
}

libospf_err_t
libospf_engine_virtual_link_interface(const libospf_engine_t *engine,
                                      uint32_t transit_area_id,
                                      uint32_t endpoint_router_id,
                                      libospf_if_id_t *if_id)
{
    ospf_engine_impl_t *impl;
    const ospf_virtual_link_t *vl;

    if (engine == NULL || engine->impl == NULL || if_id == NULL ||
        transit_area_id == 0u || endpoint_router_id == 0u)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    vl = find_virtual_link_const(impl, transit_area_id, endpoint_router_id);
    if (vl == NULL || vl->if_id == 0u) {
        *if_id = 0u;
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    *if_id = vl->if_id;
    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

libospf_err_t libospf_engine_add_area(libospf_engine_t *engine,
                                      uint32_t area_id,
                                      libospf_area_type_t type)
{
    ospf_engine_impl_t *impl;
    libospf_err_t rc;

    if (engine == NULL || engine->impl == NULL ||
        !ospf_area_type_valid(type))
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    if (impl->area_registry_active && ospf_area_find(impl, area_id) != NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_EXISTS;
    }

    if (!impl->area_registry_active) {
        rc = activate_area_registry_with_existing_interfaces(impl, area_id,
                                                             type);
    } else {
        rc = ensure_area_capacity_for(impl, impl->area_count + 1u);
        if (rc == LIBOSPF_OK)
            rc = append_area(impl, area_id, type);
    }
    ospf_lock_unlock(&impl->lock);

    return rc;
}

libospf_err_t libospf_engine_set_area_type(libospf_engine_t *engine,
                                           uint32_t area_id,
                                           libospf_area_type_t type)
{
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    libospf_err_t rc = LIBOSPF_OK;

    if (engine == NULL || engine->impl == NULL ||
        !ospf_area_type_valid(type))
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    area = ospf_area_find(impl, area_id);
    if (area == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    if (area->type == LIBOSPF_AREA_NSSA && type != LIBOSPF_AREA_NSSA) {
        ospf_interface_t *iface = area_find_v2_target_iface(impl, area_id);

        if (iface != NULL && area->nssa_translator_active)
            rc = nssa_flush_translated_type5s(impl, area, iface);
        if (rc == LIBOSPF_OK)
            nssa_translator_reset(area);
    }
    if (rc == LIBOSPF_OK) {
        area->type = type;
        impl->area_registry_active = 1;
    }
    ospf_lock_unlock(&impl->lock);

    return rc;
}

static void nssa_translator_reset(ospf_area_t *area)
{
    if (area == NULL)
        return;

    libospf_free(area->nssa_translated_type5s);
    area->nssa_translated_type5s = NULL;
    area->nssa_translated_type5_count = 0;
    area->nssa_translated_type5_capacity = 0;
    area->nssa_translator_role = LIBOSPF_NSSA_TRANSLATOR_DISABLED;
    area->nssa_translator_active = 0;
}

static libospf_err_t nssa_translated_type5_record(
    ospf_area_t *area, const libospf_lsa_t *translated)
{
    size_t i;
    ospf_nssa_translated_lsa_t *grown;
    size_t new_capacity;

    for (i = 0; i < area->nssa_translated_type5_count; i++) {
        if (area->nssa_translated_type5s[i].id == translated->id) {
            area->nssa_translated_type5s[i].checksum = translated->checksum;
            return LIBOSPF_OK;
        }
    }

    if (area->nssa_translated_type5_count ==
        area->nssa_translated_type5_capacity) {
        new_capacity = area->nssa_translated_type5_capacity == 0u
                           ? 4u
                           : area->nssa_translated_type5_capacity * 2u;
        if (new_capacity < area->nssa_translated_type5_capacity ||
            new_capacity > SIZE_MAX / sizeof(*area->nssa_translated_type5s))
            return LIBOSPF_ERR_NOMEM;

        grown = libospf_realloc(area->nssa_translated_type5s,
                                new_capacity *
                                    sizeof(*area->nssa_translated_type5s));
        if (grown == NULL)
            return LIBOSPF_ERR_NOMEM;
        area->nssa_translated_type5s = grown;
        area->nssa_translated_type5_capacity = new_capacity;
    }

    area->nssa_translated_type5s[area->nssa_translated_type5_count].id =
        translated->id;
    area->nssa_translated_type5s[area->nssa_translated_type5_count].checksum =
        translated->checksum;
    area->nssa_translated_type5_count++;
    return LIBOSPF_OK;
}

static libospf_err_t nssa_translator_ids_for_area(
    const ospf_engine_impl_t *impl, const ospf_area_t *area,
    uint32_t **ids_out, size_t *count_out)
{
    libospf_lsdb_snapshot_t snapshot = {0};
    uint32_t *ids = NULL;
    size_t count = 0;
    libospf_err_t rc;

    if (ids_out == NULL || count_out == NULL)
        return LIBOSPF_ERR_INVALID;

    rc = libospf_lsdb_snapshot(&area->lsdb, &snapshot);
    if (rc != LIBOSPF_OK)
        return rc;
    if (snapshot.count == SIZE_MAX) {
        libospf_lsdb_snapshot_destroy(&snapshot);
        return LIBOSPF_ERR_NOMEM;
    }

    ids = libospf_realloc(NULL, (snapshot.count + 1u) * sizeof(*ids));
    if (ids == NULL && snapshot.count + 1u != 0u) {
        libospf_lsdb_snapshot_destroy(&snapshot);
        return LIBOSPF_ERR_NOMEM;
    }

    ids[count++] = impl->config.router_id;
    for (size_t i = 0; i < snapshot.count; i++) {
        const libospf_lsa_t *lsa = snapshot.items[i];

        if (lsa->version == LIBOSPF_VERSION_2 &&
            lsa->type == LIBOSPF_LSA_ROUTER &&
            lsa->scope == LIBOSPF_LSA_SCOPE_AREA &&
            lsa->age != OSPF_V2_LSA_MAX_AGE)
            ids[count++] = lsa->adv_router;
    }

    libospf_lsdb_snapshot_destroy(&snapshot);
    *ids_out = ids;
    *count_out = count;
    return LIBOSPF_OK;
}

static libospf_err_t nssa_translator_active_for_area(
    const ospf_engine_impl_t *impl, const ospf_area_t *area, int *active_out)
{
    uint32_t *ids = NULL;
    size_t count = 0;
    uint32_t elected = 0;
    libospf_err_t rc;

    if (active_out == NULL)
        return LIBOSPF_ERR_INVALID;

    *active_out = 0;
    if (area->type != LIBOSPF_AREA_NSSA ||
        area->nssa_translator_role == LIBOSPF_NSSA_TRANSLATOR_DISABLED)
        return LIBOSPF_OK;
    if (area->nssa_translator_role == LIBOSPF_NSSA_TRANSLATOR_ALWAYS) {
        *active_out = 1;
        return LIBOSPF_OK;
    }

    rc = nssa_translator_ids_for_area(impl, area, &ids, &count);
    if (rc != LIBOSPF_OK)
        return rc;
    for (size_t i = 0; i < count; i++) {
        if (ids[i] > elected)
            elected = ids[i];
    }
    *active_out = impl->config.router_id == elected;
    libospf_free(ids);
    return LIBOSPF_OK;
}

static libospf_err_t nssa_flush_translated_type5s(ospf_engine_impl_t *impl,
                                                  ospf_area_t *area,
                                                  ospf_interface_t *iface)
{
    libospf_err_t rc;

    for (size_t i = 0; i < area->nssa_translated_type5_count; i++) {
        const ospf_nssa_translated_lsa_t *tracked =
            &area->nssa_translated_type5s[i];
        const libospf_lsa_t *lsa =
            libospf_lsdb_lookup(&impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                                LIBOSPF_LSA_AS_EXTERNAL, tracked->id,
                                impl->config.router_id);

        if (lsa == NULL || lsa->age == OSPF_V2_LSA_MAX_AGE ||
            lsa->checksum != tracked->checksum)
            continue;

        rc = ospf_origin_flush_v2_external_lsa(impl, iface, lsa);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    area->nssa_translated_type5_count = 0;
    return LIBOSPF_OK;
}

static libospf_err_t nssa_refresh_translations_for_area(
    ospf_engine_impl_t *impl, ospf_area_t *area, ospf_interface_t *iface)
{
    libospf_lsdb_snapshot_t snapshot = {0};
    uint32_t *translator_ids = NULL;
    size_t translator_count = 0;
    libospf_err_t rc;

    rc = nssa_translator_ids_for_area(impl, area, &translator_ids,
                                      &translator_count);
    if (rc != LIBOSPF_OK)
        return rc;

    if (area->nssa_translator_role == LIBOSPF_NSSA_TRANSLATOR_ALWAYS) {
        translator_ids[0] = impl->config.router_id;
        translator_count = 1u;
    }

    rc = libospf_lsdb_snapshot(&area->lsdb, &snapshot);
    if (rc != LIBOSPF_OK) {
        libospf_free(translator_ids);
        return rc;
    }

    for (size_t i = 0; i < snapshot.count; i++) {
        const libospf_lsa_t *lsa = snapshot.items[i];
        libospf_lsa_t translated;
        int did_translate = 0;

        if (lsa->version != LIBOSPF_VERSION_2 ||
            lsa->type != LIBOSPF_LSA_NSSA ||
            lsa->scope != LIBOSPF_LSA_SCOPE_AREA ||
            lsa->age == OSPF_V2_LSA_MAX_AGE)
            continue;

        libospf_lsa_init(&translated);
        rc = ospf_origin_translate_v2_nssa_lsa(
            impl->config.router_id, translator_ids, translator_count, lsa,
            &translated, &did_translate);
        if (rc == LIBOSPF_OK && did_translate)
            rc = ospf_origin_install_translated_v2_nssa_lsa(impl, iface,
                                                            &translated);
        if (rc == LIBOSPF_OK && did_translate) {
            const libospf_lsa_t *installed = libospf_lsdb_lookup(
                &impl->as_lsdb, LIBOSPF_LSA_SCOPE_AS,
                LIBOSPF_LSA_AS_EXTERNAL, translated.id,
                impl->config.router_id);

            if (installed != NULL)
                rc = nssa_translated_type5_record(area, installed);
        }
        libospf_lsa_destroy(&translated);
        if (rc != LIBOSPF_OK)
            break;
    }

    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_free(translator_ids);
    return rc;
}

libospf_err_t ospf_area_refresh_nssa_translator(ospf_engine_impl_t *impl,
                                                uint32_t area_id)
{
    ospf_area_t *area;
    ospf_interface_t *iface;
    int was_active;
    int is_active = 0;
    libospf_err_t rc;

    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

    area = ospf_area_find(impl, area_id);
    if (area == NULL || area->type != LIBOSPF_AREA_NSSA)
        return LIBOSPF_OK;

    iface = area_find_v2_target_iface(impl, area_id);
    if (iface == NULL)
        return LIBOSPF_OK;

    was_active = area->nssa_translator_active;
    rc = nssa_translator_active_for_area(impl, area, &is_active);
    if (rc == LIBOSPF_OK && was_active && !is_active)
        rc = nssa_flush_translated_type5s(impl, area, iface);
    if (rc == LIBOSPF_OK && is_active)
        rc = nssa_refresh_translations_for_area(impl, area, iface);
    if (rc == LIBOSPF_OK)
        area->nssa_translator_active = is_active;

    return rc;
}

libospf_err_t
libospf_engine_set_nssa_translator_role(libospf_engine_t *engine,
                                        uint32_t area_id,
                                        libospf_nssa_translator_role_t role)
{
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    ospf_interface_t *iface;
    libospf_nssa_translator_role_t old_role;
    int old_active;
    libospf_err_t rc;

    if (engine == NULL || engine->impl == NULL ||
        !nssa_translator_role_valid(role))
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    area = ospf_area_find(impl, area_id);
    if (area == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }
    if (area->type != LIBOSPF_AREA_NSSA) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_INVALID;
    }

    iface = area_find_v2_target_iface(impl, area_id);
    if (iface == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    old_role = area->nssa_translator_role;
    old_active = area->nssa_translator_active;
    area->nssa_translator_role = role;
    rc = ospf_area_refresh_nssa_translator(impl, area_id);
    if (rc != LIBOSPF_OK) {
        area->nssa_translator_role = old_role;
        area->nssa_translator_active = old_active;
    }

    ospf_lock_unlock(&impl->lock);
    return rc;
}

libospf_err_t
libospf_engine_originate_area_default(libospf_engine_t *engine,
                                      uint32_t area_id, uint32_t metric)
{
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
    ospf_interface_t *target_iface = NULL;
    libospf_err_t rc;

    if (engine == NULL || engine->impl == NULL || metric > 0x00ffffffu)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    area = ospf_area_find(impl, area_id);
    if (area == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }
    if (area->type != LIBOSPF_AREA_STUB &&
        area->type != LIBOSPF_AREA_TOTALLY_STUB &&
        area->type != LIBOSPF_AREA_NSSA) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_INVALID;
    }

    target_iface = area_find_v2_target_iface(impl, area_id);
    if (target_iface == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    if (area->type == LIBOSPF_AREA_NSSA) {
        rc = ospf_origin_refresh_v2_nssa_default_lsa(impl, target_iface,
                                                     metric);
    } else {
        rc = ospf_origin_refresh_v2_summary_lsa(impl, target_iface, 0u, 0u,
                                                metric);
    }
    ospf_lock_unlock(&impl->lock);
    return rc;
}

libospf_err_t libospf_engine_refresh_abr_summaries(libospf_engine_t *engine)
{
    ospf_engine_impl_t *impl;
    abr_summary_candidate_t *candidates = NULL;
    size_t candidate_count = 0;
    libospf_err_t rc = LIBOSPF_OK;
    size_t i;

    if (engine == NULL || engine->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    for (i = 0; i < impl->area_count; i++) {
        rc = collect_abr_summaries_for_source_area(impl, &impl->areas[i],
                                                   &candidates,
                                                   &candidate_count);
        if (rc != LIBOSPF_OK)
            break;
    }
    if (rc == LIBOSPF_OK)
        rc = refresh_collected_abr_summaries(impl, candidates,
                                             candidate_count);
    if (rc == LIBOSPF_OK)
        rc = flush_stale_abr_summaries(impl, candidates, candidate_count);
    libospf_free(candidates);
    ospf_lock_unlock(&impl->lock);
    return rc;
}

#ifdef LIBOSPF_ENABLE_TEST_API
unsigned int ospf_area_test_static_branch_coverage(void)
/* GCOVR_EXCL_START */
{
    unsigned int hits = 0u;
    ospf_engine_impl_t impl;
    ospf_area_t area;
    ospf_interface_t ifaces[3];
    ospf_virtual_link_t vls[2];
    libospf_lsa_t lsa;
    libospf_addr_t ipv4;
    libospf_route_t spf_route;
    uint8_t body[8] = {0};
    abr_summary_candidate_t *candidates = NULL;
    size_t candidate_count = 0u;
    libospf_virtual_link_config_t vl_cfg;
    libospf_virtual_link_route_t route;

    memset(&impl, 0, sizeof(impl));
    memset(&area, 0, sizeof(area));
    memset(ifaces, 0, sizeof(ifaces));
    memset(vls, 0, sizeof(vls));
    memset(&vl_cfg, 0, sizeof(vl_cfg));
    memset(&route, 0, sizeof(route));
    memset(&spf_route, 0, sizeof(spf_route));
    memset(&ipv4, 0, sizeof(ipv4));
    libospf_lsa_init(&lsa);
    impl.config.router_id = 0x01010101u;

    if (nssa_translator_role_valid(LIBOSPF_NSSA_TRANSLATOR_DISABLED) &&
        nssa_translator_role_valid(LIBOSPF_NSSA_TRANSLATOR_CANDIDATE) &&
        nssa_translator_role_valid(LIBOSPF_NSSA_TRANSLATOR_ALWAYS) &&
        !nssa_translator_role_valid((libospf_nssa_translator_role_t)99))
        hits++;
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_V3_INTER_AREA_PREFIX;
    lsa.body = body;
    lsa.body_len = sizeof(body);
    if (summary_lsa_is_default_route(&lsa))
        hits++;
    body[4] = 1u;
    if (!summary_lsa_is_default_route(&lsa))
        hits++;
    memset(body, 0, sizeof(body));
    lsa.version = LIBOSPF_VERSION_2;
    lsa.type = LIBOSPF_LSA_SUMMARY;
    lsa.id = 0u;
    if (summary_lsa_is_default_route(&lsa))
        hits++;
    lsa.id = 1u;
    if (!summary_lsa_is_default_route(&lsa))
        hits++;

    impl.interfaces = ifaces;
    impl.interface_count = 3u;
    ifaces[0].id = 1u;
    ifaces[0].config.version = LIBOSPF_VERSION_3;
    ifaces[0].config.area_id = 9u;
    ifaces[1].id = 2u;
    ifaces[1].config.version = LIBOSPF_VERSION_2;
    ifaces[1].config.area_id = 7u;
    ifaces[2].id = 3u;
    ifaces[2].config.version = LIBOSPF_VERSION_2;
    ifaces[2].config.area_id = 7u;
    ipv4.bytes.ipv4[0] = 1u;
    ipv4.bytes.ipv4[1] = 2u;
    ipv4.bytes.ipv4[2] = 3u;
    ipv4.bytes.ipv4[3] = 4u;
    if (area_find_v2_target_iface(&impl, 7u) == &ifaces[1] &&
        area_find_v2_target_iface(&impl, 9u) == NULL &&
        area_ipv4_to_u32(&ipv4) == 0x01020304u)
        hits++;
    if (interface_area_seen_before(&impl, 2u, 7u) &&
        !interface_area_seen_before(&impl, 1u, 7u))
        hits++;

    area.type = LIBOSPF_AREA_TOTALLY_STUB;
    if (abr_summary_route_allowed_for_target(&area, 0u) &&
        !abr_summary_route_allowed_for_target(&area, 1u))
        hits++;
    area.type = LIBOSPF_AREA_NORMAL;
    if (abr_source_can_advertise_to_target(0u, 1u) &&
        !abr_source_can_advertise_to_target(0u, 0u) &&
        abr_source_can_advertise_to_target(1u, 0u) &&
        !abr_source_can_advertise_to_target(1u, 2u))
        hits++;

    spf_route.destination_type = LIBOSPF_ROUTE_DEST_NETWORK;
    spf_route.path_type = LIBOSPF_ROUTE_PATH_INTRA_AREA;
    spf_route.prefix.family = LIBOSPF_ADDR_FAMILY_IPV4;
    spf_route.mask.family = LIBOSPF_ADDR_FAMILY_IPV4;
    spf_route.metric = 0x00ffffffu;
    if (abr_summary_candidate_route(&spf_route))
        hits++;
    spf_route.metric = 0x01000000u;
    if (!abr_summary_candidate_route(&spf_route))
        hits++;

    if (abr_summary_candidate_add(&candidates, &candidate_count, 1u, 2u, 3u,
                                  10u) == LIBOSPF_OK &&
        abr_summary_candidate_add(&candidates, &candidate_count, 1u, 2u, 3u,
                                  5u) == LIBOSPF_OK &&
        candidate_count == 1u && candidates[0].metric == 5u &&
        abr_summary_candidate_exists(candidates, candidate_count, 1u, 2u,
                                     3u) &&
        !abr_summary_candidate_exists(candidates, candidate_count, 1u, 9u,
                                      3u))
        hits++;
    libospf_free(candidates);
    candidates = NULL;
    candidate_count = 0u;

    spf_route.metric = 10u;
    spf_route.destination_type = LIBOSPF_ROUTE_DEST_ROUTER;
    if (!abr_summary_candidate_route(&spf_route))
        hits++;
    spf_route.destination_type = LIBOSPF_ROUTE_DEST_NETWORK;
    spf_route.path_type = LIBOSPF_ROUTE_PATH_INTER_AREA;
    if (!abr_summary_candidate_route(&spf_route))
        hits++;
    spf_route.path_type = LIBOSPF_ROUTE_PATH_INTRA_AREA;
    spf_route.prefix.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if (!abr_summary_candidate_route(&spf_route))
        hits++;
    spf_route.prefix.family = LIBOSPF_ADDR_FAMILY_IPV4;
    spf_route.mask.family = LIBOSPF_ADDR_FAMILY_IPV6;
    if (!abr_summary_candidate_route(&spf_route))
        hits++;
    spf_route.mask.family = LIBOSPF_ADDR_FAMILY_IPV4;

    if (refresh_collected_abr_summaries(&impl, NULL, 0u) == LIBOSPF_OK &&
        flush_stale_abr_summaries(&impl, NULL, 0u) == LIBOSPF_OK)
        hits++;

    memset(&impl, 0, sizeof(impl));
    if (ensure_area_capacity_for(&impl, 0u) == LIBOSPF_OK &&
        impl.area_capacity == 0u &&
        ensure_area_capacity_for(&impl, 1u) == LIBOSPF_OK &&
        impl.area_capacity == 4u &&
        ensure_area_capacity_for(&impl, 9u) == LIBOSPF_OK &&
        impl.area_capacity >= 9u)
        hits++;
    libospf_free(impl.areas);
    memset(&impl, 0, sizeof(impl));

    impl.area_capacity = SIZE_MAX / sizeof(*impl.areas) + 1u;
    if (ensure_area_capacity_for(&impl, impl.area_capacity + 1u) ==
        LIBOSPF_ERR_NOMEM)
        hits++;
    impl.area_capacity = 0u;

    if (ospf_area_ensure(NULL, 1u, LIBOSPF_AREA_NORMAL) == NULL &&
        ospf_area_ensure(&impl, 1u, (libospf_area_type_t)99) == NULL)
        hits++;
    if (ospf_area_ensure(&impl, 1u, LIBOSPF_AREA_NORMAL) != NULL &&
        ospf_area_ensure(&impl, 1u, LIBOSPF_AREA_STUB) == &impl.areas[0])
        hits++;
    destroy_areas_from(&impl, 0u);
    libospf_free(impl.areas);
    memset(&impl, 0, sizeof(impl));

    impl.config.version_mode = LIBOSPF_ENGINE_VERSION_3;
    if (!virtual_link_config_valid(&impl, &vl_cfg))
        hits++;
    impl.config.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    vl_cfg.transit_area_id = 1u;
    vl_cfg.endpoint_router_id = 2u;
    if (virtual_link_config_valid(&impl, &vl_cfg) &&
        !virtual_link_config_valid(NULL, &vl_cfg) &&
        !virtual_link_config_valid(&impl, NULL))
        hits++;
    vl_cfg.endpoint_router_id = impl.config.router_id;
    if (!virtual_link_config_valid(&impl, &vl_cfg))
        hits++;

    vl_cfg.endpoint_router_id = 2u;
    if (ensure_virtual_link_capacity(&impl) == LIBOSPF_OK &&
        impl.virtual_link_capacity == 2u) {
        impl.virtual_link_count = impl.virtual_link_capacity;
        if (ensure_virtual_link_capacity(&impl) == LIBOSPF_OK &&
            impl.virtual_link_capacity == 4u)
            hits++;
    }
    libospf_free(impl.virtual_links);
    impl.virtual_links = NULL;
    impl.virtual_link_count = 0u;
    impl.virtual_link_capacity = 0u;
    impl.virtual_link_capacity = SIZE_MAX / sizeof(*impl.virtual_links) + 1u;
    impl.virtual_link_count = impl.virtual_link_capacity;
    if (ensure_virtual_link_capacity(&impl) == LIBOSPF_ERR_NOMEM)
        hits++;
    impl.virtual_link_capacity = 0u;
    impl.virtual_link_count = 0u;

    route.transit_area_id = 1u;
    route.endpoint_router_id = 2u;
    route.path_present = 1;
    route.next_hop_router_id = 3u;
    if (virtual_link_route_valid(&impl, &route))
        hits++;
    route.next_hop_router_id = 0u;
    if (!virtual_link_route_valid(&impl, &route))
        hits++;
    route.path_present = 0;
    if (virtual_link_route_valid(&impl, &route))
        hits++;
    route.transit_area_id = 0u;
    if (!virtual_link_route_valid(&impl, &route))
        hits++;
    route.transit_area_id = 1u;
    route.endpoint_router_id = impl.config.router_id;
    if (!virtual_link_route_valid(&impl, &route))
        hits++;
    route.endpoint_router_id = 2u;

    impl.virtual_links = vls;
    impl.virtual_link_count = 2u;
    vls[0].config.transit_area_id = 1u;
    vls[0].config.endpoint_router_id = 2u;
    vls[0].if_id = 10u;
    vls[1].config.transit_area_id = 3u;
    vls[1].config.endpoint_router_id = 4u;
    if (find_virtual_link(&impl, 1u, 2u) == &vls[0] &&
        find_virtual_link(&impl, 9u, 9u) == NULL &&
        find_virtual_link_const(&impl, 3u, 4u) == &vls[1] &&
        ospf_virtual_link_endpoint_for_interface(&impl, 10u) == 2u &&
        ospf_virtual_link_endpoint_for_interface(&impl, 99u) == 0u)
        hits++;
    virtual_link_apply_interface_cost(&impl, 2u, 77u);
    if (ifaces[1].config.cost == 77u)
        hits++;
    if (virtual_link_refresh_has_physical_backbone_origin(&impl) == 0)
        hits++;
    ifaces[1].config.area_id = 0u;
    if (virtual_link_refresh_has_physical_backbone_origin(&impl) == 1)
        hits++;
    area.nssa_translator_role = LIBOSPF_NSSA_TRANSLATOR_ALWAYS;
    area.nssa_translator_active = 1;
    area.nssa_translated_type5_capacity = 1u;
    area.nssa_translated_type5_count = 1u;
    area.nssa_translated_type5s = libospf_calloc(1u, sizeof(*area.nssa_translated_type5s));
    if (area.nssa_translated_type5s != NULL) {
        area.nssa_translated_type5s[0].id = 123u;
        nssa_translator_reset(&area);
        if (area.nssa_translated_type5s == NULL &&
            area.nssa_translator_role == LIBOSPF_NSSA_TRANSLATOR_DISABLED &&
            !area.nssa_translator_active)
            hits++;
    }

    return hits;
}
/* GCOVR_EXCL_STOP */
#endif
