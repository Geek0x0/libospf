#include <libospf/area.h>

#include "internal.h"

#include <stdint.h>

int ospf_area_type_valid(libospf_area_type_t type)
{
    return type == LIBOSPF_AREA_NORMAL || type == LIBOSPF_AREA_STUB ||
           type == LIBOSPF_AREA_TOTALLY_STUB || type == LIBOSPF_AREA_NSSA;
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

    return !(area->type == LIBOSPF_AREA_NSSA &&
             lsa->version == LIBOSPF_VERSION_2 &&
             lsa->type == LIBOSPF_LSA_AS_EXTERNAL);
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

static void append_area(ospf_engine_impl_t *impl, uint32_t area_id,
                        libospf_area_type_t type)
{
    ospf_area_t *area = &impl->areas[impl->area_count++];

    area->id = area_id;
    area->type = type;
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

    for (i = 0; i < impl->interface_count; i++) {
        uint32_t area_id = impl->interfaces[i].config.area_id;
        libospf_area_type_t type = LIBOSPF_AREA_NORMAL;

        if (interface_area_seen_before(impl, i, area_id))
            continue;
        if (area_id == explicit_area_id)
            type = explicit_type;
        append_area(impl, area_id, type);
    }

    if (!explicit_area_imported)
        append_area(impl, explicit_area_id, explicit_type);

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
    ospf_virtual_link_t *vl;
    libospf_err_t rc = LIBOSPF_OK;

    if (engine == NULL || engine->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    if (!virtual_link_route_valid(impl, route))
        return LIBOSPF_ERR_INVALID;

    ospf_lock_lock(&impl->lock);
    vl = find_virtual_link(impl, route->transit_area_id,
                           route->endpoint_router_id);
    if (vl == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    if (route->path_present) {
        vl->route = *route;
        if (vl->if_id == 0u) {
            rc = ospf_interface_add_virtual_link(impl, &vl->config,
                                                 &vl->if_id);
            if (rc != LIBOSPF_OK)
                memset(&vl->route, 0, sizeof(vl->route));
        }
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
    if (ospf_area_find(impl, area_id) != NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_EXISTS;
    }

    if (!impl->area_registry_active) {
        rc = activate_area_registry_with_existing_interfaces(impl, area_id,
                                                             type);
    } else {
        rc = ensure_area_capacity_for(impl, impl->area_count + 1u);
        if (rc == LIBOSPF_OK)
            append_area(impl, area_id, type);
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

    area->type = type;
    impl->area_registry_active = 1;
    ospf_lock_unlock(&impl->lock);

    return LIBOSPF_OK;
}
