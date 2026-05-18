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
