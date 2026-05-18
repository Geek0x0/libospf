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

static libospf_err_t ensure_area_capacity(ospf_engine_impl_t *impl)
{
    ospf_area_t *grown;
    size_t new_capacity;

    if (impl->area_count < impl->area_capacity)
        return LIBOSPF_OK;

    if (impl->area_capacity == 0) {
        new_capacity = 4;
    } else {
        if (impl->area_capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        new_capacity = impl->area_capacity * 2u;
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

libospf_err_t libospf_engine_add_area(libospf_engine_t *engine,
                                      uint32_t area_id,
                                      libospf_area_type_t type)
{
    ospf_engine_impl_t *impl;
    ospf_area_t *area;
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

    rc = ensure_area_capacity(impl);
    if (rc != LIBOSPF_OK) {
        ospf_lock_unlock(&impl->lock);
        return rc;
    }

    area = &impl->areas[impl->area_count++];
    area->id = area_id;
    area->type = type;
    impl->area_registry_active = 1;
    ospf_lock_unlock(&impl->lock);

    return LIBOSPF_OK;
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
