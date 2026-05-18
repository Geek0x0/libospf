#include <libospf/alloc.h>
#include <libospf/opaque.h>

#include "internal.h"

#include <stddef.h>
#include <string.h>

typedef struct ospf_opaque_registry_impl {
    libospf_opaque_registration_t *items;
    size_t count;
    size_t capacity;
    ospf_lock_t lock;
} ospf_opaque_registry_impl_t;

static int opaque_scope_valid(libospf_lsa_scope_t scope)
{
    return scope == LIBOSPF_LSA_SCOPE_LINK ||
           scope == LIBOSPF_LSA_SCOPE_AREA || scope == LIBOSPF_LSA_SCOPE_AS;
}

static int opaque_type_valid(uint8_t opaque_type)
{
    return opaque_type != 0;
}

static int opaque_registration_key_matches(
    const libospf_opaque_registration_t *registration,
    libospf_lsa_scope_t scope, uint8_t opaque_type)
{
    return registration->scope == scope &&
           registration->opaque_type == opaque_type;
}

static size_t opaque_find_index(const ospf_opaque_registry_impl_t *impl,
                                libospf_lsa_scope_t scope,
                                uint8_t opaque_type)
{
    size_t i;

    for (i = 0; i < impl->count; i++) {
        if (opaque_registration_key_matches(&impl->items[i], scope,
                                            opaque_type))
            return i;
    }

    return impl->count;
}

static libospf_err_t opaque_ensure_capacity(ospf_opaque_registry_impl_t *impl)
{
    libospf_opaque_registration_t *items;
    size_t capacity;

    if (impl->count < impl->capacity)
        return LIBOSPF_OK;

    capacity = impl->capacity == 0 ? 4 : impl->capacity * 2u;
    if (capacity < impl->capacity)
        return LIBOSPF_ERR_NOMEM;
    if (capacity > SIZE_MAX / sizeof(*items))
        return LIBOSPF_ERR_NOMEM;

    items = libospf_realloc(impl->items, capacity * sizeof(*items));
    if (items == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->items = items;
    impl->capacity = capacity;
    return LIBOSPF_OK;
}

static libospf_err_t opaque_lookup_copy(
    const libospf_opaque_registry_t *registry, libospf_lsa_scope_t scope,
    uint8_t opaque_type, libospf_opaque_registration_t *registration)
{
    const ospf_opaque_registry_impl_t *const_impl;
    ospf_opaque_registry_impl_t *impl;
    size_t index;

    if (registry == NULL || registry->impl == NULL || registration == NULL)
        return LIBOSPF_ERR_INVALID;
    if (!opaque_scope_valid(scope) || !opaque_type_valid(opaque_type))
        return LIBOSPF_ERR_INVALID;

    const_impl = registry->impl;
    impl = (ospf_opaque_registry_impl_t *)const_impl;

    ospf_lock_lock(&impl->lock);
    index = opaque_find_index(impl, scope, opaque_type);
    if (index == impl->count) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    *registration = impl->items[index];
    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

static libospf_err_t opaque_prepare_lsa(libospf_lsa_scope_t scope,
                                        libospf_lsa_t *lsa)
{
    libospf_lsa_type_t lsa_type;
    libospf_err_t rc;

    if (lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    rc = libospf_opaque_lsa_type_for_scope(scope, &lsa_type);
    if (rc != LIBOSPF_OK)
        return rc;

    lsa->version = LIBOSPF_VERSION_2;
    lsa->scope = scope;
    lsa->type = lsa_type;
    lsa->raw_type = (uint16_t)lsa_type;
    return LIBOSPF_OK;
}

static libospf_err_t
opaque_invoke_registration(const libospf_opaque_registration_t *registration,
                           libospf_lsa_t *lsa,
                           libospf_opaque_lsa_cb callback)
{
    libospf_err_t rc;

    if (registration == NULL)
        return LIBOSPF_ERR_INVALID;
    if (lsa == NULL)
        return LIBOSPF_ERR_INVALID;
    if (callback == NULL)
        return LIBOSPF_ERR_UNSUPPORTED;

    rc = opaque_prepare_lsa(registration->scope, lsa);
    if (rc != LIBOSPF_OK)
        return rc;

    return callback(registration->callbacks.ctx, lsa);
}

libospf_err_t
libospf_opaque_registry_init(libospf_opaque_registry_t *registry)
{
    ospf_opaque_registry_impl_t *impl;

    if (registry == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = libospf_calloc(1, sizeof(*impl));
    if (impl == NULL) {
        registry->impl = NULL;
        return LIBOSPF_ERR_NOMEM;
    }

    if (ospf_lock_init(&impl->lock) != 0) {
        libospf_free(impl);
        registry->impl = NULL;
        return LIBOSPF_ERR;
    }

    registry->impl = impl;
    return LIBOSPF_OK;
}

void libospf_opaque_registry_destroy(libospf_opaque_registry_t *registry)
{
    ospf_opaque_registry_impl_t *impl;

    if (registry == NULL || registry->impl == NULL)
        return;

    impl = registry->impl;
    libospf_free(impl->items);
    ospf_lock_destroy(&impl->lock);
    libospf_free(impl);
    registry->impl = NULL;
}

libospf_err_t
libospf_opaque_register(libospf_opaque_registry_t *registry,
                        const libospf_opaque_registration_t *registration)
{
    ospf_opaque_registry_impl_t *impl;
    size_t index;
    libospf_err_t rc;

    if (registry == NULL || registry->impl == NULL || registration == NULL)
        return LIBOSPF_ERR_INVALID;
    if (!opaque_scope_valid(registration->scope) ||
        !opaque_type_valid(registration->opaque_type))
        return LIBOSPF_ERR_INVALID;

    impl = registry->impl;
    ospf_lock_lock(&impl->lock);

    index = opaque_find_index(impl, registration->scope,
                              registration->opaque_type);
    if (index < impl->count) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_EXISTS;
    }

    rc = opaque_ensure_capacity(impl);
    if (rc != LIBOSPF_OK) {
        ospf_lock_unlock(&impl->lock);
        return rc;
    }

    impl->items[impl->count] = *registration;
    impl->count++;
    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

libospf_err_t
libospf_opaque_unregister(libospf_opaque_registry_t *registry,
                          libospf_lsa_scope_t scope, uint8_t opaque_type)
{
    ospf_opaque_registry_impl_t *impl;
    size_t index;

    if (registry == NULL || registry->impl == NULL)
        return LIBOSPF_ERR_INVALID;
    if (!opaque_scope_valid(scope) || !opaque_type_valid(opaque_type))
        return LIBOSPF_ERR_INVALID;

    impl = registry->impl;
    ospf_lock_lock(&impl->lock);
    index = opaque_find_index(impl, scope, opaque_type);
    if (index == impl->count) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    if (index + 1u < impl->count) {
        memmove(&impl->items[index], &impl->items[index + 1u],
                (impl->count - index - 1u) * sizeof(impl->items[0]));
    }
    impl->count--;
    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

const libospf_opaque_registration_t *
libospf_opaque_lookup(const libospf_opaque_registry_t *registry,
                      libospf_lsa_scope_t scope, uint8_t opaque_type)
{
    const ospf_opaque_registry_impl_t *const_impl;
    ospf_opaque_registry_impl_t *impl;
    size_t index;
    const libospf_opaque_registration_t *registration;

    if (registry == NULL || registry->impl == NULL ||
        !opaque_scope_valid(scope) || !opaque_type_valid(opaque_type))
        return NULL;

    const_impl = registry->impl;
    impl = (ospf_opaque_registry_impl_t *)const_impl;

    ospf_lock_lock(&impl->lock);
    index = opaque_find_index(impl, scope, opaque_type);
    registration = index == impl->count ? NULL : &impl->items[index];
    ospf_lock_unlock(&impl->lock);
    return registration;
}

libospf_err_t
libospf_opaque_originate(const libospf_opaque_registry_t *registry,
                         libospf_lsa_scope_t scope, uint8_t opaque_type,
                         libospf_lsa_t *lsa)
{
    libospf_opaque_registration_t registration;
    libospf_err_t rc;

    rc = opaque_lookup_copy(registry, scope, opaque_type, &registration);
    if (rc != LIBOSPF_OK)
        return rc;

    return opaque_invoke_registration(&registration, lsa,
                                      registration.callbacks.originate);
}

libospf_err_t
libospf_opaque_refresh(const libospf_opaque_registry_t *registry,
                       libospf_lsa_scope_t scope, uint8_t opaque_type,
                       libospf_lsa_t *lsa)
{
    libospf_opaque_registration_t registration;
    libospf_err_t rc;

    rc = opaque_lookup_copy(registry, scope, opaque_type, &registration);
    if (rc != LIBOSPF_OK)
        return rc;

    return opaque_invoke_registration(&registration, lsa,
                                      registration.callbacks.refresh);
}

libospf_err_t
libospf_opaque_flush(const libospf_opaque_registry_t *registry,
                     libospf_lsa_scope_t scope, uint8_t opaque_type,
                     libospf_lsa_t *lsa)
{
    libospf_opaque_registration_t registration;
    libospf_err_t rc;

    rc = opaque_lookup_copy(registry, scope, opaque_type, &registration);
    if (rc != LIBOSPF_OK)
        return rc;

    return opaque_invoke_registration(&registration, lsa,
                                      registration.callbacks.flush);
}

libospf_err_t
libospf_opaque_lsa_type_for_scope(libospf_lsa_scope_t scope,
                                  libospf_lsa_type_t *lsa_type)
{
    if (lsa_type == NULL)
        return LIBOSPF_ERR_INVALID;

    switch (scope) {
    case LIBOSPF_LSA_SCOPE_LINK:
        *lsa_type = LIBOSPF_LSA_OPAQUE_LINK;
        return LIBOSPF_OK;
    case LIBOSPF_LSA_SCOPE_AREA:
        *lsa_type = LIBOSPF_LSA_OPAQUE_AREA;
        return LIBOSPF_OK;
    case LIBOSPF_LSA_SCOPE_AS:
        *lsa_type = LIBOSPF_LSA_OPAQUE_AS;
        return LIBOSPF_OK;
    }

    return LIBOSPF_ERR_INVALID;
}

libospf_err_t
libospf_opaque_scope_for_lsa_type(libospf_lsa_type_t lsa_type,
                                  libospf_lsa_scope_t *scope)
{
    if (scope == NULL)
        return LIBOSPF_ERR_INVALID;

    switch (lsa_type) {
    case LIBOSPF_LSA_OPAQUE_LINK:
        *scope = LIBOSPF_LSA_SCOPE_LINK;
        return LIBOSPF_OK;
    case LIBOSPF_LSA_OPAQUE_AREA:
        *scope = LIBOSPF_LSA_SCOPE_AREA;
        return LIBOSPF_OK;
    case LIBOSPF_LSA_OPAQUE_AS:
        *scope = LIBOSPF_LSA_SCOPE_AS;
        return LIBOSPF_OK;
    default:
        return LIBOSPF_ERR_BAD_TYPE;
    }
}
