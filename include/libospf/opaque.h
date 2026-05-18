#ifndef LIBOSPF_OPAQUE_H
#define LIBOSPF_OPAQUE_H

#include <libospf/lsa.h>

#include <stdint.h>

#define LIBOSPF_OPAQUE_LSA_ID(type, id)                                        \
    ((((uint32_t)(type) & 0xffu) << 24) | ((uint32_t)(id) & 0x00ffffffu))
#define LIBOSPF_OPAQUE_LSA_TYPE(id) ((uint8_t)(((uint32_t)(id) >> 24) & 0xffu))
#define LIBOSPF_OPAQUE_LSA_INSTANCE(id) ((uint32_t)(id) & 0x00ffffffu)

typedef struct libospf_opaque_registry {
    void *impl;
} libospf_opaque_registry_t;

typedef libospf_err_t (*libospf_opaque_lsa_cb)(void *ctx,
                                               libospf_lsa_t *lsa);

typedef struct libospf_opaque_callbacks {
    libospf_opaque_lsa_cb originate;
    libospf_opaque_lsa_cb refresh;
    libospf_opaque_lsa_cb flush;
    void *ctx;
} libospf_opaque_callbacks_t;

typedef struct libospf_opaque_registration {
    libospf_lsa_scope_t scope;
    uint8_t opaque_type;
    libospf_opaque_callbacks_t callbacks;
} libospf_opaque_registration_t;

LIBOSPF_API libospf_err_t
libospf_opaque_registry_init(libospf_opaque_registry_t *registry);
LIBOSPF_API void
libospf_opaque_registry_destroy(libospf_opaque_registry_t *registry);
LIBOSPF_API libospf_err_t
libospf_opaque_register(libospf_opaque_registry_t *registry,
                        const libospf_opaque_registration_t *registration);
LIBOSPF_API libospf_err_t
libospf_opaque_unregister(libospf_opaque_registry_t *registry,
                          libospf_lsa_scope_t scope, uint8_t opaque_type);
/*
 * Returns a registry-owned pointer. The pointer is invalid after any
 * subsequent mutating registry operation: init, register, unregister, or
 * destroy. In THREADSAFE=1 builds, the lookup lock is released before this
 * pointer is returned; callers must synchronize the lookup, use, and any
 * concurrent registry mutation that could invalidate it.
 */
LIBOSPF_API const libospf_opaque_registration_t *
libospf_opaque_lookup(const libospf_opaque_registry_t *registry,
                      libospf_lsa_scope_t scope, uint8_t opaque_type);
LIBOSPF_API libospf_err_t
libospf_opaque_originate(const libospf_opaque_registry_t *registry,
                         libospf_lsa_scope_t scope, uint8_t opaque_type,
                         libospf_lsa_t *lsa);
LIBOSPF_API libospf_err_t
libospf_opaque_refresh(const libospf_opaque_registry_t *registry,
                       libospf_lsa_scope_t scope, uint8_t opaque_type,
                       libospf_lsa_t *lsa);
LIBOSPF_API libospf_err_t
libospf_opaque_flush(const libospf_opaque_registry_t *registry,
                     libospf_lsa_scope_t scope, uint8_t opaque_type,
                     libospf_lsa_t *lsa);
LIBOSPF_API libospf_err_t
libospf_opaque_lsa_type_for_scope(libospf_lsa_scope_t scope,
                                  libospf_lsa_type_t *lsa_type);
LIBOSPF_API libospf_err_t
libospf_opaque_scope_for_lsa_type(libospf_lsa_type_t lsa_type,
                                  libospf_lsa_scope_t *scope);

#endif
