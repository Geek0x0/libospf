#ifndef LIBOSPF_LSDB_H
#define LIBOSPF_LSDB_H

#include <libospf/lsa.h>

typedef struct libospf_lsdb {
    void *impl;
} libospf_lsdb_t;

typedef struct libospf_lsdb_snapshot {
    const libospf_lsa_t **items;
    size_t count;
} libospf_lsdb_snapshot_t;

typedef struct libospf_lsdb_key {
    libospf_version_t version;
    libospf_lsa_scope_t scope;
    uint32_t area_id;
    libospf_if_id_t if_id;
    uint32_t raw_type;
    uint32_t id;
    uint32_t adv_router;
} libospf_lsdb_key_t;

typedef struct libospf_lsdb_filter {
    int match_version;
    libospf_version_t version;
    int match_scope;
    libospf_lsa_scope_t scope;
    int match_area_id;
    uint32_t area_id;
    int match_if_id;
    libospf_if_id_t if_id;
    int match_raw_type;
    uint32_t raw_type;
} libospf_lsdb_filter_t;

LIBOSPF_API libospf_err_t libospf_lsdb_init(libospf_lsdb_t *db);
LIBOSPF_API void libospf_lsdb_destroy(libospf_lsdb_t *db);
LIBOSPF_API libospf_err_t libospf_lsdb_install(libospf_lsdb_t *db,
                                               const libospf_lsa_t *lsa);
/* Returns a DB-owned pointer invalidated by subsequent mutating operations or
 * by libospf_lsdb_destroy().
 */
LIBOSPF_API const libospf_lsa_t *
libospf_lsdb_lookup(const libospf_lsdb_t *db, libospf_lsa_scope_t scope,
                    libospf_lsa_type_t type, uint32_t id,
                    uint32_t adv_router);
LIBOSPF_API const libospf_lsa_t *
libospf_lsdb_lookup_raw_type(const libospf_lsdb_t *db,
                             libospf_lsa_scope_t scope, uint32_t raw_type,
                             uint32_t id, uint32_t adv_router);
LIBOSPF_API const libospf_lsa_t *
libospf_lsdb_lookup_scoped(const libospf_lsdb_t *db,
                           const libospf_lsdb_key_t *key);
/* raw_type is the protocol wire LS type. For OSPFv3, include the scope bits
 * such as area-scope Router-LSA type 0x2001.
 */
LIBOSPF_API libospf_err_t
libospf_lsdb_remove(libospf_lsdb_t *db, libospf_lsa_scope_t scope,
                    uint32_t raw_type, uint32_t id, uint32_t adv_router);
LIBOSPF_API size_t libospf_lsdb_count(const libospf_lsdb_t *db);
LIBOSPF_API libospf_err_t libospf_lsdb_age(libospf_lsdb_t *db,
                                           uint16_t seconds);
LIBOSPF_API libospf_err_t libospf_lsdb_remove_maxage(libospf_lsdb_t *db);
LIBOSPF_API libospf_err_t
libospf_lsdb_snapshot(const libospf_lsdb_t *db,
                      libospf_lsdb_snapshot_t *snapshot);
LIBOSPF_API libospf_err_t
libospf_lsdb_snapshot_filtered(const libospf_lsdb_t *db,
                               const libospf_lsdb_filter_t *filter,
                               libospf_lsdb_snapshot_t *snapshot);
/* Destroys snapshot container storage. Snapshot items are borrowed DB-owned
 * LSA pointers and must not be freed by callers.
 */
LIBOSPF_API void
libospf_lsdb_snapshot_destroy(libospf_lsdb_snapshot_t *snapshot);

#endif
