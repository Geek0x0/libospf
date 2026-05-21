#include <libospf/alloc.h>
#include <libospf/lsdb.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

#define LIBOSPF_LSDB_MAX_AGE 3600u
#define OSPF_V3_LSA_SCOPE_LINK_BITS 0x0000u
#define OSPF_V3_LSA_SCOPE_AREA_BITS 0x2000u
#define OSPF_V3_LSA_SCOPE_AS_BITS 0x4000u

typedef struct ospf_lsdb_index_entry {
    uint32_t raw_type;
    uint32_t id;
    uint32_t adv_router;
    libospf_lsa_scope_t scope;
    size_t item_index;
    int occupied;
} ospf_lsdb_index_entry_t;

typedef struct ospf_lsdb_impl {
    libospf_lsa_t *items;
    size_t count;
    size_t capacity;
    ospf_lsdb_index_entry_t *index;
    size_t index_capacity;
    size_t index_count;
    ospf_lock_t lock;
} ospf_lsdb_impl_t;

static uint64_t lsdb_hash_key(libospf_lsa_scope_t scope, uint32_t raw_type,
                              uint32_t id, uint32_t adv_router)
{
    uint64_t h = 1469598103934665603ull;

    h = (h ^ (uint32_t)scope) * 1099511628211ull;
    h = (h ^ raw_type) * 1099511628211ull;
    h = (h ^ id) * 1099511628211ull;
    h = (h ^ adv_router) * 1099511628211ull;
    return h;
}

static int lsdb_index_entry_matches(const ospf_lsdb_index_entry_t *entry,
                                    libospf_lsa_scope_t scope,
                                    uint32_t raw_type, uint32_t id,
                                    uint32_t adv_router)
{
    return entry->scope == scope && entry->raw_type == raw_type &&
           entry->id == id && entry->adv_router == adv_router;
}

static uint32_t lsdb_wire_type_key(const libospf_lsa_t *lsa)
{
    uint32_t scope_bits;

    if (lsa->raw_type != 0)
        return lsa->raw_type;

    if (lsa->version != LIBOSPF_VERSION_3)
        return (uint32_t)lsa->type;

    switch (lsa->type) {
    case LIBOSPF_LSA_ROUTER:
    case LIBOSPF_LSA_NETWORK:
    case LIBOSPF_LSA_SUMMARY:
    case LIBOSPF_LSA_ASBR_SUMMARY:
    case LIBOSPF_LSA_AS_EXTERNAL:
    case LIBOSPF_LSA_NSSA:
    case LIBOSPF_LSA_V3_LINK:
    case LIBOSPF_LSA_V3_INTRA_AREA_PREFIX:
        break;
    case LIBOSPF_LSA_UNKNOWN:
    default:
        return 0;
    }

    switch (lsa->scope) {
    case LIBOSPF_LSA_SCOPE_LINK:
        scope_bits = OSPF_V3_LSA_SCOPE_LINK_BITS;
        break;
    case LIBOSPF_LSA_SCOPE_AREA:
        scope_bits = OSPF_V3_LSA_SCOPE_AREA_BITS;
        break;
    case LIBOSPF_LSA_SCOPE_AS:
    default:
        scope_bits = OSPF_V3_LSA_SCOPE_AS_BITS;
        break;
    }

    return scope_bits | (uint32_t)lsa->type;
}

static uint32_t lsdb_wire_type_from_lookup(libospf_lsa_scope_t scope,
                                           libospf_lsa_type_t type)
{
    libospf_lsa_t lsa;

    libospf_lsa_init(&lsa);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = type;
    lsa.scope = scope;
    return lsdb_wire_type_key(&lsa);
}

static int lsdb_lsa_keys_equal(const libospf_lsa_t *a, const libospf_lsa_t *b)
{
    return a->scope == b->scope && lsdb_wire_type_key(a) == lsdb_wire_type_key(b) &&
           a->id == b->id && a->adv_router == b->adv_router;
}

static size_t lsdb_find_index(const ospf_lsdb_impl_t *impl,
                              const libospf_lsa_t *lsa)
{
    size_t i;

    for (i = 0; i < impl->count; i++) {
        if (lsdb_lsa_keys_equal(&impl->items[i], lsa))
            return i;
    }

    return impl->count;
}

static int lsdb_index_lookup_slot(const ospf_lsdb_impl_t *impl,
                                  libospf_lsa_scope_t scope,
                                  uint32_t raw_type, uint32_t id,
                                  uint32_t adv_router, size_t *slot)
{
    size_t mask;
    size_t pos;

    if (impl->index_capacity == 0)
        return 0;

    mask = impl->index_capacity - 1u;
    pos = (size_t)lsdb_hash_key(scope, raw_type, id, adv_router) & mask;
    for (size_t probe = 0; probe < impl->index_capacity; probe++) {
        ospf_lsdb_index_entry_t *entry = &impl->index[pos];

        if (!entry->occupied)
            return 0;
        if (lsdb_index_entry_matches(entry, scope, raw_type, id, adv_router)) {
            *slot = pos;
            return 1;
        }
        pos = (pos + 1u) & mask;
    }

    return 0;
}

static libospf_err_t lsdb_index_insert_entry(ospf_lsdb_impl_t *impl,
                                             size_t item_index)
{
    libospf_lsa_t *lsa = &impl->items[item_index];
    uint32_t raw_type = lsdb_wire_type_key(lsa);
    size_t mask = impl->index_capacity - 1u;
    size_t pos = (size_t)lsdb_hash_key(lsa->scope, raw_type, lsa->id,
                                       lsa->adv_router) & mask;

    for (size_t probe = 0; probe < impl->index_capacity; probe++) {
        ospf_lsdb_index_entry_t *entry = &impl->index[pos];

        if (!entry->occupied) {
            entry->scope = lsa->scope;
            entry->raw_type = raw_type;
            entry->id = lsa->id;
            entry->adv_router = lsa->adv_router;
            entry->item_index = item_index;
            entry->occupied = 1;
            impl->index_count++;
            return LIBOSPF_OK;
        }
        if (lsdb_index_entry_matches(entry, lsa->scope, raw_type, lsa->id,
                                     lsa->adv_router)) {
            entry->item_index = item_index;
            return LIBOSPF_OK;
        }
        pos = (pos + 1u) & mask;
    }

    return LIBOSPF_ERR_NOMEM;
}

static libospf_err_t lsdb_rebuild_index_with_capacity(ospf_lsdb_impl_t *impl,
                                                      size_t capacity)
{
    ospf_lsdb_index_entry_t *old_index = impl->index;
    size_t old_capacity = impl->index_capacity;
    size_t old_count = impl->index_count;
    ospf_lsdb_index_entry_t *index;
    libospf_err_t rc = LIBOSPF_OK;

    index = libospf_calloc(capacity, sizeof(*index));
    if (index == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->index = index;
    impl->index_capacity = capacity;
    impl->index_count = 0;
    for (size_t i = 0; i < impl->count; i++) {
        rc = lsdb_index_insert_entry(impl, i);
        if (rc != LIBOSPF_OK)
            break;
    }

    if (rc != LIBOSPF_OK) {
        libospf_free(index);
        impl->index = old_index;
        impl->index_capacity = old_capacity;
        impl->index_count = old_count;
        return rc;
    }

    libospf_free(old_index);
    return LIBOSPF_OK;
}

static libospf_err_t lsdb_rebuild_index_existing(ospf_lsdb_impl_t *impl)
{
    if (impl->index_capacity == 0u)
        return impl->count == 0u ? LIBOSPF_OK : LIBOSPF_ERR_NOMEM;

    memset(impl->index, 0, impl->index_capacity * sizeof(impl->index[0]));
    impl->index_count = 0;
    for (size_t i = 0; i < impl->count; i++) {
        libospf_err_t rc = lsdb_index_insert_entry(impl, i);

        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

static libospf_err_t lsdb_ensure_index_capacity(ospf_lsdb_impl_t *impl,
                                                size_t next_count)
{
    size_t capacity = impl->index_capacity == 0 ? 8u : impl->index_capacity;

    if (impl->index_capacity == 0)
        return lsdb_rebuild_index_with_capacity(impl, capacity);

    if (capacity > next_count * 2u)
        return LIBOSPF_OK;

    while (capacity <= next_count * 2u) {
        if (capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        capacity *= 2u;
    }

    return lsdb_rebuild_index_with_capacity(impl, capacity);
}

static libospf_err_t lsdb_lsa_clone(libospf_lsa_t *dst,
                                    const libospf_lsa_t *src)
{
    libospf_err_t rc;

    if (dst == NULL || src == NULL || (src->body == NULL && src->body_len != 0))
        return LIBOSPF_ERR_INVALID;

    *dst = *src;
    dst->body = NULL;
    if (src->body_len == 0)
        return LIBOSPF_OK;

    rc = ospf_memdup(&dst->body, &dst->body_len, src->body, src->body_len);
    if (rc != LIBOSPF_OK)
        libospf_lsa_init(dst);

    return rc;
}

static libospf_err_t lsdb_ensure_capacity(ospf_lsdb_impl_t *impl)
{
    libospf_lsa_t *items;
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

static void lsdb_remove_index(ospf_lsdb_impl_t *impl, size_t index)
{
    libospf_lsa_destroy(&impl->items[index]);
    if (index + 1u < impl->count) {
        memmove(&impl->items[index], &impl->items[index + 1u],
                (impl->count - index - 1u) * sizeof(impl->items[0]));
    }
    impl->count--;
}

libospf_err_t libospf_lsdb_init(libospf_lsdb_t *db)
{
    ospf_lsdb_impl_t *impl;

    if (db == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = libospf_calloc(1, sizeof(*impl));
    if (impl == NULL) {
        db->impl = NULL;
        return LIBOSPF_ERR_NOMEM;
    }

    if (ospf_lock_init(&impl->lock) != 0) {
        libospf_free(impl);
        db->impl = NULL;
        return LIBOSPF_ERR;
    }

    db->impl = impl;
    return LIBOSPF_OK;
}

void libospf_lsdb_destroy(libospf_lsdb_t *db)
{
    ospf_lsdb_impl_t *impl;
    size_t i;

    if (db == NULL || db->impl == NULL)
        return;

    impl = db->impl;
    for (i = 0; i < impl->count; i++)
        libospf_lsa_destroy(&impl->items[i]);

    libospf_free(impl->items);
    libospf_free(impl->index);
    ospf_lock_destroy(&impl->lock);
    libospf_free(impl);
    db->impl = NULL;
}

libospf_err_t libospf_lsdb_install(libospf_lsdb_t *db,
                                   const libospf_lsa_t *lsa)
{
    ospf_lsdb_impl_t *impl;
    libospf_lsa_t clone;
    libospf_lsa_freshness_t freshness;
    size_t index;
    libospf_err_t rc;

    if (db == NULL || db->impl == NULL || lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = db->impl;
    libospf_lsa_init(&clone);

    ospf_lock_lock(&impl->lock);
    if (impl->index_capacity != 0u) {
        size_t slot = 0;
        uint32_t raw_type = lsdb_wire_type_key(lsa);

        index = lsdb_index_lookup_slot(impl, lsa->scope, raw_type, lsa->id,
                                       lsa->adv_router, &slot)
                    ? impl->index[slot].item_index
                    : impl->count;
    } else {
        index = lsdb_find_index(impl, lsa);
    }
    if (index < impl->count) {
        libospf_lsa_t *existing = &impl->items[index];

        rc = libospf_lsa_compare_freshness(lsa, existing, &freshness);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            return rc;
        }
        if (freshness != LIBOSPF_LSA_NEWER) {
            ospf_lock_unlock(&impl->lock);
            return LIBOSPF_OK;
        }

        rc = lsdb_lsa_clone(&clone, lsa);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            return rc;
        }

        libospf_lsa_destroy(existing);
        impl->items[index] = clone;
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_OK;
    }

    rc = lsdb_ensure_index_capacity(impl, impl->count + 1u);
    if (rc != LIBOSPF_OK) {
        ospf_lock_unlock(&impl->lock);
        return rc;
    }

    rc = lsdb_ensure_capacity(impl);
    if (rc != LIBOSPF_OK) {
        ospf_lock_unlock(&impl->lock);
        return rc;
    }

    rc = lsdb_lsa_clone(&clone, lsa);
    if (rc != LIBOSPF_OK) {
        ospf_lock_unlock(&impl->lock);
        return rc;
    }

    impl->items[impl->count] = clone;
    rc = lsdb_index_insert_entry(impl, impl->count);
    if (rc != LIBOSPF_OK) {
        libospf_lsa_destroy(&impl->items[impl->count]);
        ospf_lock_unlock(&impl->lock);
        return rc;
    }
    impl->count++;
    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

const libospf_lsa_t *
libospf_lsdb_lookup(const libospf_lsdb_t *db, libospf_lsa_scope_t scope,
                    libospf_lsa_type_t type, uint32_t id,
                    uint32_t adv_router)
{
    uint32_t raw_type;
    const libospf_lsa_t *found;

    if (db == NULL || db->impl == NULL)
        return NULL;

    found = libospf_lsdb_lookup_raw_type(db, scope, (uint32_t)type, id,
                                         adv_router);
    if (found != NULL)
        return found;

    raw_type = lsdb_wire_type_from_lookup(scope, type);
    if (raw_type == (uint32_t)type)
        return NULL;
    return libospf_lsdb_lookup_raw_type(db, scope, raw_type, id, adv_router);
}

const libospf_lsa_t *
libospf_lsdb_lookup_raw_type(const libospf_lsdb_t *db,
                             libospf_lsa_scope_t scope, uint32_t raw_type,
                             uint32_t id, uint32_t adv_router)
{
    ospf_lsdb_impl_t *impl;
    const libospf_lsa_t *found;
    size_t slot = 0;

    if (db == NULL || db->impl == NULL)
        return NULL;

    impl = db->impl;
    found = NULL;
    ospf_lock_lock(&impl->lock);
    if (lsdb_index_lookup_slot(impl, scope, raw_type, id, adv_router, &slot)) {
        size_t item_index = impl->index[slot].item_index;

        if (item_index < impl->count)
            found = &impl->items[item_index];
    }
    ospf_lock_unlock(&impl->lock);

    return found;
}

const libospf_lsa_t *
libospf_lsdb_lookup_scoped(const libospf_lsdb_t *db,
                           const libospf_lsdb_key_t *key)
{
    if (db == NULL || key == NULL)
        return NULL;

    return libospf_lsdb_lookup_raw_type(db, key->scope, key->raw_type,
                                        key->id, key->adv_router);
}

libospf_err_t libospf_lsdb_remove(libospf_lsdb_t *db,
                                  libospf_lsa_scope_t scope,
                                  uint32_t raw_type, uint32_t id,
                                  uint32_t adv_router)
{
    ospf_lsdb_impl_t *impl;
    size_t slot = 0;
    libospf_err_t rc;

    if (db == NULL || db->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = db->impl;
    ospf_lock_lock(&impl->lock);
    if (lsdb_index_lookup_slot(impl, scope, raw_type, id, adv_router, &slot)) {
        size_t item_index = impl->index[slot].item_index;

        if (item_index < impl->count) {
            lsdb_remove_index(impl, item_index);
            rc = lsdb_rebuild_index_existing(impl);
            ospf_lock_unlock(&impl->lock);
            return rc;
        }
    }
    ospf_lock_unlock(&impl->lock);

    return LIBOSPF_ERR_NOT_FOUND;
}

size_t libospf_lsdb_count(const libospf_lsdb_t *db)
{
    ospf_lsdb_impl_t *impl;
    size_t count;

    if (db == NULL || db->impl == NULL)
        return 0;

    impl = db->impl;
    ospf_lock_lock(&impl->lock);
    count = impl->count;
    ospf_lock_unlock(&impl->lock);
    return count;
}

libospf_err_t ospf_lsdb_walk_borrowed(const libospf_lsdb_t *db,
                                      ospf_lsdb_walk_fn fn, void *ctx)
{
    ospf_lsdb_impl_t *impl;
    libospf_err_t rc = LIBOSPF_OK;

    if (db == NULL || db->impl == NULL || fn == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = db->impl;
    ospf_lock_lock(&impl->lock);
    for (size_t i = 0; i < impl->count; i++) {
        rc = fn(&impl->items[i], ctx);
        if (rc != LIBOSPF_OK)
            break;
    }
    ospf_lock_unlock(&impl->lock);
    return rc;
}

libospf_err_t libospf_lsdb_age(libospf_lsdb_t *db, uint16_t seconds)
{
    ospf_lsdb_impl_t *impl;
    size_t i;

    if (db == NULL || db->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = db->impl;
    ospf_lock_lock(&impl->lock);
    for (i = 0; i < impl->count; i++) {
        libospf_lsa_t *lsa = &impl->items[i];

        if ((uint32_t)lsa->age + seconds >= LIBOSPF_LSDB_MAX_AGE)
            lsa->age = LIBOSPF_LSDB_MAX_AGE;
        else
            lsa->age = (uint16_t)(lsa->age + seconds);
    }
    ospf_lock_unlock(&impl->lock);

    return LIBOSPF_OK;
}

libospf_err_t libospf_lsdb_remove_maxage(libospf_lsdb_t *db)
{
    ospf_lsdb_impl_t *impl;
    size_t i = 0;
    libospf_err_t rc;

    if (db == NULL || db->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = db->impl;
    ospf_lock_lock(&impl->lock);
    while (i < impl->count) {
        if (impl->items[i].age == LIBOSPF_LSDB_MAX_AGE) {
            lsdb_remove_index(impl, i);
            continue;
        }
        i++;
    }
    rc = lsdb_rebuild_index_existing(impl);
    ospf_lock_unlock(&impl->lock);

    return rc;
}

static void lsdb_snapshot_free_items(const libospf_lsa_t **items, size_t count)
{
    size_t i;

    if (items == NULL)
        return;

    for (i = 0; i < count; i++) {
        libospf_lsa_t *lsa = (libospf_lsa_t *)items[i];

        if (lsa != NULL) {
            libospf_lsa_destroy(lsa);
            libospf_free(lsa);
        }
    }
    libospf_free(items);
}

static int lsdb_filter_matches(const libospf_lsdb_filter_t *filter,
                               const libospf_lsa_t *lsa)
{
    uint32_t raw_type;

    if (filter == NULL)
        return 1;
    if (lsa == NULL)
        return 0;

    raw_type = lsdb_wire_type_key(lsa);
    if (filter->match_version && lsa->version != filter->version)
        return 0;
    if (filter->match_scope && lsa->scope != filter->scope)
        return 0;
    if (filter->match_raw_type && raw_type != filter->raw_type)
        return 0;

    return 1;
}

libospf_err_t libospf_lsdb_snapshot(const libospf_lsdb_t *db,
                                    libospf_lsdb_snapshot_t *snapshot)
{
    ospf_lsdb_impl_t *impl;
    const libospf_lsa_t **items;
    size_t i;
    libospf_err_t rc;

    if (db == NULL || db->impl == NULL || snapshot == NULL)
        return LIBOSPF_ERR_INVALID;

    snapshot->items = NULL;
    snapshot->count = 0;
    impl = db->impl;

    ospf_lock_lock(&impl->lock);
    if (impl->count == 0) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_OK;
    }

    items = libospf_calloc(impl->count, sizeof(*items));
    if (items == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOMEM;
    }

    for (i = 0; i < impl->count; i++) {
        libospf_lsa_t *clone = libospf_malloc(sizeof(*clone));

        if (clone == NULL) {
            lsdb_snapshot_free_items(items, i);
            ospf_lock_unlock(&impl->lock);
            return LIBOSPF_ERR_NOMEM;
        }

        libospf_lsa_init(clone);
        rc = lsdb_lsa_clone(clone, &impl->items[i]);
        if (rc != LIBOSPF_OK) {
            libospf_free(clone);
            lsdb_snapshot_free_items(items, i);
            ospf_lock_unlock(&impl->lock);
            return rc;
        }
        items[i] = clone;
    }

    snapshot->items = items;
    snapshot->count = impl->count;
    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

libospf_err_t
libospf_lsdb_snapshot_filtered(const libospf_lsdb_t *db,
                               const libospf_lsdb_filter_t *filter,
                               libospf_lsdb_snapshot_t *snapshot)
{
    ospf_lsdb_impl_t *impl;
    const libospf_lsa_t **items;
    size_t i;
    size_t count;
    libospf_err_t rc;

    if (db == NULL || db->impl == NULL || snapshot == NULL)
        return LIBOSPF_ERR_INVALID;

    snapshot->items = NULL;
    snapshot->count = 0;
    impl = db->impl;

    ospf_lock_lock(&impl->lock);
    if (impl->count == 0) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_OK;
    }

    items = libospf_calloc(impl->count, sizeof(*items));
    if (items == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOMEM;
    }

    count = 0;
    for (i = 0; i < impl->count; i++) {
        libospf_lsa_t *clone;

        if (!lsdb_filter_matches(filter, &impl->items[i]))
            continue;

        clone = libospf_malloc(sizeof(*clone));
        if (clone == NULL) {
            lsdb_snapshot_free_items(items, count);
            ospf_lock_unlock(&impl->lock);
            return LIBOSPF_ERR_NOMEM;
        }

        libospf_lsa_init(clone);
        rc = lsdb_lsa_clone(clone, &impl->items[i]);
        if (rc != LIBOSPF_OK) {
            libospf_free(clone);
            lsdb_snapshot_free_items(items, count);
            ospf_lock_unlock(&impl->lock);
            return rc;
        }
        items[count] = clone;
        count++;
    }

    if (count == 0) {
        libospf_free(items);
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_OK;
    }

    snapshot->items = items;
    snapshot->count = count;
    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

void libospf_lsdb_snapshot_destroy(libospf_lsdb_snapshot_t *snapshot)
{
    if (snapshot == NULL)
        return;

    lsdb_snapshot_free_items(snapshot->items, snapshot->count);
    snapshot->items = NULL;
    snapshot->count = 0;
}

#ifdef LIBOSPF_ENABLE_TEST_API
/* GCOVR_EXCL_START */
unsigned int ospf_lsdb_test_static_branch_coverage(void)
{
    unsigned int hits = 0;
    ospf_lsdb_impl_t impl;
    ospf_lsdb_index_entry_t entries[2];
    libospf_lsa_t lsa;
    libospf_lsa_t other;
    libospf_lsdb_filter_t filter;

    memset(&impl, 0, sizeof(impl));
    memset(entries, 0, sizeof(entries));
    libospf_lsa_init(&lsa);
    libospf_lsa_init(&other);

    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    lsa.id = 1u;
    lsa.adv_router = 2u;
    hits += (lsdb_wire_type_key(&lsa) == 0x0001u);
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    hits += (lsdb_wire_type_key(&lsa) == 0x2001u);
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    hits += (lsdb_wire_type_key(&lsa) == 0x4001u);
    lsa.raw_type = 0xa001u;
    hits += (lsdb_wire_type_key(&lsa) == 0xa001u);
    lsa.raw_type = 0u;
    lsa.type = LIBOSPF_LSA_UNKNOWN;
    hits += (lsdb_wire_type_key(&lsa) == 0u);
    lsa.version = LIBOSPF_VERSION_2;
    lsa.type = LIBOSPF_LSA_NETWORK;
    hits += (lsdb_wire_type_key(&lsa) == LIBOSPF_LSA_NETWORK);

    other = lsa;
    hits += lsdb_lsa_keys_equal(&lsa, &other);
    other.id = 9u;
    hits += !lsdb_lsa_keys_equal(&lsa, &other);

    impl.items = &lsa;
    impl.count = 1u;
    hits += (lsdb_find_index(&impl, &other) == impl.count);
    other = lsa;
    hits += (lsdb_find_index(&impl, &other) == 0u);

    hits += !lsdb_index_lookup_slot(&impl, lsa.scope, (uint32_t)lsa.type,
                                    lsa.id, lsa.adv_router, &(size_t){0});

    impl.index = entries;
    impl.index_capacity = 2u;
    entries[0].occupied = 1;
    entries[0].scope = lsa.scope;
    entries[0].raw_type = (uint32_t)lsa.type;
    entries[0].id = lsa.id;
    entries[0].adv_router = lsa.adv_router;
    entries[0].item_index = 0u;
    entries[1].occupied = 1;
    entries[1].scope = LIBOSPF_LSA_SCOPE_AS;
    hits += lsdb_index_lookup_slot(&impl, lsa.scope, (uint32_t)lsa.type,
                                   lsa.id, lsa.adv_router, &(size_t){0});
    hits += !lsdb_index_lookup_slot(&impl, LIBOSPF_LSA_SCOPE_LINK,
                                    (uint32_t)lsa.type, lsa.id,
                                    lsa.adv_router, &(size_t){0});
    hits += (lsdb_index_insert_entry(&impl, 0u) == LIBOSPF_OK);
    hits += (lsdb_index_insert_entry(&impl, 0u) == LIBOSPF_ERR_NOMEM);

    impl.index_capacity = 0u;
    impl.count = 1u;
    hits += (lsdb_rebuild_index_existing(&impl) == LIBOSPF_ERR_NOMEM);
    impl.count = 0u;
    hits += (lsdb_rebuild_index_existing(&impl) == LIBOSPF_OK);

    hits += (lsdb_lsa_clone(NULL, &lsa) == LIBOSPF_ERR_INVALID);
    hits += (lsdb_lsa_clone(&other, NULL) == LIBOSPF_ERR_INVALID);
    lsa.body = NULL;
    lsa.body_len = 1u;
    hits += (lsdb_lsa_clone(&other, &lsa) == LIBOSPF_ERR_INVALID);
    lsa.body_len = 0u;
    hits += (lsdb_lsa_clone(&other, &lsa) == LIBOSPF_OK);

    impl.count = 0u;
    impl.capacity = 1u;
    hits += (lsdb_ensure_capacity(&impl) == LIBOSPF_OK);
    impl.capacity = SIZE_MAX;
    impl.count = SIZE_MAX;
    hits += (lsdb_ensure_capacity(&impl) == LIBOSPF_ERR_NOMEM);
    impl.index_capacity = SIZE_MAX / 2u + 1u;
    hits += (lsdb_ensure_index_capacity(&impl, SIZE_MAX) == LIBOSPF_ERR_NOMEM);

    memset(&filter, 0, sizeof(filter));
    lsa.version = LIBOSPF_VERSION_3;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.type = LIBOSPF_LSA_ROUTER;
    hits += lsdb_filter_matches(NULL, &lsa);
    hits += !lsdb_filter_matches(&filter, NULL);
    filter.match_version = 1;
    filter.version = LIBOSPF_VERSION_2;
    hits += !lsdb_filter_matches(&filter, &lsa);
    filter.version = LIBOSPF_VERSION_3;
    filter.match_scope = 1;
    filter.scope = LIBOSPF_LSA_SCOPE_LINK;
    hits += !lsdb_filter_matches(&filter, &lsa);
    filter.scope = LIBOSPF_LSA_SCOPE_AREA;
    filter.match_raw_type = 1;
    filter.raw_type = 0x4001u;
    hits += !lsdb_filter_matches(&filter, &lsa);
    filter.raw_type = 0x2001u;
    hits += lsdb_filter_matches(&filter, &lsa);

    lsdb_snapshot_free_items(NULL, 0u);

    return hits;
}
/* GCOVR_EXCL_STOP */
#endif
