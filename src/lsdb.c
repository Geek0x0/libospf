#include <libospf/alloc.h>
#include <libospf/lsdb.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

#define LIBOSPF_LSDB_MAX_AGE 3600u
#define LIBOSPF_LSDB_MAX_AGE_DIFF 900u

typedef struct ospf_lsdb_impl {
    libospf_lsa_t *items;
    size_t count;
    size_t capacity;
    ospf_lock_t lock;
} ospf_lsdb_impl_t;

static int lsdb_key_matches(const libospf_lsa_t *lsa,
                            libospf_lsa_scope_t scope,
                            libospf_lsa_type_t type, uint32_t id,
                            uint32_t adv_router)
{
    return lsa->scope == scope && lsa->type == type && lsa->id == id &&
           lsa->adv_router == adv_router;
}

static uint32_t lsdb_wire_type_key(const libospf_lsa_t *lsa)
{
    return lsa->raw_type != 0 ? lsa->raw_type : (uint32_t)lsa->type;
}

static int lsdb_raw_key_matches(const libospf_lsa_t *lsa,
                                libospf_lsa_scope_t scope, uint32_t raw_type,
                                uint32_t id, uint32_t adv_router)
{
    return lsa->scope == scope && lsdb_wire_type_key(lsa) == raw_type &&
           lsa->id == id && lsa->adv_router == adv_router;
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

static int lsa_newer_than_existing(const libospf_lsa_t *lsa,
                                   const libospf_lsa_t *existing)
{
    uint16_t age_diff;
    int64_t lsa_sequence;
    int64_t existing_sequence;

    if (existing == NULL)
        return 1;
    if (lsa->sequence != existing->sequence) {
        lsa_sequence = (lsa->sequence & 0x80000000u) != 0
                           ? (int64_t)lsa->sequence - 0x100000000LL
                           : (int64_t)lsa->sequence;
        existing_sequence = (existing->sequence & 0x80000000u) != 0
                                ? (int64_t)existing->sequence - 0x100000000LL
                                : (int64_t)existing->sequence;
        return lsa_sequence > existing_sequence;
    }
    if (lsa->checksum != existing->checksum)
        return lsa->checksum > existing->checksum;
    if (lsa->age == LIBOSPF_LSDB_MAX_AGE &&
        existing->age != LIBOSPF_LSDB_MAX_AGE)
        return 1;
    if (existing->age == LIBOSPF_LSDB_MAX_AGE &&
        lsa->age != LIBOSPF_LSDB_MAX_AGE)
        return 0;

    age_diff = lsa->age > existing->age ? (uint16_t)(lsa->age - existing->age)
                                        : (uint16_t)(existing->age - lsa->age);
    if (age_diff > LIBOSPF_LSDB_MAX_AGE_DIFF)
        return lsa->age < existing->age;

    return 0;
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
    ospf_lock_destroy(&impl->lock);
    libospf_free(impl);
    db->impl = NULL;
}

libospf_err_t libospf_lsdb_install(libospf_lsdb_t *db,
                                   const libospf_lsa_t *lsa)
{
    ospf_lsdb_impl_t *impl;
    libospf_lsa_t clone;
    size_t index;
    libospf_err_t rc;

    if (db == NULL || db->impl == NULL || lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = db->impl;
    libospf_lsa_init(&clone);

    ospf_lock_lock(&impl->lock);
    index = lsdb_find_index(impl, lsa);
    if (index < impl->count) {
        libospf_lsa_t *existing = &impl->items[index];

        if (!lsa_newer_than_existing(lsa, existing)) {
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
    impl->count++;
    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

const libospf_lsa_t *
libospf_lsdb_lookup(const libospf_lsdb_t *db, libospf_lsa_scope_t scope,
                    libospf_lsa_type_t type, uint32_t id,
                    uint32_t adv_router)
{
    ospf_lsdb_impl_t *impl;
    const libospf_lsa_t *found;
    size_t i;

    if (db == NULL || db->impl == NULL)
        return NULL;

    impl = db->impl;
    found = NULL;
    ospf_lock_lock(&impl->lock);
    for (i = 0; i < impl->count; i++) {
        if (lsdb_key_matches(&impl->items[i], scope, type, id, adv_router)) {
            found = &impl->items[i];
            break;
        }
    }
    ospf_lock_unlock(&impl->lock);

    return found;
}

const libospf_lsa_t *
libospf_lsdb_lookup_raw_type(const libospf_lsdb_t *db,
                             libospf_lsa_scope_t scope, uint32_t raw_type,
                             uint32_t id, uint32_t adv_router)
{
    ospf_lsdb_impl_t *impl;
    const libospf_lsa_t *found;
    size_t i;

    if (db == NULL || db->impl == NULL)
        return NULL;

    impl = db->impl;
    found = NULL;
    ospf_lock_lock(&impl->lock);
    for (i = 0; i < impl->count; i++) {
        if (lsdb_raw_key_matches(&impl->items[i], scope, raw_type, id,
                                 adv_router)) {
            found = &impl->items[i];
            break;
        }
    }
    ospf_lock_unlock(&impl->lock);

    return found;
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

libospf_err_t libospf_lsdb_age(libospf_lsdb_t *db, uint16_t seconds)
{
    ospf_lsdb_impl_t *impl;
    size_t i;

    if (db == NULL || db->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = db->impl;
    ospf_lock_lock(&impl->lock);
    i = 0;
    while (i < impl->count) {
        libospf_lsa_t *lsa = &impl->items[i];

        if (lsa->age >= LIBOSPF_LSDB_MAX_AGE) {
            lsdb_remove_index(impl, i);
            continue;
        }

        if ((uint32_t)lsa->age + seconds >= LIBOSPF_LSDB_MAX_AGE)
            lsa->age = LIBOSPF_LSDB_MAX_AGE;
        else
            lsa->age = (uint16_t)(lsa->age + seconds);
        i++;
    }
    ospf_lock_unlock(&impl->lock);

    return LIBOSPF_OK;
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

void libospf_lsdb_snapshot_destroy(libospf_lsdb_snapshot_t *snapshot)
{
    if (snapshot == NULL)
        return;

    lsdb_snapshot_free_items(snapshot->items, snapshot->count);
    snapshot->items = NULL;
    snapshot->count = 0;
}
