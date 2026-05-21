#include <libospf/alloc.h>
#include <libospf/lsa.h>
#include <libospf/lsdb.h>

#include "fixtures/alloc_tracker.h"
#include "test_main.h"

#include "internal.h"

#include <string.h>

static void make_lsa(libospf_lsa_t *lsa, uint32_t id, uint32_t adv_router,
                     uint32_t sequence, uint16_t checksum,
                     const uint8_t *body, size_t body_len)
{
    libospf_lsa_init(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 1;
    lsa->options = 0x02;
    lsa->id = id;
    lsa->adv_router = adv_router;
    lsa->sequence = sequence;
    lsa->checksum = checksum;
    lsa->length = (uint16_t)(20u + body_len);
    lsa->body = (uint8_t *)body;
    lsa->body_len = body_len;
}

static void test_install_lookup_and_count(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;
    const libospf_lsa_t *found;
    const uint8_t body[] = {0x01, 0x02, 0x03, 0x04};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 1, 2, 0x80000001u, 0x1111, body, sizeof(body));

    TEST_ASSERT_EQ_SIZE(0, libospf_lsdb_count(&db));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));
    TEST_ASSERT_EQ_SIZE(1, libospf_lsdb_count(&db));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(0x80000001u, found->sequence);
    TEST_ASSERT_EQ_SIZE(sizeof(body), found->body_len);
    TEST_ASSERT_MEM_EQ(body, found->body, sizeof(body));

    libospf_lsdb_destroy(&db);
}

static void test_lookup_missing_returns_null(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;
    const uint8_t body[] = {0x01};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 1, 2, 0x80000001u, 0x1111, body, sizeof(body));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));

    TEST_ASSERT(libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 9, 2) == NULL);
    TEST_ASSERT(libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AS,
                                    LIBOSPF_LSA_ROUTER, 1, 2) == NULL);
    TEST_ASSERT(libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_NETWORK, 1, 2) == NULL);
    TEST_ASSERT(libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 1, 9) == NULL);

    libospf_lsdb_destroy(&db);
}

static void test_lookup_uses_v3_scoped_raw_type(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;
    const uint8_t body[] = {0x01, 0x02, 0x03, 0x04};
    const libospf_lsa_t *found;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 0x01020304u, 0x05060708u, 0x80000001u, 0x1111,
             body, sizeof(body));
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.raw_type = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));
    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, lsa.id, lsa.adv_router);

    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(lsa.id, found->id);

    libospf_lsdb_destroy(&db);
}

static void test_install_replaces_newer_sequence(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t old_lsa;
    libospf_lsa_t new_lsa;
    const libospf_lsa_t *found;
    const uint8_t old_body[] = {0x01};
    const uint8_t new_body[] = {0x02, 0x03};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&old_lsa, 1, 2, 0x80000001u, 0x1111, old_body,
             sizeof(old_body));
    make_lsa(&new_lsa, 1, 2, 0x80000002u, 0x2222, new_body,
             sizeof(new_body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &old_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &new_lsa));
    TEST_ASSERT_EQ_SIZE(1, libospf_lsdb_count(&db));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(0x80000002u, found->sequence);
    TEST_ASSERT_EQ_INT(0x2222, found->checksum);
    TEST_ASSERT_EQ_SIZE(sizeof(new_body), found->body_len);
    TEST_ASSERT_MEM_EQ(new_body, found->body, sizeof(new_body));

    libospf_lsdb_destroy(&db);
}

static void test_same_sequence_and_checksum_is_ignored(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t first;
    libospf_lsa_t duplicate;
    const libospf_lsa_t *found;
    const uint8_t first_body[] = {0xaa};
    const uint8_t duplicate_body[] = {0xbb, 0xcc};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&first, 1, 2, 0x80000001u, 0x1111, first_body,
             sizeof(first_body));
    make_lsa(&duplicate, 1, 2, 0x80000001u, 0x1111, duplicate_body,
             sizeof(duplicate_body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &duplicate));
    TEST_ASSERT_EQ_SIZE(1, libospf_lsdb_count(&db));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_SIZE(sizeof(first_body), found->body_len);
    TEST_ASSERT_MEM_EQ(first_body, found->body, sizeof(first_body));

    libospf_lsdb_destroy(&db);
}

static void test_same_sequence_higher_checksum_replaces(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t first;
    libospf_lsa_t replacement;
    const libospf_lsa_t *found;
    const uint8_t first_body[] = {0xaa};
    const uint8_t replacement_body[] = {0xbb, 0xcc};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&first, 1, 2, 0x80000001u, 0x1111, first_body,
             sizeof(first_body));
    make_lsa(&replacement, 1, 2, 0x80000001u, 0x2222, replacement_body,
             sizeof(replacement_body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &replacement));
    TEST_ASSERT_EQ_SIZE(1, libospf_lsdb_count(&db));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(0x80000001u, found->sequence);
    TEST_ASSERT_EQ_INT(0x2222, found->checksum);
    TEST_ASSERT_EQ_SIZE(sizeof(replacement_body), found->body_len);
    TEST_ASSERT_MEM_EQ(replacement_body, found->body,
                       sizeof(replacement_body));

    libospf_lsdb_destroy(&db);
}

static void test_same_sequence_lower_checksum_is_ignored(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t first;
    libospf_lsa_t lower_checksum;
    const libospf_lsa_t *found;
    const uint8_t first_body[] = {0xaa, 0xbb};
    const uint8_t lower_body[] = {0xcc};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&first, 1, 2, 0x80000001u, 0x2222, first_body,
             sizeof(first_body));
    make_lsa(&lower_checksum, 1, 2, 0x80000001u, 0x1111, lower_body,
             sizeof(lower_body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lower_checksum));
    TEST_ASSERT_EQ_SIZE(1, libospf_lsdb_count(&db));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(0x80000001u, found->sequence);
    TEST_ASSERT_EQ_INT(0x2222, found->checksum);
    TEST_ASSERT_EQ_SIZE(sizeof(first_body), found->body_len);
    TEST_ASSERT_MEM_EQ(first_body, found->body, sizeof(first_body));

    libospf_lsdb_destroy(&db);
}

static void test_older_sequence_is_ignored(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t newer;
    libospf_lsa_t older;
    const libospf_lsa_t *found;
    const uint8_t newer_body[] = {0x02};
    const uint8_t older_body[] = {0x01};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&newer, 1, 2, 0x80000002u, 0x2222, newer_body,
             sizeof(newer_body));
    make_lsa(&older, 1, 2, 0x80000001u, 0x1111, older_body,
             sizeof(older_body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &newer));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &older));
    TEST_ASSERT_EQ_SIZE(1, libospf_lsdb_count(&db));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(0x80000002u, found->sequence);
    TEST_ASSERT_EQ_INT(0x2222, found->checksum);
    TEST_ASSERT_MEM_EQ(newer_body, found->body, sizeof(newer_body));

    libospf_lsdb_destroy(&db);
}

static void test_same_instance_max_age_lsa_replaces_non_max_age(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t active;
    libospf_lsa_t flush;
    const libospf_lsa_t *found;
    const uint8_t active_body[] = {0x01};
    const uint8_t flush_body[] = {0xff};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&active, 1, 2, 0x80000001u, 0x1111, active_body,
             sizeof(active_body));
    make_lsa(&flush, 1, 2, 0x80000001u, 0x1111, flush_body,
             sizeof(flush_body));
    flush.age = 3600;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &active));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &flush));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(3600, found->age);
    TEST_ASSERT_MEM_EQ(flush_body, found->body, sizeof(flush_body));

    libospf_lsdb_destroy(&db);
}

static void test_same_instance_younger_lsa_replaces_when_age_diff_is_large(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t old_age;
    libospf_lsa_t young;
    const libospf_lsa_t *found;
    const uint8_t old_body[] = {0xaa};
    const uint8_t young_body[] = {0xbb};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&old_age, 1, 2, 0x80000001u, 0x1111, old_body,
             sizeof(old_body));
    make_lsa(&young, 1, 2, 0x80000001u, 0x1111, young_body,
             sizeof(young_body));
    old_age.age = 1000;
    young.age = 1;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &old_age));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &young));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(1, found->age);
    TEST_ASSERT_MEM_EQ(young_body, found->body, sizeof(young_body));

    libospf_lsdb_destroy(&db);
}

static void test_raw_lsa_type_distinguishes_unknown_lsdb_keys(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t first;
    libospf_lsa_t second;
    libospf_lsdb_snapshot_t snapshot;
    const libospf_lsa_t *found;
    const uint8_t first_body[] = {0x01};
    const uint8_t second_body[] = {0x02};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    memset(&snapshot, 0, sizeof(snapshot));

    make_lsa(&first, 1, 2, 0x80000001u, 0x1111, first_body,
             sizeof(first_body));
    first.version = LIBOSPF_VERSION_3;
    first.type = LIBOSPF_LSA_UNKNOWN;
    first.raw_type = 0xa001u;

    make_lsa(&second, 1, 2, 0x80000001u, 0x2222, second_body,
             sizeof(second_body));
    second.version = LIBOSPF_VERSION_3;
    second.type = LIBOSPF_LSA_UNKNOWN;
    second.raw_type = 0xa002u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &second));
    TEST_ASSERT_EQ_SIZE(2, libospf_lsdb_count(&db));
    found = libospf_lsdb_lookup_raw_type(&db, LIBOSPF_LSA_SCOPE_AREA,
                                         0xa001u, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(0x1111, found->checksum);
    found = libospf_lsdb_lookup_raw_type(&db, LIBOSPF_LSA_SCOPE_AREA,
                                         0xa002u, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(0x2222, found->checksum);
    TEST_ASSERT(libospf_lsdb_lookup_raw_type(&db, LIBOSPF_LSA_SCOPE_AREA,
                                             0xa003u, 1, 2) == NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_snapshot(&db, &snapshot));
    TEST_ASSERT_EQ_SIZE(2, snapshot.count);
    TEST_ASSERT(snapshot.items[0]->raw_type != snapshot.items[1]->raw_type);
    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_lsdb_destroy(&db);
}

static void test_remove_existing_lsa_by_raw_key(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;
    const uint8_t body[] = {0x01};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 1, 2, 0x80000001u, 0x1111, body, sizeof(body));
    lsa.version = LIBOSPF_VERSION_3;
    lsa.type = LIBOSPF_LSA_UNKNOWN;
    lsa.raw_type = 0xa001u;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));
    TEST_ASSERT_EQ_SIZE(1, libospf_lsdb_count(&db));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_remove(&db, LIBOSPF_LSA_SCOPE_AREA,
                                           0xa001u, 1, 2));
    TEST_ASSERT_EQ_SIZE(0, libospf_lsdb_count(&db));
    TEST_ASSERT(libospf_lsdb_lookup_raw_type(&db, LIBOSPF_LSA_SCOPE_AREA,
                                             0xa001u, 1, 2) == NULL);

    libospf_lsdb_destroy(&db);
}

static void test_remove_constructed_ospfv3_lsa_by_derived_raw_key(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 1, 2, 0x80000001u, 0x1111, NULL, 0);
    lsa.version = LIBOSPF_VERSION_3;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.type = LIBOSPF_LSA_ROUTER;
    lsa.raw_type = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));
    TEST_ASSERT_EQ_SIZE(1, libospf_lsdb_count(&db));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_remove(&db, LIBOSPF_LSA_SCOPE_AREA,
                                           0x2001u, 1, 2));
    TEST_ASSERT_EQ_SIZE(0, libospf_lsdb_count(&db));
    TEST_ASSERT(libospf_lsdb_lookup_raw_type(&db, LIBOSPF_LSA_SCOPE_AREA,
                                             0x2001u, 1, 2) == NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_lsdb_remove(&db, LIBOSPF_LSA_SCOPE_AREA,
                                           0x2001u, 1, 2));

    libospf_lsdb_destroy(&db);
}

static void test_remove_missing_lsa_returns_not_found(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 1, 2, 0x80000001u, 0x1111, NULL, 0);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOT_FOUND,
                       libospf_lsdb_remove(&db, LIBOSPF_LSA_SCOPE_AREA,
                                           LIBOSPF_LSA_ROUTER, 9, 2));
    TEST_ASSERT_EQ_SIZE(1, libospf_lsdb_count(&db));

    libospf_lsdb_destroy(&db);
}

static void test_install_deep_copies_body(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;
    const libospf_lsa_t *found;
    uint8_t body[] = {0x01, 0x02, 0x03};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 1, 2, 0x80000001u, 0x1111, body, sizeof(body));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));

    body[0] = 0xff;
    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT(found->body != body);
    TEST_ASSERT_EQ_INT(0x01, found->body[0]);

    libospf_lsdb_destroy(&db);
}

static void test_snapshot_copies_lsas_and_destroy_resets_it(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t first;
    libospf_lsa_t second;
    libospf_lsa_t replacement;
    libospf_lsdb_snapshot_t snapshot;
    const libospf_lsa_t *found;
    const uint8_t first_body[] = {0x01};
    const uint8_t second_body[] = {0x02};
    const uint8_t replacement_body[] = {0x03, 0x04};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    memset(&snapshot, 0xff, sizeof(snapshot));
    make_lsa(&first, 1, 2, 0x80000001u, 0x1111, first_body,
             sizeof(first_body));
    make_lsa(&second, 3, 4, 0x80000002u, 0x2222, second_body,
             sizeof(second_body));
    make_lsa(&replacement, 1, 2, 0x80000003u, 0x3333, replacement_body,
             sizeof(replacement_body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &second));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_snapshot(&db, &snapshot));

    TEST_ASSERT_EQ_SIZE(2, snapshot.count);
    TEST_ASSERT(snapshot.items != NULL);
    TEST_ASSERT(snapshot.items[0] !=
                libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 1, 2));
    TEST_ASSERT(snapshot.items[1] !=
                libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 3, 4));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &replacement));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(0x80000003u, found->sequence);
    TEST_ASSERT_EQ_INT(0x3333, found->checksum);
    TEST_ASSERT_MEM_EQ(replacement_body, found->body, sizeof(replacement_body));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_remove(&db, LIBOSPF_LSA_SCOPE_AREA,
                                           LIBOSPF_LSA_ROUTER, 1, 2));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_remove(&db, LIBOSPF_LSA_SCOPE_AREA,
                                           LIBOSPF_LSA_ROUTER, 3, 4));
    TEST_ASSERT_EQ_SIZE(0, libospf_lsdb_count(&db));
    TEST_ASSERT(libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 1, 2) == NULL);

    TEST_ASSERT_EQ_INT(0x80000001u, snapshot.items[0]->sequence);
    TEST_ASSERT_EQ_INT(0x1111, snapshot.items[0]->checksum);
    TEST_ASSERT_EQ_SIZE(sizeof(first_body), snapshot.items[0]->body_len);
    TEST_ASSERT_MEM_EQ(first_body, snapshot.items[0]->body,
                       sizeof(first_body));

    libospf_lsdb_snapshot_destroy(&snapshot);
    TEST_ASSERT(snapshot.items == NULL);
    TEST_ASSERT_EQ_SIZE(0, snapshot.count);
    TEST_ASSERT_EQ_SIZE(0, libospf_lsdb_count(&db));

    libospf_lsdb_destroy(&db);
}

static void test_empty_snapshot_resets_output(void)
{
    libospf_lsdb_t db;
    libospf_lsdb_snapshot_t snapshot;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    memset(&snapshot, 0xff, sizeof(snapshot));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_snapshot(&db, &snapshot));
    TEST_ASSERT(snapshot.items == NULL);
    TEST_ASSERT_EQ_SIZE(0, snapshot.count);

    libospf_lsdb_destroy(&db);
}

static void test_filtered_snapshot_returns_only_matching_scope(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t area_lsa;
    libospf_lsa_t as_lsa;
    libospf_lsdb_filter_t filter;
    libospf_lsdb_snapshot_t snapshot;
    const uint8_t body[] = {0x01};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&area_lsa, 0x01010101u, 0x02020202u, 0x80000001u,
             0x1111, body, sizeof(body));
    make_lsa(&as_lsa, 0x03030303u, 0x04040404u, 0x80000001u,
             0x2222, body, sizeof(body));
    as_lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    as_lsa.type = LIBOSPF_LSA_AS_EXTERNAL;
    as_lsa.raw_type = LIBOSPF_LSA_AS_EXTERNAL;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &area_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &as_lsa));

    memset(&filter, 0, sizeof(filter));
    filter.match_scope = 1;
    filter.scope = LIBOSPF_LSA_SCOPE_AS;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_snapshot_filtered(&db, &filter,
                                                      &snapshot));
    TEST_ASSERT_EQ_SIZE(1, snapshot.count);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, snapshot.items[0]->scope);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL, snapshot.items[0]->type);

    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_lsdb_destroy(&db);
}

static void test_filtered_snapshot_matches_ospfv3_derived_raw_type(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t as_lsa;
    libospf_lsdb_filter_t filter;
    libospf_lsdb_snapshot_t snapshot;
    const uint8_t body[] = {0x01};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&as_lsa, 0x03030303u, 0x04040404u, 0x80000001u,
             0x2222, body, sizeof(body));
    as_lsa.version = LIBOSPF_VERSION_3;
    as_lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    as_lsa.type = LIBOSPF_LSA_AS_EXTERNAL;
    as_lsa.raw_type = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &as_lsa));

    memset(&filter, 0, sizeof(filter));
    filter.match_raw_type = 1;
    filter.raw_type = 0x4005u;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_snapshot_filtered(&db, &filter,
                                                      &snapshot));
    TEST_ASSERT_EQ_SIZE(1, snapshot.count);
    TEST_ASSERT_EQ_INT(LIBOSPF_VERSION_3, snapshot.items[0]->version);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_SCOPE_AS, snapshot.items[0]->scope);
    TEST_ASSERT_EQ_INT(LIBOSPF_LSA_AS_EXTERNAL, snapshot.items[0]->type);

    libospf_lsdb_snapshot_destroy(&snapshot);
    libospf_lsdb_destroy(&db);
}

static void test_install_rejects_lsa_with_missing_body_storage(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 1, 2, 0x80000001u, 0x1111, NULL, 4);

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_lsdb_install(&db, &lsa));
    TEST_ASSERT_EQ_SIZE(0, libospf_lsdb_count(&db));

    libospf_lsdb_destroy(&db);
}

static void test_replacing_lsa_rejects_missing_body_storage(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t current;
    libospf_lsa_t invalid_newer;
    const libospf_lsa_t *found;
    const uint8_t body[] = {0x01};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&current, 1, 2, 0x80000001u, 0x1111, body, sizeof(body));
    make_lsa(&invalid_newer, 1, 2, 0x80000002u, 0x2222, NULL, 4);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &current));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsdb_install(&db, &invalid_newer));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(0x80000001u, found->sequence);
    TEST_ASSERT_MEM_EQ(body, found->body, sizeof(body));

    libospf_lsdb_destroy(&db);
}

static void test_remove_middle_lsa_preserves_other_entries(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t first;
    libospf_lsa_t second;
    libospf_lsa_t third;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&first, 1, 2, 0x80000001u, 0x1111, NULL, 0);
    make_lsa(&second, 3, 4, 0x80000001u, 0x2222, NULL, 0);
    make_lsa(&third, 5, 6, 0x80000001u, 0x3333, NULL, 0);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &second));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &third));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_remove(&db, LIBOSPF_LSA_SCOPE_AREA,
                                           LIBOSPF_LSA_ROUTER, 3, 4));

    TEST_ASSERT_EQ_SIZE(2, libospf_lsdb_count(&db));
    TEST_ASSERT(libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 1, 2) != NULL);
    TEST_ASSERT(libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 3, 4) == NULL);
    TEST_ASSERT(libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 5, 6) != NULL);

    libospf_lsdb_destroy(&db);
}

static void test_ospfv3_raw_type_lookup_derives_scope_bits(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t link_lsa;
    libospf_lsa_t as_lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&link_lsa, 1, 2, 0x80000001u, 0x1111, NULL, 0);
    link_lsa.version = LIBOSPF_VERSION_3;
    link_lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    link_lsa.type = LIBOSPF_LSA_V3_LINK;
    link_lsa.raw_type = 0;
    make_lsa(&as_lsa, 3, 4, 0x80000001u, 0x2222, NULL, 0);
    as_lsa.version = LIBOSPF_VERSION_3;
    as_lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    as_lsa.type = LIBOSPF_LSA_AS_EXTERNAL;
    as_lsa.raw_type = 0;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &link_lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &as_lsa));
    TEST_ASSERT(libospf_lsdb_lookup_raw_type(&db, LIBOSPF_LSA_SCOPE_LINK,
                                             LIBOSPF_LSA_V3_LINK, 1, 2) != NULL);
    TEST_ASSERT(libospf_lsdb_lookup_raw_type(&db, LIBOSPF_LSA_SCOPE_AS,
                                             0x4005u, 3, 4) != NULL);

    libospf_lsdb_destroy(&db);
}

static void test_age_clamps_to_max_age_and_retains_max_age_entries(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t fresh;
    libospf_lsa_t almost_old;
    libospf_lsa_t max_age;
    const libospf_lsa_t *found;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&fresh, 1, 2, 0x80000001u, 0x1111, NULL, 0);
    make_lsa(&almost_old, 3, 4, 0x80000001u, 0x1111, NULL, 0);
    make_lsa(&max_age, 5, 6, 0x80000001u, 0x1111, NULL, 0);
    fresh.age = 10;
    almost_old.age = 3590;
    max_age.age = 3600;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &fresh));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &almost_old));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &max_age));
    TEST_ASSERT_EQ_SIZE(3, libospf_lsdb_count(&db));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_age(&db, 20));
    TEST_ASSERT_EQ_SIZE(3, libospf_lsdb_count(&db));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 1, 2);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(30, found->age);
    TEST_ASSERT_EQ_INT(0x80000001u, found->sequence);

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 3, 4);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(3600, found->age);

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 5, 6);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(3600, found->age);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_age(&db, 1));
    TEST_ASSERT_EQ_SIZE(3, libospf_lsdb_count(&db));

    found = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                LIBOSPF_LSA_ROUTER, 3, 4);
    TEST_ASSERT(found != NULL);
    TEST_ASSERT_EQ_INT(3600, found->age);

    libospf_lsdb_destroy(&db);
}

static void test_maxage_lsa_is_retained_until_explicit_flush_complete(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 0x01010101u, 0x01010101u, 0x80000001u, 0x1111,
             NULL, 0);
    lsa.age = 3599;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_age(&db, 1));
    TEST_ASSERT_EQ_SIZE(1, libospf_lsdb_count(&db));

    libospf_lsdb_destroy(&db);
}

static void test_remove_maxage_removes_only_maxage_entries(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t fresh;
    libospf_lsa_t max_age;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&fresh, 0x01010101u, 0x01010101u, 0x80000001u, 0x1111,
             NULL, 0);
    make_lsa(&max_age, 0x02020202u, 0x02020202u, 0x80000001u, 0x2222,
             NULL, 0);
    fresh.age = 3599;
    max_age.age = 3600;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &fresh));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &max_age));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_remove_maxage(&db));

    TEST_ASSERT_EQ_SIZE(1, libospf_lsdb_count(&db));
    TEST_ASSERT(libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, fresh.id,
                                    fresh.adv_router) != NULL);
    TEST_ASSERT(libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, max_age.id,
                                    max_age.adv_router) == NULL);

    libospf_lsdb_destroy(&db);
}

static void test_lsdb_handles_many_raw_key_lookups(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    for (uint32_t i = 0; i < 4096u; i++) {
        make_lsa(&lsa, i + 1u, i + 1u, 0x80000001u, 0x1111, NULL, 0);
        TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));
        libospf_lsa_destroy(&lsa);
    }
    for (uint32_t i = 0; i < 4096u; i++) {
        const libospf_lsa_t *found =
            libospf_lsdb_lookup_raw_type(&db, LIBOSPF_LSA_SCOPE_AREA,
                                         LIBOSPF_LSA_ROUTER, i + 1u, i + 1u);
        TEST_ASSERT(found != NULL);
        TEST_ASSERT_EQ_INT(i + 1u, found->id);
    }
    libospf_lsdb_destroy(&db);
}

static void test_scoped_key_lookup_matches_legacy_lookup(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;
    const libospf_lsa_t *legacy;
    const libospf_lsa_t *scoped;
    const uint8_t body[] = {0x01, 0x02};
    libospf_lsdb_key_t key;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 0x01010101u, 0x02020202u, 0x80000001u, 0x1111,
             body, sizeof(body));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));

    memset(&key, 0, sizeof(key));
    key.version = LIBOSPF_VERSION_2;
    key.scope = LIBOSPF_LSA_SCOPE_AREA;
    key.area_id = 0;
    key.if_id = 0;
    key.raw_type = LIBOSPF_LSA_ROUTER;
    key.id = 0x01010101u;
    key.adv_router = 0x02020202u;

    legacy = libospf_lsdb_lookup(&db, LIBOSPF_LSA_SCOPE_AREA,
                                 LIBOSPF_LSA_ROUTER, key.id,
                                 key.adv_router);
    scoped = libospf_lsdb_lookup_scoped(&db, &key);

    TEST_ASSERT(legacy != NULL);
    TEST_ASSERT(scoped == legacy);

    libospf_lsdb_destroy(&db);
}

static void test_scoped_key_lookup_handles_null_and_missing_keys(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;
    libospf_lsdb_key_t key;

    TEST_ASSERT(libospf_lsdb_lookup_scoped(NULL, NULL) == NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    TEST_ASSERT(libospf_lsdb_lookup_scoped(&db, NULL) == NULL);

    make_lsa(&lsa, 0x01010101u, 0x02020202u, 0x80000001u, 0x1111,
             NULL, 0);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));

    memset(&key, 0, sizeof(key));
    key.scope = LIBOSPF_LSA_SCOPE_AREA;
    key.raw_type = LIBOSPF_LSA_NETWORK;
    key.id = lsa.id;
    key.adv_router = lsa.adv_router;
    TEST_ASSERT(libospf_lsdb_lookup_scoped(&db, &key) == NULL);

    key.raw_type = LIBOSPF_LSA_ROUTER;
    key.adv_router = 0x03030303u;
    TEST_ASSERT(libospf_lsdb_lookup_scoped(&db, &key) == NULL);

    libospf_lsdb_destroy(&db);
}

static void test_filtered_snapshot_no_match_returns_empty_snapshot(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;
    libospf_lsdb_filter_t filter;
    libospf_lsdb_snapshot_t snapshot;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 0x01010101u, 0x02020202u, 0x80000001u, 0x1111,
             NULL, 0);
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &lsa));

    memset(&filter, 0, sizeof(filter));
    memset(&snapshot, 0xff, sizeof(snapshot));
    filter.match_version = 1;
    filter.version = LIBOSPF_VERSION_3;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_snapshot_filtered(&db, &filter,
                                                      &snapshot));
    TEST_ASSERT(snapshot.items == NULL);
    TEST_ASSERT_EQ_SIZE(0, snapshot.count);

    filter.match_version = 0;
    filter.match_scope = 1;
    filter.scope = LIBOSPF_LSA_SCOPE_AS;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_snapshot_filtered(&db, &filter,
                                                      &snapshot));
    TEST_ASSERT(snapshot.items == NULL);
    TEST_ASSERT_EQ_SIZE(0, snapshot.count);

    filter.match_scope = 0;
    filter.match_raw_type = 1;
    filter.raw_type = LIBOSPF_LSA_NETWORK;
    TEST_ASSERT_EQ_INT(LIBOSPF_OK,
                       libospf_lsdb_snapshot_filtered(&db, &filter,
                                                      &snapshot));
    TEST_ASSERT(snapshot.items == NULL);
    TEST_ASSERT_EQ_SIZE(0, snapshot.count);

    libospf_lsdb_destroy(&db);
}

static void test_empty_lsdb_age_and_remove_maxage_are_noops(void)
{
    libospf_lsdb_t db;

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_age(&db, 0));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_remove_maxage(&db));
    TEST_ASSERT_EQ_SIZE(0, libospf_lsdb_count(&db));

    libospf_lsdb_destroy(&db);
}

static void test_filtered_snapshot_allocation_failure_clears_partial_clones(void)
{
    libospf_allocator_t allocator;
    alloc_tracker_t tracker;
    libospf_lsdb_t db;
    libospf_lsa_t first;
    libospf_lsa_t second;
    libospf_lsdb_snapshot_t snapshot;
    const uint8_t body[] = {0x01, 0x02};

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&first, 1, 2, 0x80000001u, 0x1111, body, sizeof(body));
    make_lsa(&second, 3, 4, 0x80000001u, 0x2222, body, sizeof(body));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &first));
    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_install(&db, &second));

    alloc_tracker_reset(&tracker);
    allocator.malloc_fn = alloc_tracker_malloc;
    allocator.calloc_fn = alloc_tracker_calloc;
    allocator.realloc_fn = alloc_tracker_realloc;
    allocator.free_fn = alloc_tracker_free;
    allocator.ctx = &tracker;
    tracker.fail_after = 3;
    memset(&snapshot, 0xff, sizeof(snapshot));

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_allocator_set(&allocator));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_NOMEM,
                       libospf_lsdb_snapshot_filtered(&db, NULL, &snapshot));
    libospf_allocator_reset();

    TEST_ASSERT(snapshot.items == NULL);
    TEST_ASSERT_EQ_SIZE(0, snapshot.count);
    TEST_ASSERT(tracker.frees >= 3);
    TEST_ASSERT_EQ_SIZE(2, libospf_lsdb_count(&db));

    libospf_lsdb_destroy(&db);
}

static void test_null_inputs_are_handled(void)
{
    libospf_lsdb_t db;
    libospf_lsa_t lsa;
    libospf_lsdb_snapshot_t snapshot;

    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_lsdb_init(NULL));
    libospf_lsdb_destroy(NULL);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_lsdb_install(NULL, NULL));
    TEST_ASSERT(libospf_lsdb_lookup(NULL, LIBOSPF_LSA_SCOPE_AREA,
                                    LIBOSPF_LSA_ROUTER, 1, 2) == NULL);
    TEST_ASSERT(libospf_lsdb_lookup_raw_type(NULL, LIBOSPF_LSA_SCOPE_AREA, 1,
                                             1, 2) == NULL);
    TEST_ASSERT_EQ_SIZE(0, libospf_lsdb_count(NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_lsdb_age(NULL, 1));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_lsdb_remove_maxage(NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID,
                       libospf_lsdb_remove(NULL, LIBOSPF_LSA_SCOPE_AREA,
                                           LIBOSPF_LSA_ROUTER, 1, 2));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_lsdb_snapshot(NULL, NULL));
    libospf_lsdb_snapshot_destroy(NULL);

    TEST_ASSERT_EQ_INT(LIBOSPF_OK, libospf_lsdb_init(&db));
    make_lsa(&lsa, 1, 2, 0x80000001u, 0x1111, NULL, 0);
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_lsdb_install(&db, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_lsdb_snapshot(&db, NULL));
    TEST_ASSERT_EQ_INT(LIBOSPF_ERR_INVALID, libospf_lsdb_snapshot(NULL,
                                                                  &snapshot));

    libospf_lsdb_destroy(&db);
}

static void test_lsdb_static_branch_helper_runs(void)
{
    TEST_ASSERT(ospf_lsdb_test_static_branch_coverage() > 0u);
}

int main(void)
{
    const test_case_t tests[] = {
        {"install lookup and count", test_install_lookup_and_count},
        {"lookup missing returns null", test_lookup_missing_returns_null},
        {"lookup uses OSPFv3 scoped raw type",
         test_lookup_uses_v3_scoped_raw_type},
        {"install replaces newer sequence",
         test_install_replaces_newer_sequence},
        {"same sequence and checksum is ignored",
         test_same_sequence_and_checksum_is_ignored},
        {"same sequence higher checksum replaces",
         test_same_sequence_higher_checksum_replaces},
        {"same sequence lower checksum is ignored",
         test_same_sequence_lower_checksum_is_ignored},
        {"older sequence is ignored", test_older_sequence_is_ignored},
        {"same instance MaxAge LSA replaces non-MaxAge",
         test_same_instance_max_age_lsa_replaces_non_max_age},
        {"same instance younger LSA replaces when age diff is large",
         test_same_instance_younger_lsa_replaces_when_age_diff_is_large},
        {"raw LSA type distinguishes unknown LSDB keys",
         test_raw_lsa_type_distinguishes_unknown_lsdb_keys},
        {"remove existing LSA by raw key", test_remove_existing_lsa_by_raw_key},
        {"remove constructed OSPFv3 LSA by derived raw key",
         test_remove_constructed_ospfv3_lsa_by_derived_raw_key},
        {"remove missing LSA returns not found",
         test_remove_missing_lsa_returns_not_found},
        {"install deep copies body", test_install_deep_copies_body},
        {"snapshot copies lsas and destroy resets it",
         test_snapshot_copies_lsas_and_destroy_resets_it},
        {"empty snapshot resets output", test_empty_snapshot_resets_output},
        {"filtered snapshot returns only matching scope",
         test_filtered_snapshot_returns_only_matching_scope},
        {"filtered snapshot matches OSPFv3 derived raw type",
         test_filtered_snapshot_matches_ospfv3_derived_raw_type},
        {"install rejects LSA with missing body storage",
         test_install_rejects_lsa_with_missing_body_storage},
        {"replacing LSA rejects missing body storage",
         test_replacing_lsa_rejects_missing_body_storage},
        {"remove middle LSA preserves other entries",
         test_remove_middle_lsa_preserves_other_entries},
        {"OSPFv3 raw type lookup derives scope bits",
         test_ospfv3_raw_type_lookup_derives_scope_bits},
        {"age clamps to max age and retains MaxAge entries",
         test_age_clamps_to_max_age_and_retains_max_age_entries},
        {"MaxAge LSA is retained until explicit flush complete",
         test_maxage_lsa_is_retained_until_explicit_flush_complete},
        {"remove MaxAge removes only MaxAge entries",
         test_remove_maxage_removes_only_maxage_entries},
        {"LSDB handles many raw key lookups",
         test_lsdb_handles_many_raw_key_lookups},
        {"scoped key lookup matches legacy lookup",
         test_scoped_key_lookup_matches_legacy_lookup},
        {"scoped key lookup handles null and missing keys",
         test_scoped_key_lookup_handles_null_and_missing_keys},
        {"filtered snapshot no match returns empty snapshot",
         test_filtered_snapshot_no_match_returns_empty_snapshot},
        {"empty LSDB age and remove MaxAge are noops",
         test_empty_lsdb_age_and_remove_maxage_are_noops},
        {"filtered snapshot allocation failure clears partial clones",
         test_filtered_snapshot_allocation_failure_clears_partial_clones},
        {"null inputs are handled", test_null_inputs_are_handled},
        {"LSDB static branch helper runs", test_lsdb_static_branch_helper_runs},
    };

    return run_tests(tests, sizeof(tests) / sizeof(tests[0]));
}
