#define _POSIX_C_SOURCE 200809L

#include <libospf/alloc.h>
#include <libospf/lsa.h>
#include <libospf/lsdb.h>
#include <libospf/route.h>
#include <libospf/spf.h>

#include "internal.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BENCH_LSDB_LSA_COUNT 10000u
#define BENCH_LSDB_LOOKUP_ITERS 200000u
#define BENCH_LSDB_SNAPSHOT_ITERS 25u
#define BENCH_CHECKSUM_LEN 1500u
#define BENCH_CHECKSUM_ITERS 200000u
#define BENCH_SPF_ROUTER_COUNT 256u
#define BENCH_SPF_EXTERNAL_COUNT 2048u
#define BENCH_DB_SUMMARY_ITERS 50u
#define OSPF_LSA_HEADER_LEN 20u

typedef struct bench_alloc_stats {
    size_t malloc_calls;
    size_t calloc_calls;
    size_t realloc_calls;
    size_t free_calls;
    size_t allocated_bytes;
} bench_alloc_stats_t;

static bench_alloc_stats_t alloc_stats;

static void *bench_malloc(void *ctx, size_t size)
{
    (void)ctx;
    alloc_stats.malloc_calls++;
    alloc_stats.allocated_bytes += size;
    return malloc(size);
}

static void *bench_calloc(void *ctx, size_t nmemb, size_t size)
{
    (void)ctx;
    alloc_stats.calloc_calls++;
    alloc_stats.allocated_bytes += nmemb * size;
    return calloc(nmemb, size);
}

static void *bench_realloc(void *ctx, void *ptr, size_t size)
{
    (void)ctx;
    alloc_stats.realloc_calls++;
    alloc_stats.allocated_bytes += size;
    return realloc(ptr, size);
}

static void bench_free(void *ctx, void *ptr)
{
    (void)ctx;
    alloc_stats.free_calls++;
    free(ptr);
}

static void reset_alloc_stats(void)
{
    memset(&alloc_stats, 0, sizeof(alloc_stats));
}

static uint64_t bench_now_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return ((uint64_t)ts.tv_sec * 1000000000ull) + (uint64_t)ts.tv_nsec;
}

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_u24(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void print_metric(const char *name, size_t items, size_t iters,
                         uint64_t ns, uint64_t checksum)
{
    printf("%s,%zu,%zu,%llu,%.3f,%zu,%zu,%zu,%zu,%zu,%llu\n", name, items,
           iters, (unsigned long long)ns,
           iters == 0 ? 0.0 : (double)ns / (double)iters,
           alloc_stats.malloc_calls, alloc_stats.calloc_calls,
           alloc_stats.realloc_calls, alloc_stats.free_calls,
           alloc_stats.allocated_bytes, (unsigned long long)checksum);
}

static void make_router_lsa(libospf_lsa_t *lsa, uint32_t router_id,
                            uint8_t *body, size_t body_len)
{
    libospf_lsa_init(lsa);
    memset(body, 0, body_len);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->raw_type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 1u;
    lsa->options = 0x02u;
    lsa->id = router_id;
    lsa->adv_router = router_id;
    lsa->sequence = 0x80000001u;
    lsa->checksum = (uint16_t)(router_id ^ (router_id >> 16));
    lsa->length = (uint16_t)(OSPF_LSA_HEADER_LEN + body_len);
    lsa->body = body;
    lsa->body_len = body_len;
}

static int fill_lsdb(libospf_lsdb_t *db, size_t count)
{
    uint8_t body[16];

    for (size_t i = 0; i < count; i++) {
        libospf_lsa_t lsa;

        make_router_lsa(&lsa, 0x01000000u + (uint32_t)i, body, sizeof(body));
        put_u16(body + 2, 1u);
        put_u32(body + 4, 0x02000000u + (uint32_t)i);
        put_u32(body + 8, 0x0a000001u + (uint32_t)i);
        body[12] = 1u;
        put_u16(body + 14, 10u);
        if (libospf_lsdb_install(db, &lsa) != LIBOSPF_OK)
            return 0;
    }
    return 1;
}

static int bench_lsdb_lookup(void)
{
    libospf_lsdb_t db;
    uint64_t start;
    uint64_t ns;
    uint64_t checksum = 0;

    if (libospf_lsdb_init(&db) != LIBOSPF_OK)
        return 0;
    if (!fill_lsdb(&db, BENCH_LSDB_LSA_COUNT))
        return 0;

    reset_alloc_stats();
    start = bench_now_ns();
    for (size_t i = 0; i < BENCH_LSDB_LOOKUP_ITERS; i++) {
        uint32_t id = 0x01000000u + (uint32_t)((i * 2654435761u) % BENCH_LSDB_LSA_COUNT);
        const libospf_lsa_t *found = libospf_lsdb_lookup(
            &db, LIBOSPF_LSA_SCOPE_AREA, LIBOSPF_LSA_ROUTER, id, id);

        if (found != NULL)
            checksum += found->sequence + found->id;
    }
    ns = bench_now_ns() - start;
    print_metric("lsdb_lookup", BENCH_LSDB_LSA_COUNT,
                 BENCH_LSDB_LOOKUP_ITERS, ns, checksum);
    libospf_lsdb_destroy(&db);
    return 1;
}

static int bench_lsdb_snapshot(void)
{
    libospf_lsdb_t db;
    uint64_t start;
    uint64_t ns;
    uint64_t checksum = 0;

    if (libospf_lsdb_init(&db) != LIBOSPF_OK)
        return 0;
    if (!fill_lsdb(&db, BENCH_LSDB_LSA_COUNT))
        return 0;

    reset_alloc_stats();
    start = bench_now_ns();
    for (size_t i = 0; i < BENCH_LSDB_SNAPSHOT_ITERS; i++) {
        libospf_lsdb_snapshot_t snapshot = {0};

        if (libospf_lsdb_snapshot(&db, &snapshot) != LIBOSPF_OK)
            return 0;
        checksum += snapshot.count;
        for (size_t j = 0; j < snapshot.count; j++)
            checksum += snapshot.items[j]->id;
        libospf_lsdb_snapshot_destroy(&snapshot);
    }
    ns = bench_now_ns() - start;
    print_metric("lsdb_snapshot", BENCH_LSDB_LSA_COUNT,
                 BENCH_LSDB_SNAPSHOT_ITERS, ns, checksum);
    libospf_lsdb_destroy(&db);
    return 1;
}

static libospf_err_t bench_walk_count_lsa(const libospf_lsa_t *lsa, void *ctx)
{
    uint64_t *checksum = ctx;

    if (lsa->age != 3600u)
        *checksum += lsa->id + lsa->adv_router + lsa->sequence;
    return LIBOSPF_OK;
}

static int bench_lsdb_borrowed_walk(void)
{
    libospf_lsdb_t db;
    uint64_t start;
    uint64_t ns;
    uint64_t checksum = 0;

    if (libospf_lsdb_init(&db) != LIBOSPF_OK)
        return 0;
    if (!fill_lsdb(&db, BENCH_LSDB_LSA_COUNT))
        return 0;

    reset_alloc_stats();
    start = bench_now_ns();
    for (size_t i = 0; i < BENCH_DB_SUMMARY_ITERS; i++) {
        if (ospf_lsdb_walk_borrowed(&db, bench_walk_count_lsa, &checksum) !=
            LIBOSPF_OK)
            return 0;
    }
    ns = bench_now_ns() - start;
    print_metric("lsdb_borrowed_walk", BENCH_LSDB_LSA_COUNT,
                 BENCH_DB_SUMMARY_ITERS, ns, checksum);
    libospf_lsdb_destroy(&db);
    return 1;
}

static void make_spf_router_lsa(libospf_lsa_t *lsa, uint32_t router_id,
                                uint32_t peer_router_id, uint32_t link_data,
                                uint8_t *body)
{
    make_router_lsa(lsa, router_id, body, 16u);
    put_u16(body + 2, 1u);
    put_u32(body + 4, peer_router_id);
    put_u32(body + 8, link_data);
    body[12] = 1u;
    put_u16(body + 14, 10u);
}

static void make_external_lsa(libospf_lsa_t *lsa, uint32_t prefix,
                              uint32_t adv_router, uint8_t *body)
{
    libospf_lsa_init(lsa);
    memset(body, 0, 16u);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa->raw_type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa->scope = LIBOSPF_LSA_SCOPE_AS;
    lsa->age = 1u;
    lsa->id = prefix;
    lsa->adv_router = adv_router;
    lsa->sequence = 0x80000001u;
    lsa->checksum = (uint16_t)(prefix ^ (prefix >> 16));
    lsa->length = 36u;
    lsa->body = body;
    lsa->body_len = 16u;
    put_u32(body, 0xffffff00u);
    put_u24(body + 5, 20u);
}

static int bench_spf_v2_external(void)
{
    size_t lsa_count = BENCH_SPF_ROUTER_COUNT + BENCH_SPF_EXTERNAL_COUNT;
    libospf_lsa_t *lsas = calloc(lsa_count, sizeof(*lsas));
    uint8_t(*bodies)[16] = calloc(lsa_count, sizeof(*bodies));
    const libospf_lsa_t **items = calloc(lsa_count, sizeof(*items));
    libospf_lsdb_snapshot_t snapshot;
    libospf_spf_context_t spf = {0};
    libospf_spf_config_t cfg = {LIBOSPF_VERSION_2, 0x01000000u};
    uint64_t start;
    uint64_t ns;
    uint64_t checksum = 0;
    libospf_err_t rc;

    if (lsas == NULL || bodies == NULL || items == NULL)
        return 0;

    for (size_t i = 0; i < BENCH_SPF_ROUTER_COUNT; i++) {
        uint32_t router_id = 0x01000000u + (uint32_t)i;
        uint32_t peer = i + 1u < BENCH_SPF_ROUTER_COUNT
                            ? 0x01000000u + (uint32_t)i + 1u
                            : 0x01000000u + (uint32_t)i - 1u;

        make_spf_router_lsa(&lsas[i], router_id, peer,
                            0x0a000001u + (uint32_t)i, bodies[i]);
        items[i] = &lsas[i];
    }
    for (size_t i = 0; i < BENCH_SPF_EXTERNAL_COUNT; i++) {
        size_t index = BENCH_SPF_ROUTER_COUNT + i;
        uint32_t prefix = 0xac100000u + ((uint32_t)i << 8);
        uint32_t adv_router = 0x01000000u + (uint32_t)(i % BENCH_SPF_ROUTER_COUNT);

        make_external_lsa(&lsas[index], prefix, adv_router, bodies[index]);
        items[index] = &lsas[index];
    }

    snapshot.items = items;
    snapshot.count = lsa_count;
    reset_alloc_stats();
    start = bench_now_ns();
    rc = libospf_spf_init(&spf, &cfg);
    if (rc == LIBOSPF_OK)
        rc = libospf_spf_load_lsdb_snapshot(&spf, &snapshot);
    if (rc == LIBOSPF_OK)
        rc = libospf_spf_run(&spf);
    if (rc == LIBOSPF_OK) {
        libospf_route_t route;

        libospf_route_init(&route);
        while (libospf_spf_pop_route(&spf, &route) == LIBOSPF_OK) {
            checksum += route.metric + route.adv_router + route.prefix_len;
            libospf_route_destroy(&route);
            libospf_route_init(&route);
        }
    }
    ns = bench_now_ns() - start;
    print_metric("spf_v2_external", lsa_count, 1u, ns, checksum);

    libospf_spf_destroy(&spf);
    free(items);
    free(bodies);
    free(lsas);
    return rc == LIBOSPF_OK;
}

extern uint16_t ospf_inet_checksum(const uint8_t *buf, size_t len,
                                   size_t checksum_offset);
extern uint16_t ospf_fletcher16(const uint8_t *buf, size_t len,
                                size_t checksum_offset);

static int bench_checksum(void)
{
    uint8_t *buf = malloc(BENCH_CHECKSUM_LEN);
    uint64_t start;
    uint64_t ns;
    uint64_t checksum = 0;

    if (buf == NULL)
        return 0;
    for (size_t i = 0; i < BENCH_CHECKSUM_LEN; i++)
        buf[i] = (uint8_t)(i * 131u + 17u);

    reset_alloc_stats();
    start = bench_now_ns();
    for (size_t i = 0; i < BENCH_CHECKSUM_ITERS; i++) {
        buf[0] = (uint8_t)i;
        checksum += ospf_inet_checksum(buf, BENCH_CHECKSUM_LEN, 12u);
        checksum += ospf_fletcher16(buf, BENCH_CHECKSUM_LEN, 16u);
    }
    ns = bench_now_ns() - start;
    print_metric("checksum_1500", BENCH_CHECKSUM_LEN, BENCH_CHECKSUM_ITERS, ns,
                 checksum);
    free(buf);
    return 1;
}

int main(void)
{
    const libospf_allocator_t allocator = {bench_malloc, bench_calloc,
                                          bench_realloc, bench_free, NULL};

    if (libospf_allocator_set(&allocator) != LIBOSPF_OK)
        return 1;

    printf("name,items,iters,total_ns,ns_per_iter,malloc,calloc,realloc,free,allocated_bytes,checksum\n");
    if (!bench_lsdb_lookup())
        return 1;
    if (!bench_lsdb_snapshot())
        return 1;
    if (!bench_lsdb_borrowed_walk())
        return 1;
    if (!bench_spf_v2_external())
        return 1;
    if (!bench_checksum())
        return 1;
    libospf_allocator_reset();
    return 0;
}
