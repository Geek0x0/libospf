#ifndef LIBOSPF_INTERNAL_H
#define LIBOSPF_INTERNAL_H

#include <libospf/alloc.h>
#include <libospf/area.h>
#include <libospf/engine.h>
#include <libospf/lsa.h>
#include <libospf/lsdb.h>
#include <libospf/packet.h>
#include <libospf/types.h>

#include <stdint.h>
#include <string.h>

#ifdef OSPF_THREADSAFE
#include <pthread.h>

typedef pthread_mutex_t ospf_lock_t;

static inline int ospf_lock_init(ospf_lock_t *lock)
{
    return pthread_mutex_init(lock, NULL);
}

static inline void ospf_lock_destroy(ospf_lock_t *lock)
{
    pthread_mutex_destroy(lock);
}

static inline void ospf_lock_lock(ospf_lock_t *lock)
{
    pthread_mutex_lock(lock);
}

static inline void ospf_lock_unlock(ospf_lock_t *lock)
{
    pthread_mutex_unlock(lock);
}

#else

typedef unsigned char ospf_lock_t;

static inline int ospf_lock_init(ospf_lock_t *lock)
{
    (void)lock;
    return 0;
}

static inline void ospf_lock_destroy(ospf_lock_t *lock)
{
    (void)lock;
}

static inline void ospf_lock_lock(ospf_lock_t *lock)
{
    (void)lock;
}

static inline void ospf_lock_unlock(ospf_lock_t *lock)
{
    (void)lock;
}

#endif

typedef void (*ospf_queue_free_fn)(void *item);
typedef struct ospf_queue ospf_queue_t;
typedef struct ospf_queue_node ospf_queue_node_t;

static inline uint16_t ospf_get_u16(const uint8_t *buf)
{
    return (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
}

static inline uint32_t ospf_get_u32(const uint8_t *buf)
{
    return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8) | buf[3];
}

static inline void ospf_put_u16(uint8_t *buf, uint16_t value)
{
    buf[0] = (uint8_t)(value >> 8);
    buf[1] = (uint8_t)value;
}

static inline void ospf_put_u32(uint8_t *buf, uint32_t value)
{
    buf[0] = (uint8_t)(value >> 24);
    buf[1] = (uint8_t)(value >> 16);
    buf[2] = (uint8_t)(value >> 8);
    buf[3] = (uint8_t)value;
}

static inline int64_t ospf_lsa_sequence_signed_value(uint32_t sequence)
{
    if ((sequence & 0x80000000u) != 0)
        return (int64_t)sequence - 0x100000000LL;

    return (int64_t)sequence;
}

static inline int ospf_lsa_sequence_newer(uint32_t sequence,
                                          uint32_t existing_sequence)
{
    return ospf_lsa_sequence_signed_value(sequence) >
           ospf_lsa_sequence_signed_value(existing_sequence);
}

static inline int ospf_lsa_newer_than_existing(const libospf_lsa_t *lsa,
                                               const libospf_lsa_t *existing)
{
    uint16_t age_diff;

    if (existing == NULL)
        return 1;
    if (lsa->sequence != existing->sequence)
        return ospf_lsa_sequence_newer(lsa->sequence, existing->sequence);
    if (lsa->checksum != existing->checksum)
        return lsa->checksum > existing->checksum;
    if (lsa->age == 3600u && existing->age != 3600u)
        return 1;
    if (existing->age == 3600u && lsa->age != 3600u)
        return 0;

    age_diff = lsa->age > existing->age ? (uint16_t)(lsa->age - existing->age)
                                        : (uint16_t)(existing->age - lsa->age);
    if (age_diff > 900u)
        return lsa->age < existing->age;

    return 0;
}

typedef struct ospf_interface {
    libospf_if_id_t id;
    libospf_interface_config_t config;
    libospf_interface_state_t state;
    uint32_t designated_router;
    uint32_t backup_designated_router;
    uint64_t hello_deadline_ms;
    uint64_t waiting_deadline_ms;
    int pending_v2_network_lsa_refresh;
    int pending_v2_network_lsa_flush;
} ospf_interface_t;

typedef struct ospf_area {
    uint32_t id;
    libospf_area_type_t type;
} ospf_area_t;

typedef struct ospf_virtual_link {
    libospf_virtual_link_config_t config;
    libospf_virtual_link_route_t route;
    libospf_if_id_t if_id;
} ospf_virtual_link_t;

typedef struct ospf_lsa_key {
    uint32_t raw_type;
    uint32_t id;
    uint32_t adv_router;
} ospf_lsa_key_t;

typedef struct ospf_retrans_entry {
    ospf_lsa_key_t key;
    uint16_t age;
    uint32_t sequence;
    uint16_t checksum;
    libospf_addr_t dst;
    uint64_t next_rxmt_ms;
} ospf_retrans_entry_t;

typedef struct ospf_flood_decision {
    int install;
    int ack_direct;
    int flood_same_area;
    int restart_exchange;
    libospf_event_type_t event_type;
} ospf_flood_decision_t;

typedef struct ospf_neighbor {
    libospf_if_id_t if_id;
    uint32_t router_id;
    uint32_t ipv4_addr;
    libospf_neighbor_state_t state;
    uint8_t priority;
    uint32_t designated_router;
    uint32_t backup_designated_router;
    uint32_t dd_options;
    uint32_t dd_sequence;
    uint8_t dd_flags;
    int dd_master;
    int request_pending;
    uint32_t request_raw_type;
    uint32_t request_id;
    uint32_t request_adv_router;
    ospf_lsa_key_t *requests;
    size_t request_count;
    size_t request_capacity;
    ospf_retrans_entry_t *retransmissions;
    size_t retrans_count;
    size_t retrans_capacity;
    uint64_t dead_deadline_ms;
} ospf_neighbor_t;

typedef struct ospf_engine_impl {
    libospf_engine_config_t config;
    ospf_interface_t *interfaces;
    size_t interface_count;
    size_t interface_capacity;
    ospf_area_t *areas;
    size_t area_count;
    size_t area_capacity;
    int area_registry_active;
    ospf_virtual_link_t *virtual_links;
    size_t virtual_link_count;
    size_t virtual_link_capacity;
    ospf_neighbor_t *neighbors;
    size_t neighbor_count;
    size_t neighbor_capacity;
    libospf_if_id_t next_if_id;
    libospf_lsdb_t lsdb;
    ospf_queue_t *events;
    ospf_queue_t *outgoing;
    uint64_t now_ms;
    ospf_lock_t lock;
} ospf_engine_impl_t;

uint16_t ospf_inet_checksum(const uint8_t *buf, size_t len,
                            size_t checksum_offset);
int ospf_checksum_valid(const uint8_t *buf, size_t len,
                        size_t checksum_offset);
uint16_t ospf_fletcher16(const uint8_t *buf, size_t len,
                         size_t checksum_offset);

ospf_queue_t *ospf_queue_new(ospf_queue_free_fn free_fn);
void ospf_queue_free(ospf_queue_t *queue);
libospf_err_t ospf_queue_push(ospf_queue_t *queue, void *item);
libospf_err_t ospf_queue_reserve_push(ospf_queue_t *queue, void *item,
                                      ospf_queue_node_t **node_out);
void ospf_queue_commit_reserved_push(ospf_queue_t *queue,
                                     ospf_queue_node_t **node);
void ospf_queue_abort_reserved_push(ospf_queue_node_t **node);
void *ospf_queue_pop(ospf_queue_t *queue);
size_t ospf_queue_count(const ospf_queue_t *queue);

int ospf_area_type_valid(libospf_area_type_t type);
ospf_area_t *ospf_area_find(ospf_engine_impl_t *impl, uint32_t area_id);
const ospf_area_t *ospf_area_find_const(const ospf_engine_impl_t *impl,
                                        uint32_t area_id);
int ospf_area_lsa_allowed(const ospf_area_t *area, const libospf_lsa_t *lsa);

libospf_err_t ospf_interface_enter_initial_state(ospf_engine_impl_t *impl,
                                                 ospf_interface_t *iface);
libospf_err_t ospf_interface_recalculate_dr(ospf_engine_impl_t *impl,
                                            ospf_interface_t *iface);
libospf_err_t ospf_interface_on_wait_timer(ospf_engine_impl_t *impl,
                                           ospf_interface_t *iface);
libospf_err_t ospf_interface_on_backup_seen(ospf_engine_impl_t *impl,
                                            ospf_interface_t *iface);
libospf_err_t ospf_interface_add_virtual_link(
    ospf_engine_impl_t *impl, const libospf_virtual_link_config_t *cfg,
    libospf_if_id_t *if_id);
libospf_err_t ospf_interface_remove(ospf_engine_impl_t *impl,
                                    libospf_if_id_t if_id);
uint32_t ospf_virtual_link_endpoint_for_interface(
    const ospf_engine_impl_t *impl, libospf_if_id_t if_id);

libospf_err_t ospf_neighbor_on_hello(ospf_engine_impl_t *impl,
                                     const ospf_interface_t *iface,
                                     const libospf_rx_meta_t *meta,
                                     const libospf_packet_t *pkt);
libospf_err_t ospf_neighbor_maybe_start_adjacency(ospf_engine_impl_t *impl,
                                                  const ospf_interface_t *iface,
                                                  uint32_t router_id,
                                                  uint32_t dd_sequence,
                                                  int *started);
libospf_err_t ospf_neighbor_on_deadline(ospf_engine_impl_t *impl,
                                        ospf_neighbor_t *neighbor,
                                        uint64_t now_ms);
libospf_err_t ospf_neighbor_restart_exchange(ospf_engine_impl_t *impl,
                                             libospf_if_id_t if_id,
                                             uint32_t router_id);
libospf_err_t ospf_neighbor_on_db_desc(ospf_engine_impl_t *impl,
                                       libospf_if_id_t if_id,
                                       uint32_t router_id,
                                       uint32_t local_router_id,
                                       uint32_t options, uint8_t flags,
                                       uint32_t sequence, int *was_exstart,
                                       int *accepted_new);
libospf_err_t ospf_neighbor_dd_master(const ospf_engine_impl_t *impl,
                                      libospf_if_id_t if_id,
                                      uint32_t router_id,
                                      int *is_master);
libospf_err_t ospf_neighbor_next_master_db_desc(ospf_engine_impl_t *impl,
                                                libospf_if_id_t if_id,
                                                uint32_t router_id,
                                                uint32_t *sequence);
libospf_err_t ospf_neighbor_on_exchange_done(ospf_engine_impl_t *impl,
                                             libospf_if_id_t if_id,
                                             uint32_t router_id,
                                             int has_requests);
libospf_err_t ospf_neighbor_record_request(ospf_engine_impl_t *impl,
                                           libospf_if_id_t if_id,
                                           uint32_t router_id,
                                           uint32_t raw_type,
                                           uint32_t id,
                                           uint32_t adv_router,
                                           int *added);
libospf_err_t ospf_neighbor_on_lsa_received(ospf_engine_impl_t *impl,
                                            libospf_if_id_t if_id,
                                            uint32_t router_id,
                                            const libospf_lsa_t *lsa);
libospf_err_t
ospf_flood_decide_received_lsa(const libospf_lsa_t *existing,
                               const libospf_lsa_t *received,
                               ospf_flood_decision_t *decision);
libospf_err_t
ospf_flood_decide_self_originated(uint32_t local_router_id,
                                  const libospf_lsa_t *received,
                                  ospf_flood_decision_t *decision);
libospf_err_t ospf_neighbor_record_retransmission(ospf_engine_impl_t *impl,
                                                  libospf_if_id_t if_id,
                                                  uint32_t router_id,
                                                  const libospf_lsa_t *lsa,
                                                  const libospf_addr_t *dst,
                                                  uint64_t next_rxmt_ms);
libospf_err_t ospf_neighbor_on_lsa_ack(ospf_engine_impl_t *impl,
                                       libospf_if_id_t if_id,
                                       uint32_t router_id,
                                       const libospf_lsa_t *header);
libospf_err_t ospf_neighbor_remove_for_interface(ospf_engine_impl_t *impl,
                                                 libospf_if_id_t if_id);
libospf_err_t ospf_origin_build_v2_router_lsa(uint32_t router_id,
                                              uint32_t peer_router_id,
                                              uint32_t link_data,
                                              uint32_t stub_network,
                                              uint32_t stub_mask,
                                              uint16_t cost,
                                              libospf_lsa_t *lsa);
libospf_err_t ospf_origin_build_v2_network_lsa(uint32_t router_id,
                                               uint32_t lsa_id,
                                               uint32_t network_mask,
                                               const uint32_t *routers,
                                               size_t router_count,
                                               libospf_lsa_t *lsa);
libospf_err_t ospf_origin_build_v2_summary_lsa(uint32_t router_id,
                                               uint32_t lsa_id,
                                               uint32_t network_mask,
                                               uint32_t metric,
                                               libospf_lsa_t *lsa);
libospf_err_t ospf_origin_translate_v2_nssa_lsa(
    uint32_t local_router_id, const uint32_t *translator_router_ids,
    size_t translator_count, const libospf_lsa_t *nssa_lsa,
    libospf_lsa_t *translated_lsa, int *did_translate);
libospf_err_t ospf_origin_refresh_v2_summary_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *target_iface,
    uint32_t lsa_id, uint32_t network_mask, uint32_t metric);
libospf_err_t ospf_origin_refresh_v2_router_lsa(ospf_engine_impl_t *impl);
libospf_err_t ospf_origin_refresh_v2_network_lsa(ospf_engine_impl_t *impl,
                                                 const ospf_interface_t *iface);
libospf_err_t ospf_origin_refresh_v2_network_lsa_with_retry(
    ospf_engine_impl_t *impl, ospf_interface_t *iface);
libospf_err_t ospf_origin_refresh_self_lsas(ospf_engine_impl_t *impl);
libospf_err_t ospf_origin_retry_pending_v2_network_lsas(
    ospf_engine_impl_t *impl);
libospf_err_t ospf_origin_flush_v2_network_lsa(ospf_engine_impl_t *impl,
                                               const ospf_interface_t *iface);
libospf_err_t ospf_origin_flush_v2_network_lsa_with_retry(
    ospf_engine_impl_t *impl, ospf_interface_t *iface);
#ifdef LIBOSPF_ENABLE_TEST_API
libospf_err_t ospf_neighbor_test_advance(libospf_engine_t *engine,
                                         libospf_if_id_t if_id,
                                         uint32_t router_id,
                                         libospf_neighbor_state_t target);
#endif

static inline libospf_err_t ospf_memdup(uint8_t **dst, size_t *dst_len,
                                        const uint8_t *src, size_t len)
{
    uint8_t *copy;

    if (dst == NULL || dst_len == NULL || (src == NULL && len != 0))
        return LIBOSPF_ERR_INVALID;

    copy = NULL;
    if (len != 0) {
        copy = libospf_malloc(len);
        if (copy == NULL)
            return LIBOSPF_ERR_NOMEM;

        memcpy(copy, src, len);
    }

    *dst = copy;
    *dst_len = len;
    return LIBOSPF_OK;
}

#endif
