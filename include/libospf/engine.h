#ifndef LIBOSPF_ENGINE_H
#define LIBOSPF_ENGINE_H

#include <libospf/event.h>
#include <libospf/lsdb.h>
#include <libospf/types.h>

#include <stddef.h>
#include <stdint.h>

typedef enum libospf_engine_version_mode {
    LIBOSPF_ENGINE_VERSION_2,
    LIBOSPF_ENGINE_VERSION_3,
    LIBOSPF_ENGINE_VERSION_DUAL
} libospf_engine_version_mode_t;

typedef enum libospf_interface_type {
    LIBOSPF_IF_BROADCAST,
    LIBOSPF_IF_POINT_TO_POINT,
    LIBOSPF_IF_NBMA,
    LIBOSPF_IF_POINT_TO_MULTIPOINT,
    LIBOSPF_IF_VIRTUAL_LINK
} libospf_interface_type_t;

typedef enum libospf_neighbor_liveness {
    LIBOSPF_NEIGHBOR_LIVENESS_UP,
    LIBOSPF_NEIGHBOR_LIVENESS_DOWN
} libospf_neighbor_liveness_t;

typedef struct libospf_engine_config {
    libospf_engine_version_mode_t version_mode;
    uint32_t router_id;
} libospf_engine_config_t;

typedef struct libospf_interface_config {
    libospf_version_t version;
    libospf_interface_type_t type;
    uint32_t area_id;
    uint8_t instance_id;
    uint32_t ipv4_addr;
    uint32_t ipv4_mask;
    libospf_addr_t tx_src;
    uint32_t interface_id;
    uint16_t mtu;
    uint8_t priority;
    uint64_t hello_interval_ms;
    uint64_t dead_interval_ms;
    uint64_t rxmt_interval_ms;
    const libospf_auth_keyring_t *auth_keyring;
    uint32_t cost;
    libospf_addr_t ipv6_prefix;
    uint8_t ipv6_prefix_len;
    uint16_t ipv6_prefix_metric;
    uint8_t ipv6_prefix_options;
} libospf_interface_config_t;

/* Receive metadata supplied by the caller's I/O layer. ttl is the IPv4 TTL or
 * IPv6 Hop Limit observed on the received datagram; libospf rejects packets
 * whose value is not 1, and rejects OSPFv3 packets whose source is not
 * link-local.
 */
typedef struct libospf_rx_meta {
    libospf_addr_t src;
    libospf_addr_t dst;
    uint8_t ttl;
    int external_security_valid;
} libospf_rx_meta_t;

typedef struct libospf_outgoing {
    libospf_if_id_t if_id;
    libospf_addr_t dst;
    uint8_t ttl;
    uint8_t *data;
    size_t len;
} libospf_outgoing_t;

struct libospf_engine {
    void *impl;
};

LIBOSPF_API libospf_err_t
libospf_engine_init(libospf_engine_t *engine,
                    const libospf_engine_config_t *cfg);
LIBOSPF_API void libospf_engine_destroy(libospf_engine_t *engine);
LIBOSPF_API libospf_err_t
libospf_engine_add_interface(libospf_engine_t *engine,
                             const libospf_interface_config_t *cfg,
                             libospf_if_id_t *if_id);
/* Feed one already-demultiplexed OSPF datagram received on if_id. The caller
 * owns socket demultiplexing and must supply valid libospf_rx_meta_t source,
 * destination, and observed TTL/Hop Limit metadata.
 */
LIBOSPF_API libospf_err_t
libospf_engine_feed_datagram(libospf_engine_t *engine, libospf_if_id_t if_id,
                             const libospf_rx_meta_t *meta,
                             const uint8_t *buf, size_t len);
LIBOSPF_API libospf_err_t libospf_engine_tick(libospf_engine_t *engine,
                                              uint64_t now_ms);
LIBOSPF_API libospf_err_t
libospf_engine_next_deadline(const libospf_engine_t *engine,
                             uint64_t *deadline_ms);
LIBOSPF_API libospf_err_t
libospf_engine_neighbor_liveness(libospf_engine_t *engine,
                                 libospf_if_id_t if_id, uint32_t router_id,
                                 libospf_neighbor_liveness_t liveness);
LIBOSPF_API libospf_err_t
libospf_engine_lsdb_snapshot(const libospf_engine_t *engine,
                             libospf_lsdb_snapshot_t *snapshot);
LIBOSPF_API libospf_err_t libospf_engine_pop_event(libospf_engine_t *engine,
                                                   libospf_event_t *event);
LIBOSPF_API libospf_err_t
libospf_engine_pop_outgoing(libospf_engine_t *engine,
                            libospf_outgoing_t *out);
LIBOSPF_API void libospf_outgoing_destroy(libospf_outgoing_t *out);

#ifdef LIBOSPF_ENABLE_TEST_API
LIBOSPF_API libospf_err_t
libospf_engine_test_neighbor_advance(libospf_engine_t *engine,
                                     libospf_if_id_t if_id,
                                     uint32_t router_id,
                                     libospf_neighbor_state_t target);
LIBOSPF_API libospf_err_t
libospf_engine_test_install_lsa(libospf_engine_t *engine,
                                libospf_if_id_t if_id,
                                const libospf_lsa_t *lsa);
LIBOSPF_API libospf_err_t
libospf_engine_test_schedule_lsa_refresh(libospf_engine_t *engine,
                                         uint64_t now_ms,
                                         uint64_t delay_ms);
LIBOSPF_API unsigned int libospf_engine_test_static_branch_coverage(void);
LIBOSPF_API libospf_err_t
libospf_engine_lsdb_snapshot_filtered(
    const libospf_engine_t *engine, const libospf_lsdb_filter_t *filter,
    libospf_lsdb_snapshot_t *snapshot);
#endif

#endif
