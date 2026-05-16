#ifndef LIBOSPF_SPF_H
#define LIBOSPF_SPF_H

#include <libospf/lsdb.h>

typedef struct libospf_spf_config {
    libospf_version_t version;
    uint32_t router_id;
} libospf_spf_config_t;

typedef struct libospf_route {
    libospf_addr_t prefix;
    libospf_addr_t mask;
    uint8_t prefix_len;
    libospf_addr_t next_hop;
    uint32_t metric;
    uint32_t adv_router;
} libospf_route_t;

struct libospf_spf_context {
    void *impl;
};

/* Initializes a zeroed context. Returns LIBOSPF_ERR_EXISTS if the context is
 * already initialized.
 */
LIBOSPF_API libospf_err_t
libospf_spf_init(libospf_spf_context_t *spf,
                 const libospf_spf_config_t *cfg);
LIBOSPF_API void libospf_spf_destroy(libospf_spf_context_t *spf);
LIBOSPF_API libospf_err_t
libospf_spf_load_lsdb_snapshot(libospf_spf_context_t *spf,
                               const libospf_lsdb_snapshot_t *snapshot);
LIBOSPF_API libospf_err_t libospf_spf_run(libospf_spf_context_t *spf);
LIBOSPF_API libospf_err_t
libospf_spf_pop_route(libospf_spf_context_t *spf, libospf_route_t *route);

#endif
