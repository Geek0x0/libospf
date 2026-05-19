#ifndef LIBOSPF_AREA_H
#define LIBOSPF_AREA_H

#include <libospf/types.h>

#include <stdint.h>

typedef enum libospf_area_type {
    LIBOSPF_AREA_NORMAL,
    LIBOSPF_AREA_STUB,
    LIBOSPF_AREA_TOTALLY_STUB,
    LIBOSPF_AREA_NSSA
} libospf_area_type_t;

typedef struct libospf_virtual_link_config {
    uint32_t transit_area_id;
    uint32_t endpoint_router_id;
    uint64_t hello_interval_ms;
    uint64_t dead_interval_ms;
    uint64_t rxmt_interval_ms;
    const libospf_auth_keyring_t *auth_keyring;
} libospf_virtual_link_config_t;

typedef struct libospf_virtual_link_route {
    uint32_t transit_area_id;
    uint32_t endpoint_router_id;
    uint32_t next_hop_router_id;
    uint32_t cost;
    int path_present;
} libospf_virtual_link_route_t;

LIBOSPF_API libospf_err_t
libospf_engine_add_area(libospf_engine_t *engine, uint32_t area_id,
                        libospf_area_type_t type);
LIBOSPF_API libospf_err_t
libospf_engine_set_area_type(libospf_engine_t *engine, uint32_t area_id,
                             libospf_area_type_t type);
LIBOSPF_API libospf_err_t
libospf_engine_add_virtual_link(
    libospf_engine_t *engine, const libospf_virtual_link_config_t *cfg);
LIBOSPF_API libospf_err_t
libospf_engine_update_virtual_link_route(
    libospf_engine_t *engine, const libospf_virtual_link_route_t *route,
    libospf_if_id_t *if_id);
LIBOSPF_API libospf_err_t
libospf_engine_virtual_link_interface(const libospf_engine_t *engine,
                                      uint32_t transit_area_id,
                                      uint32_t endpoint_router_id,
                                      libospf_if_id_t *if_id);

#endif
