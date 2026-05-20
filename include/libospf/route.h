#ifndef LIBOSPF_ROUTE_H
#define LIBOSPF_ROUTE_H

#include <stddef.h>

#include <libospf/types.h>

typedef enum libospf_route_path_type {
    LIBOSPF_ROUTE_PATH_INTRA_AREA,
    LIBOSPF_ROUTE_PATH_INTER_AREA,
    LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1,
    LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2,
    LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL
} libospf_route_path_type_t;

typedef enum libospf_route_destination_type {
    LIBOSPF_ROUTE_DEST_NETWORK,
    LIBOSPF_ROUTE_DEST_ROUTER,
    LIBOSPF_ROUTE_DEST_DISCARD
} libospf_route_destination_type_t;

typedef struct libospf_route_origin {
    uint32_t raw_type;
    uint32_t id;
    uint32_t adv_router;
} libospf_route_origin_t;

typedef struct libospf_route_next_hop {
    libospf_if_id_t if_id;
    libospf_addr_t addr;
    uint32_t adv_router;
} libospf_route_next_hop_t;

typedef struct libospf_route {
    libospf_route_destination_type_t destination_type;
    libospf_addr_t prefix;
    libospf_addr_t mask;
    uint8_t prefix_len;
    libospf_route_next_hop_t *next_hops;
    size_t next_hop_count;
    uint32_t metric;
    uint32_t type2_metric;
    uint32_t tag;
    uint32_t area_id;
    uint32_t adv_router;
    libospf_route_origin_t origin;
    libospf_route_path_type_t path_type;
} libospf_route_t;

/* Routes own next_hops returned by SPF APIs; call libospf_route_destroy()
 * before reusing an initialized route object or when the route is no longer
 * needed.
 */
LIBOSPF_API void libospf_route_init(libospf_route_t *route);
LIBOSPF_API void libospf_route_destroy(libospf_route_t *route);

#endif
