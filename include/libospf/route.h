#ifndef LIBOSPF_ROUTE_H
#define LIBOSPF_ROUTE_H

#include <libospf/types.h>

typedef enum libospf_route_path_type {
    LIBOSPF_ROUTE_PATH_INTRA_AREA,
    LIBOSPF_ROUTE_PATH_INTER_AREA,
    LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE1,
    LIBOSPF_ROUTE_PATH_EXTERNAL_TYPE2,
    LIBOSPF_ROUTE_PATH_NSSA_EXTERNAL
} libospf_route_path_type_t;

typedef struct libospf_route {
    libospf_addr_t prefix;
    libospf_addr_t mask;
    uint8_t prefix_len;
    libospf_addr_t next_hop;
    uint32_t metric;
    uint32_t adv_router;
    libospf_route_path_type_t path_type;
} libospf_route_t;

#endif
