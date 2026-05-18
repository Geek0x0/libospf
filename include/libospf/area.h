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

LIBOSPF_API libospf_err_t
libospf_engine_add_area(libospf_engine_t *engine, uint32_t area_id,
                        libospf_area_type_t type);
LIBOSPF_API libospf_err_t
libospf_engine_set_area_type(libospf_engine_t *engine, uint32_t area_id,
                             libospf_area_type_t type);

#endif
