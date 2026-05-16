#ifndef LIBOSPF_EVENT_H
#define LIBOSPF_EVENT_H

#include <libospf/types.h>

#include <stddef.h>
#include <stdint.h>

typedef enum libospf_event_type {
    LIBOSPF_EVENT_INTERFACE_STATE = 0,
    LIBOSPF_EVENT_NEIGHBOR_STATE = 1,
    LIBOSPF_EVENT_PACKET_ACCEPTED = 2,
    LIBOSPF_EVENT_PACKET_REJECTED = 3,
    LIBOSPF_EVENT_AUTH_FAILURE = 4,
    LIBOSPF_EVENT_LSA_INSTALLED = 5,
    LIBOSPF_EVENT_LSA_REPLACED = 6,
    LIBOSPF_EVENT_LSA_FLUSHED = 7,
    LIBOSPF_EVENT_LSDB_SYNC_COMPLETE = 8,
    LIBOSPF_EVENT_OUTGOING_QUEUED = 9,
    LIBOSPF_EVENT_FEATURE_HOOK = 10,
    LIBOSPF_EVENT_LSA_IGNORED = 11
} libospf_event_type_t;

typedef enum libospf_neighbor_state {
    LIBOSPF_NEIGHBOR_DOWN = 0,
    LIBOSPF_NEIGHBOR_ATTEMPT = 1,
    LIBOSPF_NEIGHBOR_INIT = 2,
    LIBOSPF_NEIGHBOR_TWO_WAY = 3,
    LIBOSPF_NEIGHBOR_EXSTART = 4,
    LIBOSPF_NEIGHBOR_EXCHANGE = 5,
    LIBOSPF_NEIGHBOR_LOADING = 6,
    LIBOSPF_NEIGHBOR_FULL = 7
} libospf_neighbor_state_t;

typedef enum libospf_interface_state {
    LIBOSPF_INTERFACE_DOWN = 0,
    LIBOSPF_INTERFACE_LOOPBACK = 1,
    LIBOSPF_INTERFACE_WAITING = 2,
    LIBOSPF_INTERFACE_POINT_TO_POINT = 3,
    LIBOSPF_INTERFACE_DROTHER = 4,
    LIBOSPF_INTERFACE_BACKUP = 5,
    LIBOSPF_INTERFACE_DR = 6
} libospf_interface_state_t;

typedef struct libospf_event {
    libospf_event_type_t type;
    libospf_if_id_t if_id;
    union {
        struct {
            uint32_t old_state;
            uint32_t new_state;
        } interface_state;
        struct {
            libospf_neighbor_state_t old_state;
            libospf_neighbor_state_t new_state;
            uint32_t router_id;
        } neighbor_state;
        struct {
            libospf_version_t version;
            uint8_t packet_type;
            size_t length;
        } packet;
        struct {
            uint32_t router_id;
            uint32_t area_id;
            uint16_t auth_type;
        } auth_failure;
        struct {
            uint16_t lsa_type;
            uint32_t lsa_id;
            uint32_t advertising_router;
        } lsa;
        struct {
            size_t length;
            uint8_t packet_type;
        } outgoing;
        struct {
            uint32_t hook_id;
            uintptr_t value;
        } feature_hook;
    } data;
} libospf_event_t;

LIBOSPF_API void libospf_event_init(libospf_event_t *event);
LIBOSPF_API void libospf_event_destroy(libospf_event_t *event);
LIBOSPF_API const char *libospf_event_name(libospf_event_type_t type);

#endif
