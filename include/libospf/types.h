#ifndef LIBOSPF_TYPES_H
#define LIBOSPF_TYPES_H

#include <stdint.h>

#if defined(_WIN32) || defined(__CYGWIN__)
#if defined(LIBOSPF_BUILDING_DLL)
#define LIBOSPF_API __declspec(dllexport)
#else
#define LIBOSPF_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) || defined(__clang__)
#define LIBOSPF_API __attribute__((visibility("default")))
#else
#define LIBOSPF_API
#endif

#define LIBOSPF_OSPFV2_HEADER_LEN 24u
#define LIBOSPF_OSPFV3_HEADER_LEN 16u
#define LIBOSPF_MAX_PACKET_LEN 65535u
#define LIBOSPF_MAX_LSA_LEN 65535u

typedef enum libospf_err {
    LIBOSPF_OK = 0,
    LIBOSPF_ERR = -1,
    LIBOSPF_ERR_PARSE = -2,
    LIBOSPF_ERR_WRITE = -3,
    LIBOSPF_ERR_BAD_TYPE = -4,
    LIBOSPF_ERR_BAD_LEN = -5,
    LIBOSPF_ERR_BUFFER = -6,
    LIBOSPF_ERR_INVALID = -7,
    LIBOSPF_ERR_CHECKSUM = -8,
    LIBOSPF_ERR_AUTH = -9,
    LIBOSPF_ERR_UNSUPPORTED = -10,
    LIBOSPF_ERR_EXISTS = -11,
    LIBOSPF_ERR_NOT_FOUND = -12,
    LIBOSPF_ERR_NOMEM = -13
} libospf_err_t;

typedef enum libospf_version {
    VERSION_2 = 2,
    VERSION_3 = 3,
    LIBOSPF_VERSION_2 = VERSION_2,
    LIBOSPF_VERSION_3 = VERSION_3
} libospf_version_t;

typedef struct libospf_packet libospf_packet_t;
typedef struct libospf_lsa libospf_lsa_t;
typedef struct libospf_auth_keyring libospf_auth_keyring_t;
typedef struct libospf_lsdb libospf_lsdb_t;
typedef struct libospf_engine libospf_engine_t;
typedef struct libospf_event libospf_event_t;
typedef struct libospf_out_handler libospf_out_handler_t;
typedef struct libospf_io_adapter libospf_io_adapter_t;
typedef struct libospf_timer_adapter libospf_timer_adapter_t;
typedef struct libospf_spf_context libospf_spf_context_t;

typedef uint32_t libospf_if_id_t;

typedef enum libospf_addr_family {
    LIBOSPF_ADDR_FAMILY_IPV4 = 4,
    LIBOSPF_ADDR_FAMILY_IPV6 = 6
} libospf_addr_family_t;

typedef struct libospf_addr {
    libospf_addr_family_t family;
    union {
        uint8_t ipv4[4];
        uint8_t ipv6[16];
    } bytes;
} libospf_addr_t;

LIBOSPF_API const char *libospf_strerror(libospf_err_t err);

#endif
