#ifndef LIBOSPF_PACKET_H
#define LIBOSPF_PACKET_H

#include <libospf/types.h>
#include <libospf/lsa.h>

#include <stddef.h>
#include <stdint.h>

typedef enum libospf_packet_type {
    LIBOSPF_PACKET_HELLO = 1,
    LIBOSPF_PACKET_DB_DESC = 2,
    LIBOSPF_PACKET_LS_REQ = 3,
    LIBOSPF_PACKET_LS_UPDATE = 4,
    LIBOSPF_PACKET_LS_ACK = 5,
    LIBOSPF_PACKET_UNKNOWN = 255
} libospf_packet_type_t;

typedef enum libospf_auth_type {
    LIBOSPF_AUTH_NONE = 0,
    LIBOSPF_AUTH_SIMPLE = 1,
    LIBOSPF_AUTH_CRYPTO = 2
} libospf_auth_type_t;

#define LIBOSPF_OSPFV2_CRYPTO_DIGEST_MAX 255u

typedef struct libospf_packet_header {
    libospf_version_t version;
    libospf_packet_type_t type;
    uint16_t length;
    uint32_t router_id;
    uint32_t area_id;
    uint16_t checksum;
    uint16_t auth_type;
    uint8_t auth_data[8];
    uint8_t crypto_key_id;
    uint8_t crypto_auth_data_len;
    uint32_t crypto_sequence;
    uint8_t crypto_digest[LIBOSPF_OSPFV2_CRYPTO_DIGEST_MAX];
    uint8_t instance_id;
    uint8_t reserved;
} libospf_packet_header_t;

typedef struct libospf_hello_body {
    uint32_t network_mask;
    uint16_t hello_interval;
    uint32_t options;
    uint8_t priority;
    uint32_t dead_interval;
    uint32_t designated_router;
    uint32_t backup_designated_router;
    uint32_t interface_id;
    uint32_t neighbor_count;
    uint32_t *neighbors;
} libospf_hello_body_t;

typedef struct libospf_db_desc_body {
    uint16_t interface_mtu;
    uint32_t options;
    uint8_t flags;
    uint32_t sequence;
} libospf_db_desc_body_t;

typedef struct libospf_ls_request_entry {
    uint32_t type;
    uint32_t id;
    uint32_t adv_router;
} libospf_ls_request_entry_t;

typedef struct libospf_ls_request_body {
    union {
        size_t entry_count;
        size_t request_count;
    };
    union {
        libospf_ls_request_entry_t *entries;
        libospf_ls_request_entry_t *requests;
    };
} libospf_ls_request_body_t;

typedef struct libospf_ls_update_body {
    size_t lsa_count;
    libospf_lsa_t *lsas;
} libospf_ls_update_body_t;

typedef struct libospf_ls_ack_body {
    size_t lsa_count;
    libospf_lsa_t *headers;
} libospf_ls_ack_body_t;

typedef struct libospf_packet {
    libospf_version_t version;
    libospf_packet_type_t type;
    libospf_packet_header_t header;
    union {
        libospf_hello_body_t hello;
        libospf_db_desc_body_t db_desc;
        libospf_ls_request_body_t ls_req;
        libospf_ls_update_body_t ls_update;
        libospf_ls_ack_body_t ls_ack;
    } body;
    uint8_t *raw_body;
    size_t raw_body_len;
    uint8_t raw_type;
} libospf_packet_t;

typedef struct libospf_packet_io_context {
    libospf_addr_t src;
    libospf_addr_t dst;
    libospf_auth_keyring_t *auth_keyring;
} libospf_packet_io_context_t;

LIBOSPF_API void libospf_packet_init(libospf_packet_t *pkt);
LIBOSPF_API void libospf_packet_destroy(libospf_packet_t *pkt);
LIBOSPF_API libospf_err_t
libospf_packet_parse(libospf_packet_t *pkt, libospf_version_t version,
                     const uint8_t *buf, size_t len, size_t *consumed);
LIBOSPF_API libospf_err_t
libospf_packet_parse_with_context(libospf_packet_t *pkt,
                                  libospf_version_t version,
                                  const libospf_packet_io_context_t *ctx,
                                  const uint8_t *buf, size_t len,
                                  size_t *consumed);
LIBOSPF_API libospf_err_t
libospf_packet_write(const libospf_packet_t *pkt, uint8_t *buf, size_t buf_len,
                     size_t *written);
LIBOSPF_API libospf_err_t
libospf_packet_write_with_context(const libospf_packet_t *pkt,
                                  const libospf_packet_io_context_t *ctx,
                                  uint8_t *buf, size_t buf_len,
                                  size_t *written);

#endif
