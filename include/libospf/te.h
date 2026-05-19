#ifndef LIBOSPF_TE_H
#define LIBOSPF_TE_H

#include <libospf/lsa.h>
#include <libospf/opaque.h>

#include <stddef.h>
#include <stdint.h>

#define LIBOSPF_TE_OPAQUE_TYPE 1u

#define LIBOSPF_TE_TLV_ROUTER_ADDRESS 1u
#define LIBOSPF_TE_TLV_LINK 2u

#define LIBOSPF_TE_SUBTLV_LINK_TYPE 1u
#define LIBOSPF_TE_SUBTLV_LINK_ID 2u
#define LIBOSPF_TE_SUBTLV_LOCAL_IF_ADDR 3u
#define LIBOSPF_TE_SUBTLV_REMOTE_IF_ADDR 4u
#define LIBOSPF_TE_SUBTLV_TE_METRIC 5u
#define LIBOSPF_TE_SUBTLV_MAX_BANDWIDTH 6u
#define LIBOSPF_TE_SUBTLV_MAX_RESERVABLE_BANDWIDTH 7u
#define LIBOSPF_TE_SUBTLV_UNRESERVED_BANDWIDTH 8u
#define LIBOSPF_TE_SUBTLV_ADMIN_GROUP 9u

typedef struct libospf_te_tlv {
    uint16_t type;
    uint16_t length;
    const uint8_t *value;
    size_t wire_len;
} libospf_te_tlv_t;

LIBOSPF_API libospf_err_t
libospf_te_tlv_parse(const uint8_t *buf, size_t len, size_t *offset,
                     libospf_te_tlv_t *tlv);
LIBOSPF_API libospf_err_t
libospf_te_tlv_router_address(uint32_t ipv4_addr, uint8_t *buf,
                              size_t buf_len, size_t *written);
LIBOSPF_API libospf_err_t
libospf_te_tlv_link(const uint8_t *subtlvs, size_t subtlvs_len, uint8_t *buf,
                    size_t buf_len, size_t *written);
LIBOSPF_API libospf_err_t
libospf_te_subtlv_metric(uint32_t metric, uint8_t *buf, size_t buf_len,
                         size_t *written);
LIBOSPF_API libospf_err_t
libospf_te_subtlv_bandwidth(uint32_t ieee754_bits, uint8_t *buf,
                            size_t buf_len, size_t *written);
LIBOSPF_API libospf_err_t
libospf_te_subtlv_admin_group(uint32_t admin_group, uint8_t *buf,
                              size_t buf_len, size_t *written);
LIBOSPF_API libospf_err_t
libospf_te_lsa_set_payload(libospf_lsa_t *lsa, const uint8_t *payload,
                           size_t payload_len);
LIBOSPF_API libospf_err_t
libospf_te_opaque_originate(const libospf_opaque_registry_t *registry,
                            libospf_lsa_scope_t scope, uint32_t instance,
                            uint32_t sequence, uint16_t age, uint8_t options,
                            libospf_lsa_t *lsa);

#endif
