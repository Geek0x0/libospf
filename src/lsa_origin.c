#include <libospf/alloc.h>
#include <libospf/event.h>
#include <libospf/packet.h>

#include "internal.h"

#include <string.h>

#define OSPF_V2_ROUTER_LSA_BODY_LEN 28u
#define OSPF_V2_ROUTER_LSA_WIRE_LEN 48u
#define OSPF_V2_NETWORK_LSA_BASE_BODY_LEN 4u
#define OSPF_V2_SUMMARY_LSA_BODY_LEN 8u
#define OSPF_V2_EXTERNAL_LSA_MIN_BODY_LEN 16u
#define OSPF_V2_LSA_HEADER_LEN 20u
#define OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE 0x80000001u
#define OSPF_V2_ROUTER_LSA_MAX_SEQUENCE 0x7fffffffu
#define OSPF_V2_LSA_MAX_AGE 3600u
#define OSPF_V2_P2P_DEFAULT_COST 10u
#define OSPF_V2_OPTION_NP 0x08u
#define OSPF_V3_LINK_LSA_BASE_BODY_LEN 24u
#define OSPF_V3_INTRA_AREA_PREFIX_BASE_BODY_LEN 12u
#define OSPF_V3_LSA_HEADER_LEN 20u
#define OSPF_V3_LSA_SCOPE_AREA 0x2000u

typedef struct ospf_v3_prefix_spec {
    uint8_t length;
    uint8_t options;
    uint16_t metric;
    uint8_t bytes[16];
} ospf_v3_prefix_spec_t;

static uint64_t saturating_add_u64(uint64_t a, uint64_t b)
{
    if (UINT64_MAX - a < b)
        return UINT64_MAX;

    return a + b;
}

static int origin_next_sequence(uint32_t existing, uint32_t *next)
{
    if (existing == OSPF_V2_ROUTER_LSA_MAX_SEQUENCE)
        return 0;

    *next = existing + 1u;
    return 1;
}

libospf_err_t ospf_origin_translate_v2_nssa_lsa(
    uint32_t local_router_id, const uint32_t *translator_router_ids,
    size_t translator_count, const libospf_lsa_t *nssa_lsa,
    libospf_lsa_t *translated_lsa, int *did_translate)
{
    uint32_t elected = 0;
    size_t i;
    libospf_err_t rc;

    if (translator_router_ids == NULL || translator_count == 0 ||
        nssa_lsa == NULL || translated_lsa == NULL || did_translate == NULL)
        return LIBOSPF_ERR_INVALID;
    if (nssa_lsa->version != LIBOSPF_VERSION_2 ||
        nssa_lsa->type != LIBOSPF_LSA_NSSA ||
        nssa_lsa->scope != LIBOSPF_LSA_SCOPE_AREA)
        return LIBOSPF_ERR_INVALID;

    *did_translate = 0;
    if (nssa_lsa->body == NULL ||
        nssa_lsa->body_len < OSPF_V2_EXTERNAL_LSA_MIN_BODY_LEN ||
        ((nssa_lsa->body_len - 4u) % 12u) != 0u)
        return LIBOSPF_ERR_BAD_LEN;

    if ((nssa_lsa->options & OSPF_V2_OPTION_NP) == 0)
        return LIBOSPF_OK;

    for (i = 0; i < translator_count; i++) {
        if (translator_router_ids[i] > elected)
            elected = translator_router_ids[i];
    }
    if (local_router_id != elected)
        return LIBOSPF_OK;

    libospf_lsa_destroy(translated_lsa);
    libospf_lsa_init(translated_lsa);
    *translated_lsa = *nssa_lsa;
    translated_lsa->type = LIBOSPF_LSA_AS_EXTERNAL;
    translated_lsa->raw_type = LIBOSPF_LSA_AS_EXTERNAL;
    translated_lsa->scope = LIBOSPF_LSA_SCOPE_AS;
    translated_lsa->adv_router = local_router_id;
    translated_lsa->body = NULL;
    translated_lsa->body_len = 0;
    rc = ospf_memdup(&translated_lsa->body, &translated_lsa->body_len,
                     nssa_lsa->body, nssa_lsa->body_len);
    if (rc != LIBOSPF_OK) {
        libospf_lsa_destroy(translated_lsa);
        return rc;
    }
    translated_lsa->length = (uint16_t)(20u + translated_lsa->body_len);
    rc = libospf_lsa_checksum(translated_lsa, &translated_lsa->checksum);
    if (rc != LIBOSPF_OK) {
        libospf_lsa_destroy(translated_lsa);
        return rc;
    }

    *did_translate = 1;
    return LIBOSPF_OK;
}

static libospf_err_t reserve_lsa_event(ospf_engine_impl_t *impl,
                                       libospf_event_type_t type,
                                       libospf_if_id_t if_id,
                                       const libospf_lsa_t *lsa,
                                       libospf_event_t **event_out,
                                       ospf_queue_node_t **node_out)
{
    libospf_event_t *event;
    libospf_err_t rc;

    if (event_out == NULL || node_out == NULL)
        return LIBOSPF_ERR_INVALID;

    event = libospf_malloc(sizeof(*event));
    if (event == NULL)
        return LIBOSPF_ERR_NOMEM;

    libospf_event_init(event);
    event->type = type;
    event->if_id = if_id;
    event->data.lsa.lsa_type =
        lsa->raw_type != 0 ? lsa->raw_type : (uint16_t)lsa->type;
    event->data.lsa.lsa_id = lsa->id;
    event->data.lsa.advertising_router = lsa->adv_router;

    rc = ospf_queue_reserve_push(impl->events, event, node_out);
    if (rc != LIBOSPF_OK) {
        libospf_event_destroy(event);
        libospf_free(event);
        return rc;
    }

    *event_out = event;
    return LIBOSPF_OK;
}

static void abort_reserved_lsa_event(libospf_event_t *event,
                                     ospf_queue_node_t **node)
{
    ospf_queue_abort_reserved_push(node);
    libospf_event_destroy(event);
    libospf_free(event);
}

static libospf_err_t enqueue_outgoing(ospf_engine_impl_t *impl,
                                      const libospf_outgoing_t *out)
{
    libospf_outgoing_t *queued;
    libospf_err_t rc;

    queued = libospf_malloc(sizeof(*queued));
    if (queued == NULL)
        return LIBOSPF_ERR_NOMEM;

    *queued = *out;
    rc = ospf_queue_push(impl->outgoing, queued);
    if (rc != LIBOSPF_OK)
        libospf_free(queued);
    return rc;
}

static int interface_has_exchange_neighbor(const ospf_engine_impl_t *impl,
                                           libospf_if_id_t if_id)
{
    size_t i;

    for (i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id == if_id &&
            neighbor->state >= LIBOSPF_NEIGHBOR_EXCHANGE)
            return 1;
    }

    return 0;
}

static libospf_err_t queue_lsa_update(ospf_engine_impl_t *impl,
                                      const ospf_interface_t *iface,
                                      const libospf_lsa_t *lsa)
{
    libospf_packet_t update;
    libospf_packet_io_context_t ctx;
    libospf_outgoing_t out;
    size_t written = 0;
    libospf_err_t rc;

    memset(&out, 0, sizeof(out));
    memset(&ctx, 0, sizeof(ctx));
    libospf_packet_init(&update);
    update.version = iface->config.version;
    update.type = LIBOSPF_PACKET_LS_UPDATE;
    update.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    update.header.router_id = impl->config.router_id;
    update.header.area_id = iface->config.area_id;
    update.header.instance_id = iface->config.instance_id;
    update.body.ls_update.lsa_count = 1;
    update.body.ls_update.lsas = (libospf_lsa_t *)lsa;

    out.if_id = iface->id;
    out.ttl = 1;
    if (iface->config.version == LIBOSPF_VERSION_2) {
        out.dst.family = LIBOSPF_ADDR_FAMILY_IPV4;
        out.dst.bytes.ipv4[0] = 224;
        out.dst.bytes.ipv4[3] = 5;
    } else {
        ctx.src = iface->config.tx_src;
        ctx.dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
        ctx.dst.bytes.ipv6[0] = 0xff;
        ctx.dst.bytes.ipv6[1] = 0x02;
        ctx.dst.bytes.ipv6[15] = 0x05;
        out.dst = ctx.dst;
    }
    out.data = libospf_malloc(LIBOSPF_MAX_PACKET_LEN);
    if (out.data == NULL) {
        update.body.ls_update.lsas = NULL;
        update.body.ls_update.lsa_count = 0;
        libospf_packet_destroy(&update);
        return LIBOSPF_ERR_NOMEM;
    }

    if (iface->config.version == LIBOSPF_VERSION_3)
        rc = libospf_packet_write_with_context(&update, &ctx, out.data,
                                               LIBOSPF_MAX_PACKET_LEN,
                                               &written);
    else
        rc = libospf_packet_write(&update, out.data, LIBOSPF_MAX_PACKET_LEN,
                                  &written);
    update.body.ls_update.lsas = NULL;
    update.body.ls_update.lsa_count = 0;
    libospf_packet_destroy(&update);
    if (rc != LIBOSPF_OK) {
        libospf_free(out.data);
        return rc;
    }

    out.len = written;
    rc = enqueue_outgoing(impl, &out);
    if (rc != LIBOSPF_OK) {
        libospf_outgoing_destroy(&out);
        return rc;
    }

    for (size_t i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id != iface->id ||
            neighbor->state < LIBOSPF_NEIGHBOR_EXCHANGE)
            continue;

        rc = ospf_neighbor_record_retransmission(
            impl, iface->id, neighbor->router_id, lsa, &out.dst,
            iface->config.rxmt_interval_ms == 0
                ? UINT64_MAX
                : saturating_add_u64(impl->now_ms,
                                     iface->config.rxmt_interval_ms));
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

static int find_v2_p2p_full_adjacency(const ospf_engine_impl_t *impl,
                                      const ospf_interface_t **iface_out,
                                      const ospf_neighbor_t **neighbor_out)
{
    size_t i;

    for (i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];
        size_t j;

        if (neighbor->state != LIBOSPF_NEIGHBOR_FULL)
            continue;

        for (j = 0; j < impl->interface_count; j++) {
            const ospf_interface_t *iface = &impl->interfaces[j];

            if (iface->id == neighbor->if_id &&
                iface->config.version == LIBOSPF_VERSION_2 &&
                iface->config.type == LIBOSPF_IF_POINT_TO_POINT) {
                *iface_out = iface;
                *neighbor_out = neighbor;
                return 1;
            }
        }
    }

    return 0;
}

static size_t count_full_neighbors_on_interface(const ospf_engine_impl_t *impl,
                                                libospf_if_id_t if_id)
{
    size_t count = 0;

    for (size_t i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id == if_id &&
            neighbor->state == LIBOSPF_NEIGHBOR_FULL)
            count++;
    }

    return count;
}

static libospf_err_t collect_attached_routers(const ospf_engine_impl_t *impl,
                                              const ospf_interface_t *iface,
                                              uint32_t **routers_out,
                                              size_t *router_count_out)
{
    uint32_t *routers;
    size_t router_count;
    size_t idx = 0;

    if (routers_out == NULL || router_count_out == NULL)
        return LIBOSPF_ERR_INVALID;

    router_count = 1u + count_full_neighbors_on_interface(impl, iface->id);
    routers = libospf_calloc(router_count, sizeof(*routers));
    if (routers == NULL)
        return LIBOSPF_ERR_NOMEM;

    routers[idx++] = impl->config.router_id;
    for (size_t i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id != iface->id ||
            neighbor->state != LIBOSPF_NEIGHBOR_FULL)
            continue;
        routers[idx++] = neighbor->router_id;
    }

    *routers_out = routers;
    *router_count_out = router_count;
    return LIBOSPF_OK;
}

static libospf_err_t install_event_and_flood(ospf_engine_impl_t *impl,
                                             const ospf_interface_t *origin_iface,
                                             libospf_lsa_t *lsa)
{
    const libospf_lsa_t *existing;
    libospf_event_t *event = NULL;
    ospf_queue_node_t *event_node = NULL;
    libospf_event_type_t event_type;
    libospf_err_t rc;

    existing = libospf_lsdb_lookup(&impl->lsdb, lsa->scope, lsa->type,
                                   lsa->id, lsa->adv_router);
    if (existing != NULL &&
        !origin_next_sequence(existing->sequence, &lsa->sequence)) {
        if (lsa->age != OSPF_V2_LSA_MAX_AGE)
            return LIBOSPF_OK;
        lsa->sequence = existing->sequence;
    }

    event_type = existing == NULL ? LIBOSPF_EVENT_LSA_INSTALLED
                                  : LIBOSPF_EVENT_LSA_REPLACED;
    if (existing != NULL) {
        lsa->checksum = 0;
        rc = libospf_lsa_checksum(lsa, &lsa->checksum);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    rc = reserve_lsa_event(impl, event_type, origin_iface->id, lsa, &event,
                           &event_node);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = libospf_lsdb_install(&impl->lsdb, lsa);
    if (rc != LIBOSPF_OK) {
        abort_reserved_lsa_event(event, &event_node);
        return rc;
    }

    ospf_queue_commit_reserved_push(impl->events, &event_node);

    /*
     * LSDB installation and the matching event are committed before flooding.
     * If flooding later runs out of memory, keeping the self-originated LSA in
     * the LSDB is less harmful than advertising an event for an uninstalled
     * LSA or silently discarding the new local state.
     */
    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->config.version != origin_iface->config.version ||
            iface->config.area_id != origin_iface->config.area_id ||
            (lsa->scope == LIBOSPF_LSA_SCOPE_LINK &&
             iface->id != origin_iface->id) ||
            !interface_has_exchange_neighbor(impl, iface->id))
            continue;

        rc = queue_lsa_update(impl, iface, lsa);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

static libospf_err_t lsa_copy(libospf_lsa_t *dst, const libospf_lsa_t *src)
{
    libospf_err_t rc;

    if (dst == NULL || src == NULL)
        return LIBOSPF_ERR_INVALID;

    libospf_lsa_destroy(dst);
    *dst = *src;
    dst->body = NULL;
    dst->body_len = 0;
    rc = ospf_memdup(&dst->body, &dst->body_len, src->body, src->body_len);
    if (rc != LIBOSPF_OK)
        libospf_lsa_init(dst);

    return rc;
}

libospf_err_t ospf_origin_build_v2_router_lsa(uint32_t router_id,
                                              uint32_t peer_router_id,
                                              uint32_t link_data,
                                              uint32_t stub_network,
                                              uint32_t stub_mask,
                                              uint16_t cost,
                                              libospf_lsa_t *lsa)
{
    uint8_t *body;
    libospf_err_t rc;

    if (lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    body = libospf_calloc(OSPF_V2_ROUTER_LSA_BODY_LEN, sizeof(*body));
    if (body == NULL)
        return LIBOSPF_ERR_NOMEM;

    ospf_put_u16(body, 0);
    ospf_put_u16(body + 2, 2);
    ospf_put_u32(body + 4, peer_router_id);
    ospf_put_u32(body + 8, link_data);
    body[12] = 1;
    body[13] = 0;
    ospf_put_u16(body + 14, cost);
    ospf_put_u32(body + 16, stub_network);
    ospf_put_u32(body + 20, stub_mask);
    body[24] = 3;
    body[25] = 0;
    ospf_put_u16(body + 26, cost);

    libospf_lsa_destroy(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 0;
    lsa->options = 0x02;
    lsa->id = router_id;
    lsa->adv_router = router_id;
    lsa->sequence = OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE;
    lsa->length = OSPF_V2_ROUTER_LSA_WIRE_LEN;
    lsa->body = body;
    lsa->body_len = OSPF_V2_ROUTER_LSA_BODY_LEN;
    lsa->raw_type = LIBOSPF_LSA_ROUTER;

    rc = libospf_lsa_checksum(lsa, &lsa->checksum);
    if (rc != LIBOSPF_OK)
        libospf_lsa_destroy(lsa);

    return rc;
}

libospf_err_t ospf_origin_build_v2_network_lsa(uint32_t router_id,
                                               uint32_t lsa_id,
                                               uint32_t network_mask,
                                               const uint32_t *routers,
                                               size_t router_count,
                                               libospf_lsa_t *lsa)
{
    uint8_t *body;
    size_t body_len;
    libospf_err_t rc;

    if (lsa == NULL || (routers == NULL && router_count != 0))
        return LIBOSPF_ERR_INVALID;

    if (router_count > (SIZE_MAX - OSPF_V2_NETWORK_LSA_BASE_BODY_LEN) / 4u)
        return LIBOSPF_ERR_INVALID;

    body_len = OSPF_V2_NETWORK_LSA_BASE_BODY_LEN + router_count * 4u;
    if (body_len > UINT16_MAX - OSPF_V2_LSA_HEADER_LEN)
        return LIBOSPF_ERR_INVALID;

    body = libospf_calloc(body_len, sizeof(*body));
    if (body == NULL)
        return LIBOSPF_ERR_NOMEM;

    ospf_put_u32(body, network_mask);
    for (size_t i = 0; i < router_count; i++)
        ospf_put_u32(body + OSPF_V2_NETWORK_LSA_BASE_BODY_LEN + i * 4u,
                     routers[i]);

    libospf_lsa_destroy(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_NETWORK;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 0;
    lsa->options = 0x02;
    lsa->id = lsa_id;
    lsa->adv_router = router_id;
    lsa->sequence = OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE;
    lsa->length = (uint16_t)(OSPF_V2_LSA_HEADER_LEN + body_len);
    lsa->body = body;
    lsa->body_len = body_len;
    lsa->raw_type = LIBOSPF_LSA_NETWORK;

    rc = libospf_lsa_checksum(lsa, &lsa->checksum);
    if (rc != LIBOSPF_OK)
        libospf_lsa_destroy(lsa);

    return rc;
}

libospf_err_t ospf_origin_build_v2_summary_lsa(uint32_t router_id,
                                               uint32_t lsa_id,
                                               uint32_t network_mask,
                                               uint32_t metric,
                                               libospf_lsa_t *lsa)
{
    uint8_t *body;
    libospf_err_t rc;

    if (lsa == NULL || metric > 0x00ffffffu)
        return LIBOSPF_ERR_INVALID;

    body = libospf_calloc(OSPF_V2_SUMMARY_LSA_BODY_LEN, sizeof(*body));
    if (body == NULL)
        return LIBOSPF_ERR_NOMEM;

    ospf_put_u32(body, network_mask);
    body[4] = 0;
    body[5] = (uint8_t)(metric >> 16);
    body[6] = (uint8_t)(metric >> 8);
    body[7] = (uint8_t)metric;

    libospf_lsa_destroy(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_SUMMARY;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 0;
    lsa->options = 0x02;
    lsa->id = lsa_id;
    lsa->adv_router = router_id;
    lsa->sequence = OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE;
    lsa->length = OSPF_V2_LSA_HEADER_LEN + OSPF_V2_SUMMARY_LSA_BODY_LEN;
    lsa->body = body;
    lsa->body_len = OSPF_V2_SUMMARY_LSA_BODY_LEN;
    lsa->raw_type = LIBOSPF_LSA_SUMMARY;

    rc = libospf_lsa_checksum(lsa, &lsa->checksum);
    if (rc != LIBOSPF_OK)
        libospf_lsa_destroy(lsa);

    return rc;
}

static size_t v3_prefix_wire_prefix_len(uint8_t prefix_len)
{
    return ((size_t)prefix_len + 31u) / 32u * 4u;
}

static size_t v3_prefix_value_len(uint8_t prefix_len)
{
    return ((size_t)prefix_len + 7u) / 8u;
}

static libospf_err_t v3_prefixes_body_len(const ospf_v3_prefix_spec_t *prefixes,
                                          size_t prefix_count,
                                          size_t base_len,
                                          size_t *body_len_out)
{
    size_t body_len;

    if (body_len_out == NULL || (prefixes == NULL && prefix_count != 0))
        return LIBOSPF_ERR_INVALID;

    body_len = base_len;
    for (size_t i = 0; i < prefix_count; i++) {
        size_t prefix_len;

        if (prefixes[i].length > 128u)
            return LIBOSPF_ERR_INVALID;
        prefix_len = v3_prefix_wire_prefix_len(prefixes[i].length);
        if (body_len > UINT16_MAX - OSPF_V3_LSA_HEADER_LEN - 4u ||
            prefix_len >
                UINT16_MAX - OSPF_V3_LSA_HEADER_LEN - body_len - 4u)
            return LIBOSPF_ERR_INVALID;
        body_len += 4u + prefix_len;
    }

    *body_len_out = body_len;
    return LIBOSPF_OK;
}

static void write_v3_prefixes(uint8_t *body, size_t offset,
                              const ospf_v3_prefix_spec_t *prefixes,
                              size_t prefix_count)
{
    for (size_t i = 0; i < prefix_count; i++) {
        size_t prefix_len = v3_prefix_wire_prefix_len(prefixes[i].length);
        size_t value_len = v3_prefix_value_len(prefixes[i].length);

        body[offset] = prefixes[i].length;
        body[offset + 1u] = prefixes[i].options;
        ospf_put_u16(body + offset + 2u, prefixes[i].metric);
        if (value_len != 0) {
            memcpy(body + offset + 4u, prefixes[i].bytes, value_len);
            if ((prefixes[i].length % 8u) != 0u) {
                uint8_t mask =
                    (uint8_t)(0xffu << (8u - (prefixes[i].length % 8u)));

                body[offset + 4u + value_len - 1u] &= mask;
            }
        }
        offset += 4u + prefix_len;
    }
}

static libospf_err_t finish_v3_origin_lsa(libospf_lsa_t *lsa, uint8_t *body,
                                          size_t body_len)
{
    libospf_err_t rc;

    lsa->length = (uint16_t)(OSPF_V3_LSA_HEADER_LEN + body_len);
    lsa->body = body;
    lsa->body_len = body_len;
    rc = libospf_lsa_checksum(lsa, &lsa->checksum);
    if (rc != LIBOSPF_OK)
        libospf_lsa_destroy(lsa);
    return rc;
}

libospf_err_t
ospf_origin_build_v3_link_lsa(uint32_t router_id, uint32_t interface_id,
                              uint8_t priority, uint32_t options,
                              const uint8_t link_local[16],
                              const ospf_v3_prefix_spec_t *prefixes,
                              size_t prefix_count, libospf_lsa_t *lsa)
{
    uint8_t *body;
    size_t body_len;
    libospf_err_t rc;

    if (lsa == NULL || link_local == NULL || options > 0x00ffffffu ||
        prefix_count > UINT32_MAX)
        return LIBOSPF_ERR_INVALID;

    rc = v3_prefixes_body_len(prefixes, prefix_count,
                              OSPF_V3_LINK_LSA_BASE_BODY_LEN, &body_len);
    if (rc != LIBOSPF_OK)
        return rc;

    body = libospf_calloc(body_len, sizeof(*body));
    if (body == NULL)
        return LIBOSPF_ERR_NOMEM;

    body[0] = priority;
    body[1] = (uint8_t)(options >> 16);
    body[2] = (uint8_t)(options >> 8);
    body[3] = (uint8_t)options;
    memcpy(body + 4u, link_local, 16u);
    ospf_put_u32(body + 20u, (uint32_t)prefix_count);
    write_v3_prefixes(body, OSPF_V3_LINK_LSA_BASE_BODY_LEN, prefixes,
                      prefix_count);

    libospf_lsa_destroy(lsa);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = LIBOSPF_LSA_V3_LINK;
    lsa->scope = LIBOSPF_LSA_SCOPE_LINK;
    lsa->age = 0;
    lsa->options = 0;
    lsa->id = interface_id;
    lsa->adv_router = router_id;
    lsa->sequence = OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE;
    lsa->raw_type = LIBOSPF_LSA_V3_LINK;

    return finish_v3_origin_lsa(lsa, body, body_len);
}

libospf_err_t ospf_origin_build_v3_intra_area_prefix_lsa(
    uint32_t router_id, uint32_t lsa_id, uint16_t ref_raw_type,
    uint32_t ref_lsa_id, uint32_t ref_adv_router,
    const ospf_v3_prefix_spec_t *prefixes, size_t prefix_count,
    libospf_lsa_t *lsa)
{
    uint8_t *body;
    size_t body_len;
    libospf_err_t rc;

    if (lsa == NULL || prefix_count > UINT16_MAX)
        return LIBOSPF_ERR_INVALID;
    if (ref_raw_type != (OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_ROUTER) &&
        ref_raw_type != (OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_NETWORK))
        return LIBOSPF_ERR_INVALID;

    rc = v3_prefixes_body_len(prefixes, prefix_count,
                              OSPF_V3_INTRA_AREA_PREFIX_BASE_BODY_LEN,
                              &body_len);
    if (rc != LIBOSPF_OK)
        return rc;

    body = libospf_calloc(body_len, sizeof(*body));
    if (body == NULL)
        return LIBOSPF_ERR_NOMEM;

    ospf_put_u16(body, (uint16_t)prefix_count);
    ospf_put_u16(body + 2u, ref_raw_type);
    ospf_put_u32(body + 4u, ref_lsa_id);
    ospf_put_u32(body + 8u, ref_adv_router);
    write_v3_prefixes(body, OSPF_V3_INTRA_AREA_PREFIX_BASE_BODY_LEN, prefixes,
                      prefix_count);

    libospf_lsa_destroy(lsa);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = LIBOSPF_LSA_V3_INTRA_AREA_PREFIX;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 0;
    lsa->options = 0;
    lsa->id = lsa_id;
    lsa->adv_router = router_id;
    lsa->sequence = OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE;
    lsa->raw_type = (uint16_t)(OSPF_V3_LSA_SCOPE_AREA |
                               LIBOSPF_LSA_V3_INTRA_AREA_PREFIX);

    return finish_v3_origin_lsa(lsa, body, body_len);
}

libospf_err_t ospf_origin_refresh_v2_summary_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *target_iface,
    uint32_t lsa_id, uint32_t network_mask, uint32_t metric)
{
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || target_iface == NULL)
        return LIBOSPF_ERR_INVALID;

    if (target_iface->config.version != LIBOSPF_VERSION_2)
        return LIBOSPF_OK;

    libospf_lsa_init(&lsa);
    rc = ospf_origin_build_v2_summary_lsa(impl->config.router_id, lsa_id,
                                          network_mask, metric, &lsa);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = install_event_and_flood(impl, target_iface, &lsa);
    libospf_lsa_destroy(&lsa);
    return rc;
}

static libospf_err_t refresh_v2_router_lsa(ospf_engine_impl_t *impl)
{
    const ospf_interface_t *origin_iface = NULL;
    const ospf_neighbor_t *origin_neighbor = NULL;
    libospf_lsa_t lsa;
    uint32_t stub_network;
    libospf_err_t rc;

    if (!find_v2_p2p_full_adjacency(impl, &origin_iface, &origin_neighbor))
        return LIBOSPF_OK;

    libospf_lsa_init(&lsa);
    stub_network =
        origin_iface->config.ipv4_addr & origin_iface->config.ipv4_mask;
    rc = ospf_origin_build_v2_router_lsa(
        impl->config.router_id, origin_neighbor->router_id,
        origin_iface->config.ipv4_addr, stub_network,
        origin_iface->config.ipv4_mask, OSPF_V2_P2P_DEFAULT_COST, &lsa);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = install_event_and_flood(impl, origin_iface, &lsa);
    libospf_lsa_destroy(&lsa);
    return rc;
}

libospf_err_t ospf_origin_refresh_v2_router_lsa(ospf_engine_impl_t *impl)
{
    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

    return refresh_v2_router_lsa(impl);
}

libospf_err_t ospf_origin_refresh_v2_network_lsa(ospf_engine_impl_t *impl,
                                                 const ospf_interface_t *iface)
{
    const libospf_lsa_t *existing;
    uint32_t *routers = NULL;
    size_t router_count = 0;
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL)
        return LIBOSPF_ERR_INVALID;

    if (iface->config.version != LIBOSPF_VERSION_2 ||
        iface->config.type != LIBOSPF_IF_BROADCAST ||
        iface->state != LIBOSPF_INTERFACE_DR)
        return LIBOSPF_OK;

    existing = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                   LIBOSPF_LSA_NETWORK,
                                   iface->config.ipv4_addr,
                                   impl->config.router_id);
    if (count_full_neighbors_on_interface(impl, iface->id) == 0) {
        if (existing != NULL)
            return ospf_origin_flush_v2_network_lsa(impl, iface);
        return LIBOSPF_OK;
    }

    rc = collect_attached_routers(impl, iface, &routers, &router_count);
    if (rc != LIBOSPF_OK)
        return rc;

    libospf_lsa_init(&lsa);
    rc = ospf_origin_build_v2_network_lsa(
        impl->config.router_id, iface->config.ipv4_addr,
        iface->config.ipv4_mask, routers, router_count, &lsa);
    libospf_free(routers);
    if (rc != LIBOSPF_OK)
        return rc;

    if (existing != NULL &&
        existing->sequence == OSPF_V2_ROUTER_LSA_MAX_SEQUENCE) {
        rc = lsa_copy(&lsa, existing);
        if (rc != LIBOSPF_OK) {
            libospf_lsa_destroy(&lsa);
            return rc;
        }
        lsa.age = OSPF_V2_LSA_MAX_AGE;
    }

    rc = install_event_and_flood(impl, iface, &lsa);
    libospf_lsa_destroy(&lsa);
    return rc;
}

libospf_err_t ospf_origin_refresh_v2_network_lsa_with_retry(
    ospf_engine_impl_t *impl, ospf_interface_t *iface)
{
    libospf_err_t rc;

    rc = ospf_origin_refresh_v2_network_lsa(impl, iface);
    if (iface == NULL)
        return rc;

    if (rc != LIBOSPF_OK) {
        if (iface->config.version == LIBOSPF_VERSION_2 &&
            iface->config.type == LIBOSPF_IF_BROADCAST &&
            iface->state == LIBOSPF_INTERFACE_DR)
            iface->pending_v2_network_lsa_refresh = 1;
        return rc;
    }

    iface->pending_v2_network_lsa_refresh = 0;
    if (iface->config.version == LIBOSPF_VERSION_2 &&
        iface->config.type == LIBOSPF_IF_BROADCAST &&
        iface->state == LIBOSPF_INTERFACE_DR)
        iface->pending_v2_network_lsa_flush = 0;
    return LIBOSPF_OK;
}

static libospf_err_t refresh_v2_network_lsas(ospf_engine_impl_t *impl)
{
    libospf_err_t rc;

    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];

        rc = ospf_origin_refresh_v2_network_lsa(impl, iface);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

libospf_err_t ospf_origin_flush_v2_network_lsa(ospf_engine_impl_t *impl,
                                               const ospf_interface_t *iface)
{
    const libospf_lsa_t *existing;
    libospf_lsa_t lsa;
    uint32_t *routers = NULL;
    size_t router_count = 0;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL)
        return LIBOSPF_ERR_INVALID;

    if (iface->config.version != LIBOSPF_VERSION_2 ||
        iface->config.type != LIBOSPF_IF_BROADCAST)
        return LIBOSPF_OK;

    existing = libospf_lsdb_lookup(&impl->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                   LIBOSPF_LSA_NETWORK,
                                   iface->config.ipv4_addr,
                                   impl->config.router_id);

    libospf_lsa_init(&lsa);
    if (existing != NULL) {
        rc = lsa_copy(&lsa, existing);
        if (rc != LIBOSPF_OK)
            return rc;
    } else {
        rc = collect_attached_routers(impl, iface, &routers, &router_count);
        if (rc != LIBOSPF_OK)
            return rc;

        rc = ospf_origin_build_v2_network_lsa(
            impl->config.router_id, iface->config.ipv4_addr,
            iface->config.ipv4_mask, routers, router_count, &lsa);
        libospf_free(routers);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    lsa.age = OSPF_V2_LSA_MAX_AGE;
    rc = install_event_and_flood(impl, iface, &lsa);
    libospf_lsa_destroy(&lsa);
    return rc;
}

libospf_err_t ospf_origin_flush_v2_network_lsa_with_retry(
    ospf_engine_impl_t *impl, ospf_interface_t *iface)
{
    libospf_err_t rc;

    rc = ospf_origin_flush_v2_network_lsa(impl, iface);
    if (iface == NULL)
        return rc;

    if (rc != LIBOSPF_OK) {
        if (iface->config.version == LIBOSPF_VERSION_2 &&
            iface->config.type == LIBOSPF_IF_BROADCAST &&
            iface->state != LIBOSPF_INTERFACE_DR)
            iface->pending_v2_network_lsa_flush = 1;
        return rc;
    }

    iface->pending_v2_network_lsa_flush = 0;
    if (iface->config.version == LIBOSPF_VERSION_2 &&
        iface->config.type == LIBOSPF_IF_BROADCAST &&
        iface->state != LIBOSPF_INTERFACE_DR)
        iface->pending_v2_network_lsa_refresh = 0;
    return LIBOSPF_OK;
}

libospf_err_t ospf_origin_retry_pending_v2_network_lsas(
    ospf_engine_impl_t *impl)
{
    libospf_err_t rc;

    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

    for (size_t i = 0; i < impl->interface_count; i++) {
        ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->pending_v2_network_lsa_flush) {
            if (iface->state == LIBOSPF_INTERFACE_DR) {
                iface->pending_v2_network_lsa_flush = 0;
            } else {
                rc = ospf_origin_flush_v2_network_lsa_with_retry(impl, iface);
                if (rc != LIBOSPF_OK)
                    return rc;
            }
        }
        if (iface->pending_v2_network_lsa_refresh) {
            rc = ospf_origin_refresh_v2_network_lsa_with_retry(impl, iface);
            if (rc != LIBOSPF_OK)
                return rc;
        }
    }

    return LIBOSPF_OK;
}

static libospf_err_t refresh_v3_link_lsas(ospf_engine_impl_t *impl)
{
    libospf_err_t rc;

    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];
        libospf_lsa_t lsa;

        if (iface->config.version != LIBOSPF_VERSION_3 ||
            iface->config.tx_src.family != LIBOSPF_ADDR_FAMILY_IPV6)
            continue;

        libospf_lsa_init(&lsa);
        rc = ospf_origin_build_v3_link_lsa(
            impl->config.router_id, iface->config.interface_id,
            iface->config.priority, 0, iface->config.tx_src.bytes.ipv6, NULL,
            0, &lsa);
        if (rc != LIBOSPF_OK)
            return rc;

        rc = install_event_and_flood(impl, iface, &lsa);
        libospf_lsa_destroy(&lsa);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

libospf_err_t ospf_origin_refresh_self_lsas(ospf_engine_impl_t *impl)
{
    libospf_err_t rc;

    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

    rc = ospf_origin_retry_pending_v2_network_lsas(impl);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = refresh_v2_router_lsa(impl);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = refresh_v2_network_lsas(impl);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = refresh_v3_link_lsas(impl);
    if (rc != LIBOSPF_OK)
        return rc;

    return LIBOSPF_OK;
}
