#include <libospf/alloc.h>
#include <libospf/area.h>
#include <libospf/event.h>
#include <libospf/packet.h>

#include "internal.h"

#include <string.h>

#define OSPF_V2_ROUTER_LSA_BODY_LEN 28u
#define OSPF_V2_ROUTER_LSA_BASE_BODY_LEN 4u
#define OSPF_V2_ROUTER_LSA_LINK_LEN 12u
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
#define OSPF_V2_ROUTER_LSA_FLAG_B 0x01u
#define OSPF_V2_ROUTER_LSA_FLAG_E 0x02u
#define OSPF_V2_ROUTER_LSA_FLAG_V 0x04u
#define OSPF_MIN_LS_INTERVAL_MS 5000u
#define OSPF_LS_REFRESH_TIME_MS 1800000u

#define OSPF_V3_LINK_LSA_BASE_BODY_LEN 24u
#define OSPF_V3_INTRA_AREA_PREFIX_BASE_BODY_LEN 12u
#define OSPF_V3_ROUTER_LSA_BASE_BODY_LEN 4u
#define OSPF_V3_ROUTER_LSA_LINK_BODY_LEN 16u
#define OSPF_V3_NETWORK_LSA_BASE_BODY_LEN 4u
#define OSPF_V3_LSA_HEADER_LEN 20u
#define OSPF_V3_LSA_SCOPE_AREA 0x2000u
#define OSPF_V3_ROUTER_LINK_TYPE_P2P 1u
#define OSPF_V3_ROUTER_LINK_TYPE_TRANSIT 2u

typedef struct ospf_v3_prefix_spec {
    uint8_t length;
    uint8_t options;
    uint16_t metric;
    uint8_t bytes[16];
} ospf_v3_prefix_spec_t;

static libospf_err_t install_event_and_flood(ospf_engine_impl_t *impl,
                                             const ospf_interface_t *origin_iface,
                                             libospf_lsa_t *lsa);
static libospf_err_t refresh_v2_router_lsa_forced(ospf_engine_impl_t *impl,
                                                  int force_min_interval);
static libospf_err_t refresh_v3_link_lsas(ospf_engine_impl_t *impl);
static int self_lsa_trackable(const libospf_lsa_t *lsa);

static uint64_t origin_saturating_add_u64(uint64_t a, uint64_t b)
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

static int self_lsa_matches(const ospf_self_lsa_t *entry,
                            libospf_lsa_scope_t scope, uint32_t area_id,
                            libospf_if_id_t if_id, uint32_t raw_type,
                            uint32_t id, uint32_t adv_router)
{
    return entry->scope == scope && entry->area_id == area_id &&
           entry->if_id == if_id && entry->key.raw_type == raw_type &&
           entry->key.id == id && entry->key.adv_router == adv_router;
}

ospf_self_lsa_t *ospf_origin_find_self_lsa(ospf_engine_impl_t *impl,
                                           libospf_lsa_scope_t scope,
                                           uint32_t area_id,
                                           libospf_if_id_t if_id,
                                           uint32_t raw_type,
                                           uint32_t id,
                                           uint32_t adv_router)
{
    if (impl == NULL)
        return NULL;

    for (size_t i = 0; i < impl->self_lsa_count; i++) {
        if (self_lsa_matches(&impl->self_lsas[i], scope, area_id, if_id,
                             raw_type, id, adv_router))
            return &impl->self_lsas[i];
    }

    return NULL;
}

static libospf_err_t ensure_self_lsa_capacity(ospf_engine_impl_t *impl)
{
    ospf_self_lsa_t *grown;
    size_t new_capacity;

    if (impl->self_lsa_count < impl->self_lsa_capacity)
        return LIBOSPF_OK;

    if (impl->self_lsa_capacity == 0) {
        new_capacity = 8;
    } else {
        if (impl->self_lsa_capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        new_capacity = impl->self_lsa_capacity * 2u;
    }
    if (new_capacity > SIZE_MAX / sizeof(*impl->self_lsas))
        return LIBOSPF_ERR_NOMEM;

    grown = libospf_realloc(impl->self_lsas,
                            new_capacity * sizeof(*impl->self_lsas));
    if (grown == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->self_lsas = grown;
    impl->self_lsa_capacity = new_capacity;
    return LIBOSPF_OK;
}

static void self_lsa_owner(const ospf_interface_t *origin_iface,
                           const libospf_lsa_t *lsa, uint32_t *area_id,
                           libospf_if_id_t *if_id)
{
    *area_id = 0;
    *if_id = 0;
    if (origin_iface == NULL || lsa == NULL)
        return;

    if (lsa->scope == LIBOSPF_LSA_SCOPE_AREA)
        *area_id = origin_iface->config.area_id;
    if (lsa->scope == LIBOSPF_LSA_SCOPE_LINK ||
        lsa->type == LIBOSPF_LSA_NETWORK)
        *if_id = origin_iface->id;
}

libospf_err_t ospf_origin_track_self_lsa(ospf_engine_impl_t *impl,
                                         const ospf_interface_t *origin_iface,
                                         const libospf_lsa_t *lsa)
{
    ospf_self_lsa_t *entry;
    uint32_t area_id;
    libospf_if_id_t if_id;
    libospf_err_t rc;

    if (impl == NULL || origin_iface == NULL || lsa == NULL)
        return LIBOSPF_ERR_INVALID;
    if (!self_lsa_trackable(lsa))
        return LIBOSPF_OK;
    if (lsa->age == OSPF_V2_LSA_MAX_AGE)
        return LIBOSPF_OK;

    self_lsa_owner(origin_iface, lsa, &area_id, &if_id);
    entry = ospf_origin_find_self_lsa(impl, lsa->scope, area_id, if_id,
                                      lsa->raw_type, lsa->id,
                                      lsa->adv_router);
    if (entry == NULL) {
        rc = ensure_self_lsa_capacity(impl);
        if (rc != LIBOSPF_OK)
            return rc;

        entry = &impl->self_lsas[impl->self_lsa_count++];
        memset(entry, 0, sizeof(*entry));
        entry->scope = lsa->scope;
        entry->area_id = area_id;
        entry->if_id = if_id;
        entry->key.raw_type = lsa->raw_type;
        entry->key.id = lsa->id;
        entry->key.adv_router = lsa->adv_router;
    }

    entry->last_originated_ms = impl->now_ms;
    entry->refresh_deadline_ms =
        origin_saturating_add_u64(impl->now_ms, OSPF_LS_REFRESH_TIME_MS);
    return LIBOSPF_OK;
}

void ospf_origin_remove_self_lsa(ospf_engine_impl_t *impl,
                                 libospf_lsa_scope_t scope,
                                 uint32_t area_id,
                                 libospf_if_id_t if_id,
                                 uint32_t raw_type,
                                 uint32_t id,
                                 uint32_t adv_router)
{
    if (impl == NULL)
        return;

    for (size_t i = 0; i < impl->self_lsa_count; i++) {
        if (!self_lsa_matches(&impl->self_lsas[i], scope, area_id, if_id,
                              raw_type, id, adv_router))
            continue;
        if (i + 1u < impl->self_lsa_count) {
            memmove(&impl->self_lsas[i], &impl->self_lsas[i + 1u],
                    (impl->self_lsa_count - i - 1u) *
                        sizeof(*impl->self_lsas));
        }
        impl->self_lsa_count--;
        return;
    }
}

static int self_lsa_min_interval_active(const ospf_self_lsa_t *self,
                                        uint64_t now_ms)
{
    return self != NULL && now_ms >= self->last_originated_ms &&
           now_ms - self->last_originated_ms < OSPF_MIN_LS_INTERVAL_MS;
}

static uint64_t self_lsa_min_interval_deadline(const ospf_self_lsa_t *self)
{
    return origin_saturating_add_u64(self->last_originated_ms,
                                     OSPF_MIN_LS_INTERVAL_MS);
}

static int self_lsa_min_interval_active_for_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *origin_iface,
    const libospf_lsa_t *lsa)
{
    uint32_t area_id;
    libospf_if_id_t if_id;

    if (impl == NULL || origin_iface == NULL || lsa == NULL)
        return 0;

    self_lsa_owner(origin_iface, lsa, &area_id, &if_id);
    return self_lsa_min_interval_active(
        ospf_origin_find_self_lsa(impl, lsa->scope, area_id, if_id,
                                  lsa->raw_type, lsa->id, lsa->adv_router),
        impl->now_ms);
}

static int self_lsa_trackable(const libospf_lsa_t *lsa)
{
    /*
     * Summary-LSA and external helpers are caller-parameterized, so they remain
     * one-shot until the engine has durable origination state for them.
     */
    if (lsa == NULL)
        return 0;

    if (lsa->version == LIBOSPF_VERSION_2)
        return lsa->type == LIBOSPF_LSA_ROUTER ||
               lsa->type == LIBOSPF_LSA_NETWORK;

    if (lsa->version == LIBOSPF_VERSION_3)
        return lsa->type == LIBOSPF_LSA_ROUTER ||
               lsa->type == LIBOSPF_LSA_NETWORK ||
               lsa->type == LIBOSPF_LSA_V3_LINK ||
               lsa->type == LIBOSPF_LSA_V3_INTRA_AREA_PREFIX;

    return 0;
}

static libospf_err_t prepare_self_lsa_tracking(
    ospf_engine_impl_t *impl, const ospf_interface_t *origin_iface,
    const libospf_lsa_t *lsa)
{
    uint32_t area_id;
    libospf_if_id_t if_id;

    if (!self_lsa_trackable(lsa) || lsa->age == OSPF_V2_LSA_MAX_AGE)
        return LIBOSPF_OK;

    self_lsa_owner(origin_iface, lsa, &area_id, &if_id);
    if (ospf_origin_find_self_lsa(impl, lsa->scope, area_id, if_id,
                                  lsa->raw_type, lsa->id,
                                  lsa->adv_router) != NULL)
        return LIBOSPF_OK;

    return ensure_self_lsa_capacity(impl);
}

static void remove_tracked_self_lsa_for_flush(
    ospf_engine_impl_t *impl, const ospf_interface_t *origin_iface,
    const libospf_lsa_t *lsa)
{
    uint32_t area_id;
    libospf_if_id_t if_id;

    if (!self_lsa_trackable(lsa) || lsa->age != OSPF_V2_LSA_MAX_AGE)
        return;

    self_lsa_owner(origin_iface, lsa, &area_id, &if_id);
    ospf_origin_remove_self_lsa(impl, lsa->scope, area_id, if_id,
                                lsa->raw_type, lsa->id, lsa->adv_router);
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
    translated_lsa->options = 0x02u;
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
    translated_lsa->checksum = 0;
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

static libospf_err_t write_packet_to_outgoing(
    const libospf_packet_t *pkt, const libospf_packet_io_context_t *ctx,
    libospf_outgoing_t *out)
{
    uint8_t stack_buf[1500];
    size_t written = 0;
    libospf_err_t rc;

    if (pkt->version == LIBOSPF_VERSION_3)
        rc = libospf_packet_write_with_context(pkt, ctx, stack_buf,
                                               sizeof(stack_buf), &written);
    else
        rc = libospf_packet_write(pkt, stack_buf, sizeof(stack_buf), &written);
    if (rc == LIBOSPF_ERR_BUFFER) {
        out->data = libospf_malloc(LIBOSPF_MAX_PACKET_LEN);
        if (out->data == NULL)
            return LIBOSPF_ERR_NOMEM;
        if (pkt->version == LIBOSPF_VERSION_3)
            rc = libospf_packet_write_with_context(pkt, ctx, out->data,
                                                   LIBOSPF_MAX_PACKET_LEN,
                                                   &written);
        else
            rc = libospf_packet_write(pkt, out->data, LIBOSPF_MAX_PACKET_LEN,
                                      &written);
        if (rc != LIBOSPF_OK) {
            libospf_free(out->data);
            out->data = NULL;
            return rc;
        }
    } else if (rc == LIBOSPF_OK) {
        out->data = libospf_malloc(written);
        if (out->data == NULL)
            return LIBOSPF_ERR_NOMEM;
        memcpy(out->data, stack_buf, written);
    } else {
        return rc;
    }
    out->len = written;
    return LIBOSPF_OK;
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
    rc = write_packet_to_outgoing(&update, &ctx, &out);
    update.body.ls_update.lsas = NULL;
    update.body.ls_update.lsa_count = 0;
    libospf_packet_destroy(&update);
    if (rc != LIBOSPF_OK)
        return rc;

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
                : origin_saturating_add_u64(
                      impl->now_ms, iface->config.rxmt_interval_ms));
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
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

static uint16_t v2_interface_cost(const ospf_interface_t *iface)
{
    if (iface->config.cost == 0)
        return OSPF_V2_P2P_DEFAULT_COST;
    if (iface->config.cost > UINT16_MAX)
        return UINT16_MAX;
    return (uint16_t)iface->config.cost;
}

static int v2_interface_has_full_neighbor(const ospf_engine_impl_t *impl,
                                          libospf_if_id_t if_id)
{
    return count_full_neighbors_on_interface(impl, if_id) != 0;
}

static int v2_interface_is_p2p_like(const ospf_interface_t *iface)
{
    return iface->config.type == LIBOSPF_IF_POINT_TO_POINT ||
           iface->config.type == LIBOSPF_IF_VIRTUAL_LINK;
}

static uint32_t v2_broadcast_network_lsa_id(const ospf_engine_impl_t *impl,
                                            const ospf_interface_t *iface);

static int v2_network_lsa_attaches_router(const libospf_lsa_t *lsa,
                                          uint32_t router_id)
{
    if (lsa == NULL || lsa->body_len < OSPF_V2_NETWORK_LSA_BASE_BODY_LEN)
        return 0;

    for (size_t offset = OSPF_V2_NETWORK_LSA_BASE_BODY_LEN;
         offset + 4u <= lsa->body_len; offset += 4u) {
        if (ospf_get_u32(lsa->body + offset) == router_id)
            return 1;
    }

    return 0;
}

static int v2_broadcast_is_transit(const ospf_engine_impl_t *impl,
                                   const ospf_interface_t *iface)
{
    const ospf_area_t *area;
    const libospf_lsa_t *network_lsa;
    uint32_t network_lsa_id;

    if ((iface->config.type != LIBOSPF_IF_BROADCAST &&
         iface->config.type != LIBOSPF_IF_NBMA) ||
        !v2_interface_has_full_neighbor(impl, iface->id) ||
        iface->designated_router == 0)
        return 0;

    area = ospf_area_find_const(impl, iface->config.area_id);
    if (area == NULL)
        return 0;

    network_lsa_id = v2_broadcast_network_lsa_id(impl, iface);
    network_lsa = libospf_lsdb_lookup(&area->lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                      LIBOSPF_LSA_NETWORK, network_lsa_id,
                                      iface->designated_router);

    return v2_network_lsa_attaches_router(network_lsa, impl->config.router_id);
}

static int v2_engine_has_active_virtual_link(const ospf_engine_impl_t *impl)
{
    for (size_t i = 0; i < impl->virtual_link_count; i++) {
        const ospf_virtual_link_t *vl = &impl->virtual_links[i];

        if (vl->if_id != 0)
            return 1;
    }

    return 0;
}

static int v2_engine_has_backbone_and_non_backbone_area(
    const ospf_engine_impl_t *impl)
{
    int has_backbone = 0;
    int has_non_backbone = 0;

    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->config.version != LIBOSPF_VERSION_2)
            continue;

        if (iface->config.area_id == 0)
            has_backbone = 1;
        else
            has_non_backbone = 1;

        if (has_backbone && has_non_backbone)
            return 1;
    }

    return 0;
}

static int v2_engine_originates_external_lsas(const ospf_engine_impl_t *impl)
{
    libospf_lsdb_snapshot_t snapshot = {0};
    size_t i;
    int found = 0;

    if (impl == NULL)
        return 0;

    if (libospf_lsdb_snapshot(&impl->as_lsdb, &snapshot) != LIBOSPF_OK)
        return 0;

    for (i = 0; i < snapshot.count; i++) {
        const libospf_lsa_t *lsa = snapshot.items[i];

        if (lsa->version == LIBOSPF_VERSION_2 &&
            lsa->type == LIBOSPF_LSA_AS_EXTERNAL &&
            lsa->adv_router == impl->config.router_id &&
            lsa->age != OSPF_V2_LSA_MAX_AGE) {
            found = 1;
            break;
        }
    }
    libospf_lsdb_snapshot_destroy(&snapshot);
    return found;
}

static uint32_t v2_external_route_addr_u32(const libospf_addr_t *addr)
{
    return ((uint32_t)addr->bytes.ipv4[0] << 24) |
           ((uint32_t)addr->bytes.ipv4[1] << 16) |
           ((uint32_t)addr->bytes.ipv4[2] << 8) |
           (uint32_t)addr->bytes.ipv4[3];
}

static uint32_t v2_prefix_len_mask(uint8_t prefix_len)
{
    if (prefix_len == 0u)
        return 0u;
    return 0xffffffffu << (32u - prefix_len);
}

static uint32_t v2_external_route_metric(
    const libospf_external_route_t *route)
{
    if (route->type2 && route->type2_metric != 0u)
        return route->type2_metric;
    return route->metric;
}

static ospf_interface_t *v2_external_origin_iface(ospf_engine_impl_t *impl)
{
    size_t i;

    for (i = 0; i < impl->interface_count; i++) {
        ospf_interface_t *iface = &impl->interfaces[i];
        const ospf_area_t *area;

        if (iface->config.version != LIBOSPF_VERSION_2)
            continue;

        area = ospf_area_find_const(impl, iface->config.area_id);
        if (area != NULL && area->type == LIBOSPF_AREA_NORMAL)
            return &impl->interfaces[i];
    }

    return NULL;
}

static libospf_err_t ospf_origin_build_v2_external_lsa(
    uint32_t router_id, const libospf_external_route_t *route,
    libospf_lsa_t *lsa)
{
    uint8_t *body;
    uint32_t mask;
    uint32_t prefix;
    uint32_t metric;
    libospf_err_t rc;

    if (route == NULL || lsa == NULL ||
        route->prefix.family != LIBOSPF_ADDR_FAMILY_IPV4 ||
        route->prefix_len > 32u)
        return LIBOSPF_ERR_INVALID;

    metric = v2_external_route_metric(route);
    if (metric > 0x00ffffffu)
        return LIBOSPF_ERR_INVALID;

    body = libospf_calloc(OSPF_V2_EXTERNAL_LSA_MIN_BODY_LEN, sizeof(*body));
    if (body == NULL)
        return LIBOSPF_ERR_NOMEM;

    mask = v2_prefix_len_mask(route->prefix_len);
    prefix = v2_external_route_addr_u32(&route->prefix) & mask;
    ospf_put_u32(body, mask);
    body[4] = route->type2 ? 0x80u : 0u;
    body[5] = (uint8_t)(metric >> 16);
    body[6] = (uint8_t)(metric >> 8);
    body[7] = (uint8_t)metric;
    ospf_put_u32(body + 8, 0u);
    ospf_put_u32(body + 12, route->tag);

    libospf_lsa_destroy(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa->raw_type = LIBOSPF_LSA_AS_EXTERNAL;
    lsa->scope = LIBOSPF_LSA_SCOPE_AS;
    lsa->age = 0;
    lsa->options = 0x02u;
    lsa->id = prefix;
    lsa->adv_router = router_id;
    lsa->sequence = OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE;
    lsa->length = OSPF_V2_LSA_HEADER_LEN + OSPF_V2_EXTERNAL_LSA_MIN_BODY_LEN;
    lsa->body = body;
    lsa->body_len = OSPF_V2_EXTERNAL_LSA_MIN_BODY_LEN;

    rc = libospf_lsa_checksum(lsa, &lsa->checksum);
    if (rc != LIBOSPF_OK)
        libospf_lsa_destroy(lsa);

    return rc;
}

static libospf_err_t originate_or_flush_v2_external(
    libospf_engine_t *engine, const libospf_external_route_t *route, int flush)
{
    ospf_engine_impl_t *impl;
    ospf_interface_t *origin_iface;
    libospf_lsa_t lsa;
    libospf_err_t rc;
    int was_asbr;
    int is_asbr;

    if (engine == NULL || engine->impl == NULL || route == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    was_asbr = v2_engine_originates_external_lsas(impl);
    origin_iface = v2_external_origin_iface(impl);
    if (origin_iface == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    libospf_lsa_init(&lsa);
    rc = ospf_origin_build_v2_external_lsa(impl->config.router_id, route,
                                          &lsa);
    if (rc == LIBOSPF_OK) {
        if (flush)
            lsa.age = OSPF_V2_LSA_MAX_AGE;
        rc = install_event_and_flood(impl, origin_iface, &lsa);
    }
    libospf_lsa_destroy(&lsa);
    if (rc == LIBOSPF_OK) {
        is_asbr = v2_engine_originates_external_lsas(impl);
        if (was_asbr != is_asbr)
            rc = refresh_v2_router_lsa_forced(impl, 1);
    }
    ospf_lock_unlock(&impl->lock);
    return rc;
}

libospf_err_t
libospf_engine_originate_external(libospf_engine_t *engine,
                                  const libospf_external_route_t *route)
{
    return originate_or_flush_v2_external(engine, route, 0);
}

libospf_err_t
libospf_engine_flush_external(libospf_engine_t *engine,
                              const libospf_external_route_t *route)
{
    return originate_or_flush_v2_external(engine, route, 1);
}

static uint8_t v2_router_lsa_flags(const ospf_engine_impl_t *impl)
{
    uint8_t flags = 0;

    if (v2_engine_has_backbone_and_non_backbone_area(impl))
        flags |= OSPF_V2_ROUTER_LSA_FLAG_B;
    if (v2_engine_originates_external_lsas(impl))
        flags |= OSPF_V2_ROUTER_LSA_FLAG_E;
    if (v2_engine_has_active_virtual_link(impl))
        flags |= OSPF_V2_ROUTER_LSA_FLAG_V;

    return flags;
}

static int v2_router_lsa_area_has_origin(const ospf_engine_impl_t *impl,
                                         uint32_t area_id,
                                         const ospf_interface_t **origin_out)
{
    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->config.version != LIBOSPF_VERSION_2 ||
            iface->config.area_id != area_id)
            continue;

        if (v2_interface_is_p2p_like(iface) ||
            iface->config.type == LIBOSPF_IF_BROADCAST ||
            iface->config.type == LIBOSPF_IF_NBMA) {
            if (origin_out != NULL)
                *origin_out = iface;
            return 1;
        }
    }

    return 0;
}

static int v2_router_lsa_area_seen(const uint32_t *areas, size_t area_count,
                                   uint32_t area_id)
{
    for (size_t i = 0; i < area_count; i++) {
        if (areas[i] == area_id)
            return 1;
    }

    return 0;
}

static size_t v2_router_lsa_count_area_links(const ospf_engine_impl_t *impl,
                                             uint32_t area_id)
{
    size_t link_count = 0;

    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->config.version != LIBOSPF_VERSION_2 ||
            iface->config.area_id != area_id)
            continue;

        if (v2_interface_is_p2p_like(iface)) {
            for (size_t j = 0; j < impl->neighbor_count; j++) {
                const ospf_neighbor_t *neighbor = &impl->neighbors[j];

                if (neighbor->if_id == iface->id &&
                    neighbor->state == LIBOSPF_NEIGHBOR_FULL)
                    link_count++;
            }

            if (iface->config.type == LIBOSPF_IF_POINT_TO_POINT)
                link_count++;
        } else if (iface->config.type == LIBOSPF_IF_BROADCAST ||
                   iface->config.type == LIBOSPF_IF_NBMA) {
            link_count++;
        }
    }

    return link_count;
}

static void v2_router_lsa_put_link(uint8_t *link, uint32_t link_id,
                                   uint32_t link_data, uint8_t type,
                                   uint16_t metric)
{
    ospf_put_u32(link, link_id);
    ospf_put_u32(link + 4, link_data);
    link[8] = type;
    link[9] = 0;
    ospf_put_u16(link + 10, metric);
}

static uint32_t v2_broadcast_network_lsa_id(const ospf_engine_impl_t *impl,
                                            const ospf_interface_t *iface)
{
    if (iface->designated_router == impl->config.router_id)
        return iface->config.ipv4_addr;

    for (size_t i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id == iface->id &&
            neighbor->router_id == iface->designated_router &&
            neighbor->ipv4_addr != 0)
            return neighbor->ipv4_addr;
    }

    return iface->designated_router;
}

static libospf_err_t
ospf_origin_build_v2_router_lsa_for_area(const ospf_engine_impl_t *impl,
                                         uint32_t area_id, libospf_lsa_t *lsa)
{
    uint8_t *body;
    uint8_t *link;
    size_t link_count;
    size_t body_len;
    size_t idx = 0;
    libospf_err_t rc;

    if (impl == NULL || lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    link_count = v2_router_lsa_count_area_links(impl, area_id);
    if (link_count > (SIZE_MAX - OSPF_V2_ROUTER_LSA_BASE_BODY_LEN) /
                         OSPF_V2_ROUTER_LSA_LINK_LEN ||
        link_count > UINT16_MAX)
        return LIBOSPF_ERR_INVALID;

    body_len = OSPF_V2_ROUTER_LSA_BASE_BODY_LEN +
               link_count * OSPF_V2_ROUTER_LSA_LINK_LEN;
    if (body_len > UINT16_MAX - OSPF_V2_LSA_HEADER_LEN)
        return LIBOSPF_ERR_INVALID;

    body = libospf_calloc(body_len, sizeof(*body));
    if (body == NULL)
        return LIBOSPF_ERR_NOMEM;

    body[0] = v2_router_lsa_flags(impl);
    body[1] = 0;
    ospf_put_u16(body + 2, (uint16_t)link_count);

    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];
        uint16_t cost;

        if (iface->config.version != LIBOSPF_VERSION_2 ||
            iface->config.area_id != area_id)
            continue;

        cost = v2_interface_cost(iface);
        if (v2_interface_is_p2p_like(iface)) {
            for (size_t j = 0; j < impl->neighbor_count; j++) {
                const ospf_neighbor_t *neighbor = &impl->neighbors[j];

                if (neighbor->if_id != iface->id ||
                    neighbor->state != LIBOSPF_NEIGHBOR_FULL)
                    continue;

                link = body + OSPF_V2_ROUTER_LSA_BASE_BODY_LEN +
                       idx * OSPF_V2_ROUTER_LSA_LINK_LEN;
                v2_router_lsa_put_link(link, neighbor->router_id,
                                       iface->config.ipv4_addr, 1, cost);
                idx++;
            }

            if (iface->config.type == LIBOSPF_IF_POINT_TO_POINT) {
                uint32_t stub_network =
                    iface->config.ipv4_addr & iface->config.ipv4_mask;

                link = body + OSPF_V2_ROUTER_LSA_BASE_BODY_LEN +
                       idx * OSPF_V2_ROUTER_LSA_LINK_LEN;
                v2_router_lsa_put_link(link, stub_network,
                                       iface->config.ipv4_mask, 3, cost);
                idx++;
            }
        } else if (iface->config.type == LIBOSPF_IF_BROADCAST ||
                   iface->config.type == LIBOSPF_IF_NBMA) {
            if (v2_broadcast_is_transit(impl, iface)) {
                link = body + OSPF_V2_ROUTER_LSA_BASE_BODY_LEN +
                       idx * OSPF_V2_ROUTER_LSA_LINK_LEN;
                v2_router_lsa_put_link(
                    link, v2_broadcast_network_lsa_id(impl, iface),
                    iface->config.ipv4_addr, 2, cost);
                idx++;
            } else {
                uint32_t stub_network =
                    iface->config.ipv4_addr & iface->config.ipv4_mask;

                link = body + OSPF_V2_ROUTER_LSA_BASE_BODY_LEN +
                       idx * OSPF_V2_ROUTER_LSA_LINK_LEN;
                v2_router_lsa_put_link(link, stub_network,
                                       iface->config.ipv4_mask, 3, cost);
                idx++;
            }
        }
    }

    if (idx != link_count) {
        libospf_free(body);
        return LIBOSPF_ERR_INVALID;
    }

    libospf_lsa_destroy(lsa);
    lsa->version = LIBOSPF_VERSION_2;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 0;
    lsa->options = 0x02;
    lsa->id = impl->config.router_id;
    lsa->adv_router = impl->config.router_id;
    lsa->sequence = OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE;
    lsa->length = (uint16_t)(OSPF_V2_LSA_HEADER_LEN + body_len);
    lsa->body = body;
    lsa->body_len = body_len;
    lsa->raw_type = LIBOSPF_LSA_ROUTER;

    rc = libospf_lsa_checksum(lsa, &lsa->checksum);
    if (rc != LIBOSPF_OK)
        libospf_lsa_destroy(lsa);

    return rc;
}

static libospf_lsdb_t *origin_lsdb_for_lsa(ospf_engine_impl_t *impl,
                                           const ospf_interface_t *iface,
                                           const libospf_lsa_t *lsa)
{
    ospf_area_t *area;

    if (impl == NULL || lsa == NULL)
        return NULL;
    if (lsa->scope == LIBOSPF_LSA_SCOPE_AS)
        return &impl->as_lsdb;
    if (lsa->scope == LIBOSPF_LSA_SCOPE_LINK && iface != NULL)
        return &((ospf_interface_t *)iface)->link_lsdb;
    if (iface == NULL)
        return NULL;

    area = ospf_area_find(impl, iface->config.area_id);
    if (area == NULL && !impl->area_registry_active)
        area = ospf_area_ensure(impl, iface->config.area_id,
                                LIBOSPF_AREA_NORMAL);
    return area != NULL ? &area->lsdb : NULL;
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

static libospf_err_t install_event_and_flood_with_sequence(
    ospf_engine_impl_t *impl, const ospf_interface_t *origin_iface,
    libospf_lsa_t *lsa, uint32_t forced_sequence, int has_forced_sequence)
{
    const libospf_lsa_t *existing;
    libospf_lsdb_t *lsdb;
    libospf_event_t *event = NULL;
    ospf_queue_node_t *event_node = NULL;
    libospf_event_type_t event_type;
    libospf_err_t rc;

    lsdb = origin_lsdb_for_lsa(impl, origin_iface, lsa);
    if (lsdb == NULL)
        return LIBOSPF_ERR_INVALID;

    existing = libospf_lsdb_lookup(lsdb, lsa->scope, lsa->type, lsa->id,
                                   lsa->adv_router);
    if (existing != NULL) {
        if (has_forced_sequence) {
            lsa->sequence = forced_sequence;
        } else if (!origin_next_sequence(existing->sequence, &lsa->sequence)) {
            if (lsa->age == OSPF_V2_LSA_MAX_AGE) {
                lsa->sequence = existing->sequence;
            } else {
                return LIBOSPF_OK;
            }
        }
    } else if (has_forced_sequence) {
        lsa->sequence = forced_sequence;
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

    rc = prepare_self_lsa_tracking(impl, origin_iface, lsa);
    if (rc != LIBOSPF_OK) {
        abort_reserved_lsa_event(event, &event_node);
        return rc;
    }

    rc = libospf_lsdb_install(lsdb, lsa);
    if (rc != LIBOSPF_OK) {
        abort_reserved_lsa_event(event, &event_node);
        return rc;
    }

    ospf_queue_commit_reserved_push(impl->events, &event_node);
    if (lsa->age == OSPF_V2_LSA_MAX_AGE) {
        remove_tracked_self_lsa_for_flush(impl, origin_iface, lsa);
    } else {
        rc = ospf_origin_track_self_lsa(impl, origin_iface, lsa);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    /*
     * LSDB installation and the matching event are committed before flooding.
     * If flooding later runs out of memory, keeping the self-originated LSA in
     * the LSDB is less harmful than advertising an event for an uninstalled
     * LSA or silently discarding the new local state.
     */
    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];
        const ospf_area_t *area = ospf_area_find_const(impl,
                                                       iface->config.area_id);

        if (iface->config.version != origin_iface->config.version ||
            !ospf_area_lsa_allowed(area, lsa) ||
            (lsa->scope != LIBOSPF_LSA_SCOPE_AS &&
             iface->config.area_id != origin_iface->config.area_id) ||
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

static libospf_err_t install_event_and_flood(ospf_engine_impl_t *impl,
                                             const ospf_interface_t *origin_iface,
                                             libospf_lsa_t *lsa)
{
    return install_event_and_flood_with_sequence(impl, origin_iface, lsa, 0, 0);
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

static uint16_t v3_interface_cost(const ospf_interface_t *iface)
{
    if (iface->config.cost == 0)
        return OSPF_V2_P2P_DEFAULT_COST;
    if (iface->config.cost > UINT16_MAX)
        return UINT16_MAX;
    return (uint16_t)iface->config.cost;
}

static void write_v3_router_link(uint8_t *link, uint8_t type,
                                 uint16_t metric,
                                 uint32_t local_interface_id,
                                 uint32_t neighbor_interface_id,
                                 uint32_t neighbor_router_id)
{
    link[0] = type;
    ospf_put_u16(link + 2u, metric);
    ospf_put_u32(link + 4u, local_interface_id);
    ospf_put_u32(link + 8u, neighbor_interface_id);
    ospf_put_u32(link + 12u, neighbor_router_id);
}

static int v3_transit_link_target(const ospf_engine_impl_t *impl,
                                  const ospf_interface_t *iface,
                                  uint32_t *neighbor_interface_id,
                                  uint32_t *neighbor_router_id)
{
    if (iface->config.type != LIBOSPF_IF_BROADCAST &&
        iface->config.type != LIBOSPF_IF_NBMA)
        return 0;

    if (iface->state == LIBOSPF_INTERFACE_DR &&
        count_full_neighbors_on_interface(impl, iface->id) != 0) {
        *neighbor_interface_id = iface->config.interface_id;
        *neighbor_router_id = impl->config.router_id;
        return 1;
    }

    if (iface->designated_router == 0u ||
        iface->designated_router == impl->config.router_id)
        return 0;

    for (size_t i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id == iface->id &&
            neighbor->state == LIBOSPF_NEIGHBOR_FULL &&
            neighbor->router_id == iface->designated_router &&
            neighbor->interface_id != 0u) {
            *neighbor_interface_id = neighbor->interface_id;
            *neighbor_router_id = neighbor->router_id;
            return 1;
        }
    }

    return 0;
}

libospf_err_t ospf_origin_build_v3_router_lsa(
    uint32_t router_id, const ospf_interface_t *iface,
    const ospf_neighbor_t *neighbors, size_t neighbor_count,
    libospf_lsa_t *lsa)
{
    uint8_t *body;
    size_t link_count = 0;
    int full_neighbor_seen = 0;
    size_t body_len;
    size_t offset;

    if (iface == NULL || lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    for (size_t i = 0; i < neighbor_count; i++) {
        if (neighbors[i].if_id != iface->id ||
            neighbors[i].state != LIBOSPF_NEIGHBOR_FULL)
            continue;
        full_neighbor_seen = 1;
        if (iface->config.type == LIBOSPF_IF_POINT_TO_POINT ||
            iface->config.type == LIBOSPF_IF_VIRTUAL_LINK)
            link_count++;
    }
    if ((iface->config.type == LIBOSPF_IF_BROADCAST ||
         iface->config.type == LIBOSPF_IF_NBMA) &&
        iface->state == LIBOSPF_INTERFACE_DR && full_neighbor_seen)
        link_count = 1;

    if (link_count >
        (UINT16_MAX - OSPF_V3_LSA_HEADER_LEN -
         OSPF_V3_ROUTER_LSA_BASE_BODY_LEN) /
            OSPF_V3_ROUTER_LSA_LINK_BODY_LEN)
        return LIBOSPF_ERR_INVALID;

    body_len = OSPF_V3_ROUTER_LSA_BASE_BODY_LEN +
               link_count * OSPF_V3_ROUTER_LSA_LINK_BODY_LEN;
    body = libospf_calloc(body_len, sizeof(*body));
    if (body == NULL)
        return LIBOSPF_ERR_NOMEM;

    offset = OSPF_V3_ROUTER_LSA_BASE_BODY_LEN;
    for (size_t i = 0; i < neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &neighbors[i];

        if (neighbor->if_id != iface->id ||
            neighbor->state != LIBOSPF_NEIGHBOR_FULL)
            continue;

        if (iface->config.type == LIBOSPF_IF_POINT_TO_POINT ||
            iface->config.type == LIBOSPF_IF_VIRTUAL_LINK) {
            write_v3_router_link(body + offset, OSPF_V3_ROUTER_LINK_TYPE_P2P,
                                 v3_interface_cost(iface),
                                 iface->config.interface_id, 0,
                                 neighbor->router_id);
            offset += OSPF_V3_ROUTER_LSA_LINK_BODY_LEN;
        }
    }
    if ((iface->config.type == LIBOSPF_IF_BROADCAST ||
         iface->config.type == LIBOSPF_IF_NBMA) &&
        iface->state == LIBOSPF_INTERFACE_DR && full_neighbor_seen) {
        write_v3_router_link(body + offset, OSPF_V3_ROUTER_LINK_TYPE_TRANSIT,
                             v3_interface_cost(iface),
                             iface->config.interface_id,
                             iface->config.interface_id, router_id);
    }

    libospf_lsa_destroy(lsa);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 0;
    lsa->id = 0;
    lsa->adv_router = router_id;
    lsa->sequence = OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE;
    lsa->raw_type = (uint16_t)(OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_ROUTER);

    return finish_v3_origin_lsa(lsa, body, body_len);
}

static size_t v3_router_lsa_count_area_links(const ospf_engine_impl_t *impl,
                                             uint32_t area_id)
{
    size_t link_count = 0;

    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->config.version != LIBOSPF_VERSION_3 ||
            iface->config.area_id != area_id)
            continue;

        if (iface->config.type == LIBOSPF_IF_BROADCAST ||
            iface->config.type == LIBOSPF_IF_NBMA) {
            uint32_t neighbor_interface_id;
            uint32_t neighbor_router_id;

            if (v3_transit_link_target(impl, iface, &neighbor_interface_id,
                                       &neighbor_router_id))
                link_count++;
            continue;
        }

        for (size_t j = 0; j < impl->neighbor_count; j++) {
            const ospf_neighbor_t *neighbor = &impl->neighbors[j];

            if (neighbor->if_id != iface->id ||
                neighbor->state != LIBOSPF_NEIGHBOR_FULL)
                continue;

            if (iface->config.type == LIBOSPF_IF_POINT_TO_POINT ||
                iface->config.type == LIBOSPF_IF_VIRTUAL_LINK)
                link_count++;
        }
    }

    return link_count;
}

static int v3_router_lsa_area_has_prefix(const ospf_engine_impl_t *impl,
                                         uint32_t area_id)
{
    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->config.version == LIBOSPF_VERSION_3 &&
            iface->config.area_id == area_id &&
            iface->config.ipv6_prefix.family == LIBOSPF_ADDR_FAMILY_IPV6 &&
            iface->config.ipv6_prefix_len != 0u)
            return 1;
    }

    return 0;
}

static libospf_err_t
ospf_origin_build_v3_router_lsa_for_area(const ospf_engine_impl_t *impl,
                                         uint32_t area_id,
                                         libospf_lsa_t *lsa)
{
    uint8_t *body;
    size_t link_count;
    size_t body_len;
    size_t offset;

    if (impl == NULL || lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    link_count = v3_router_lsa_count_area_links(impl, area_id);
    if (link_count >
        (UINT16_MAX - OSPF_V3_LSA_HEADER_LEN -
         OSPF_V3_ROUTER_LSA_BASE_BODY_LEN) /
            OSPF_V3_ROUTER_LSA_LINK_BODY_LEN)
        return LIBOSPF_ERR_INVALID;

    body_len = OSPF_V3_ROUTER_LSA_BASE_BODY_LEN +
               link_count * OSPF_V3_ROUTER_LSA_LINK_BODY_LEN;
    body = libospf_calloc(body_len, sizeof(*body));
    if (body == NULL)
        return LIBOSPF_ERR_NOMEM;

    offset = OSPF_V3_ROUTER_LSA_BASE_BODY_LEN;
    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->config.version != LIBOSPF_VERSION_3 ||
            iface->config.area_id != area_id)
            continue;

        if (iface->config.type == LIBOSPF_IF_BROADCAST ||
            iface->config.type == LIBOSPF_IF_NBMA) {
            uint32_t neighbor_interface_id;
            uint32_t neighbor_router_id;

            if (v3_transit_link_target(impl, iface, &neighbor_interface_id,
                                       &neighbor_router_id)) {
                write_v3_router_link(
                    body + offset, OSPF_V3_ROUTER_LINK_TYPE_TRANSIT,
                    v3_interface_cost(iface), iface->config.interface_id,
                    neighbor_interface_id, neighbor_router_id);
                offset += OSPF_V3_ROUTER_LSA_LINK_BODY_LEN;
            }
            continue;
        }

        for (size_t j = 0; j < impl->neighbor_count; j++) {
            const ospf_neighbor_t *neighbor = &impl->neighbors[j];

            if (neighbor->if_id != iface->id ||
                neighbor->state != LIBOSPF_NEIGHBOR_FULL)
                continue;

            if (iface->config.type == LIBOSPF_IF_POINT_TO_POINT ||
                iface->config.type == LIBOSPF_IF_VIRTUAL_LINK) {
                write_v3_router_link(body + offset,
                                     OSPF_V3_ROUTER_LINK_TYPE_P2P,
                                     v3_interface_cost(iface),
                                     iface->config.interface_id, 0u,
                                     neighbor->router_id);
                offset += OSPF_V3_ROUTER_LSA_LINK_BODY_LEN;
            }
        }
    }

    libospf_lsa_destroy(lsa);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = LIBOSPF_LSA_ROUTER;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 0;
    lsa->id = 0;
    lsa->adv_router = impl->config.router_id;
    lsa->sequence = OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE;
    lsa->raw_type = (uint16_t)(OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_ROUTER);

    return finish_v3_origin_lsa(lsa, body, body_len);
}

libospf_err_t ospf_origin_build_v3_network_lsa(
    uint32_t router_id, const ospf_interface_t *iface,
    const uint32_t *attached_routers, size_t attached_router_count,
    libospf_lsa_t *lsa)
{
    uint8_t *body;
    size_t body_len;

    if (iface == NULL || lsa == NULL ||
        (attached_routers == NULL && attached_router_count != 0))
        return LIBOSPF_ERR_INVALID;
    if (attached_router_count >
        (UINT16_MAX - OSPF_V3_LSA_HEADER_LEN -
         OSPF_V3_NETWORK_LSA_BASE_BODY_LEN) /
            4u)
        return LIBOSPF_ERR_INVALID;

    body_len = OSPF_V3_NETWORK_LSA_BASE_BODY_LEN +
               attached_router_count * 4u;
    body = libospf_calloc(body_len, sizeof(*body));
    if (body == NULL)
        return LIBOSPF_ERR_NOMEM;

    for (size_t i = 0; i < attached_router_count; i++)
        ospf_put_u32(body + OSPF_V3_NETWORK_LSA_BASE_BODY_LEN + i * 4u,
                     attached_routers[i]);

    libospf_lsa_destroy(lsa);
    lsa->version = LIBOSPF_VERSION_3;
    lsa->type = LIBOSPF_LSA_NETWORK;
    lsa->scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa->age = 0;
    lsa->id = iface->config.interface_id;
    lsa->adv_router = router_id;
    lsa->sequence = OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE;
    lsa->raw_type = (uint16_t)(OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_NETWORK);

    return finish_v3_origin_lsa(lsa, body, body_len);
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

libospf_err_t ospf_origin_build_v3_intra_area_prefix_lsa_for_iface(
    uint32_t router_id, const ospf_interface_t *iface, uint16_t ref_raw_type,
    uint32_t ref_lsa_id, uint32_t ref_adv_router, libospf_lsa_t *lsa)
{
    ospf_v3_prefix_spec_t prefix;

    if (iface == NULL || lsa == NULL ||
        iface->config.ipv6_prefix.family != LIBOSPF_ADDR_FAMILY_IPV6 ||
        iface->config.ipv6_prefix_len == 0u ||
        iface->config.ipv6_prefix_len > 128u)
        return LIBOSPF_ERR_INVALID;

    memset(&prefix, 0, sizeof(prefix));
    prefix.length = iface->config.ipv6_prefix_len;
    prefix.options = iface->config.ipv6_prefix_options;
    prefix.metric = iface->config.ipv6_prefix_metric != 0u
                        ? iface->config.ipv6_prefix_metric
                        : v3_interface_cost(iface);
    memcpy(prefix.bytes, iface->config.ipv6_prefix.bytes.ipv6,
           sizeof(prefix.bytes));

    return ospf_origin_build_v3_intra_area_prefix_lsa(
        router_id, iface->config.interface_id, ref_raw_type, ref_lsa_id,
        ref_adv_router, &prefix, 1u, lsa);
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

libospf_err_t ospf_origin_refresh_v2_nssa_default_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *target_iface,
    uint32_t metric)
{
    libospf_external_route_t route;
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || target_iface == NULL || metric > 0x00ffffffu)
        return LIBOSPF_ERR_INVALID;
    if (target_iface->config.version != LIBOSPF_VERSION_2)
        return LIBOSPF_OK;

    memset(&route, 0, sizeof(route));
    route.prefix.family = LIBOSPF_ADDR_FAMILY_IPV4;
    route.metric = metric;

    libospf_lsa_init(&lsa);
    rc = ospf_origin_build_v2_external_lsa(impl->config.router_id, &route,
                                           &lsa);
    if (rc == LIBOSPF_OK) {
        lsa.type = LIBOSPF_LSA_NSSA;
        lsa.raw_type = LIBOSPF_LSA_NSSA;
        lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
        lsa.options = OSPF_V2_OPTION_NP;
        lsa.checksum = 0;
        rc = libospf_lsa_checksum(&lsa, &lsa.checksum);
    }
    if (rc == LIBOSPF_OK)
        rc = install_event_and_flood(impl, target_iface, &lsa);
    libospf_lsa_destroy(&lsa);
    return rc;
}

libospf_err_t ospf_origin_flush_v2_summary_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *target_iface,
    const libospf_lsa_t *existing_lsa)
{
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || target_iface == NULL || existing_lsa == NULL ||
        existing_lsa->version != LIBOSPF_VERSION_2 ||
        existing_lsa->type != LIBOSPF_LSA_SUMMARY)
        return LIBOSPF_ERR_INVALID;

    libospf_lsa_init(&lsa);
    rc = lsa_copy(&lsa, existing_lsa);
    if (rc == LIBOSPF_OK) {
        lsa.age = OSPF_V2_LSA_MAX_AGE;
        rc = install_event_and_flood(impl, target_iface, &lsa);
    }
    libospf_lsa_destroy(&lsa);
    return rc;
}

libospf_err_t ospf_origin_install_translated_v2_nssa_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *origin_iface,
    const libospf_lsa_t *translated_lsa)
{
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || origin_iface == NULL || translated_lsa == NULL ||
        translated_lsa->version != LIBOSPF_VERSION_2 ||
        translated_lsa->type != LIBOSPF_LSA_AS_EXTERNAL)
        return LIBOSPF_ERR_INVALID;

    libospf_lsa_init(&lsa);
    rc = lsa_copy(&lsa, translated_lsa);
    if (rc == LIBOSPF_OK)
        rc = install_event_and_flood(impl, origin_iface, &lsa);
    libospf_lsa_destroy(&lsa);
    return rc;
}

libospf_err_t ospf_origin_flush_v2_external_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *origin_iface,
    const libospf_lsa_t *existing_lsa)
{
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || origin_iface == NULL || existing_lsa == NULL ||
        existing_lsa->version != LIBOSPF_VERSION_2 ||
        existing_lsa->type != LIBOSPF_LSA_AS_EXTERNAL)
        return LIBOSPF_ERR_INVALID;

    libospf_lsa_init(&lsa);
    rc = lsa_copy(&lsa, existing_lsa);
    if (rc == LIBOSPF_OK) {
        lsa.age = OSPF_V2_LSA_MAX_AGE;
        rc = install_event_and_flood(impl, origin_iface, &lsa);
    }
    libospf_lsa_destroy(&lsa);
    return rc;
}

static libospf_err_t refresh_v2_router_lsa_forced(ospf_engine_impl_t *impl,
                                                  int force_min_interval)
{
    uint32_t *areas;
    size_t area_count = 0;
    libospf_err_t rc = LIBOSPF_OK;

    areas = libospf_calloc(impl->interface_count, sizeof(*areas));
    if (areas == NULL && impl->interface_count != 0)
        return LIBOSPF_ERR_NOMEM;

    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];
        const ospf_interface_t *origin_iface = NULL;
        libospf_lsa_t lsa;

        if (iface->config.version != LIBOSPF_VERSION_2 ||
            v2_router_lsa_area_seen(areas, area_count,
                                    iface->config.area_id) ||
            !v2_router_lsa_area_has_origin(impl, iface->config.area_id,
                                           &origin_iface))
            continue;

        areas[area_count++] = iface->config.area_id;
        libospf_lsa_init(&lsa);
        rc = ospf_origin_build_v2_router_lsa_for_area(impl,
                                                      iface->config.area_id,
                                                      &lsa);
        if (rc == LIBOSPF_OK) {
            libospf_lsdb_t *lsdb = origin_lsdb_for_lsa(impl, origin_iface, &lsa);
            const libospf_lsa_t *existing =
                lsdb != NULL ? libospf_lsdb_lookup(
                                    lsdb, lsa.scope, lsa.type, lsa.id,
                                    lsa.adv_router)
                             : NULL;

            if (existing != NULL &&
                existing->sequence == OSPF_V2_ROUTER_LSA_MAX_SEQUENCE) {
                rc = lsa_copy(&lsa, existing);
                if (rc == LIBOSPF_OK)
                    lsa.age = OSPF_V2_LSA_MAX_AGE;
            } else if (!force_min_interval &&
                       self_lsa_min_interval_active(
                           ospf_origin_find_self_lsa(
                               impl, LIBOSPF_LSA_SCOPE_AREA,
                               iface->config.area_id, 0, LIBOSPF_LSA_ROUTER,
                               impl->config.router_id,
                               impl->config.router_id),
                           impl->now_ms)) {
                libospf_lsa_destroy(&lsa);
                continue;
            }
        }
        if (rc == LIBOSPF_OK)
            rc = install_event_and_flood(impl, origin_iface, &lsa);
        libospf_lsa_destroy(&lsa);
        if (rc != LIBOSPF_OK)
            break;
    }

    libospf_free(areas);
    return rc;
}

static libospf_err_t refresh_v2_router_lsa(ospf_engine_impl_t *impl)
{
    return refresh_v2_router_lsa_forced(impl, 0);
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
    libospf_lsdb_t *lsdb;
    uint32_t *routers = NULL;
    size_t router_count = 0;
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL)
        return LIBOSPF_ERR_INVALID;

    if (iface->config.version != LIBOSPF_VERSION_2 ||
        (iface->config.type != LIBOSPF_IF_BROADCAST &&
         iface->config.type != LIBOSPF_IF_NBMA) ||
        iface->state != LIBOSPF_INTERFACE_DR)
        return LIBOSPF_OK;

    libospf_lsa_init(&lsa);
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsdb = origin_lsdb_for_lsa(impl, iface, &lsa);
    if (lsdb == NULL)
        return LIBOSPF_ERR_INVALID;

    existing = libospf_lsdb_lookup(lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                   LIBOSPF_LSA_NETWORK, iface->config.ipv4_addr,
                                   impl->config.router_id);
    if (count_full_neighbors_on_interface(impl, iface->id) == 0) {
        if (existing != NULL)
            return ospf_origin_flush_v2_network_lsa(impl, iface);
        return LIBOSPF_OK;
    }
    if (self_lsa_min_interval_active(
            ospf_origin_find_self_lsa(impl, LIBOSPF_LSA_SCOPE_AREA,
                                      iface->config.area_id, iface->id,
                                      LIBOSPF_LSA_NETWORK,
                                      iface->config.ipv4_addr,
                                      impl->config.router_id),
            impl->now_ms))
        return LIBOSPF_OK;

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

libospf_err_t ospf_origin_refresh_v3_network_lsa(ospf_engine_impl_t *impl,
                                                 const ospf_interface_t *iface)
{
    uint32_t *routers = NULL;
    size_t router_count = 0;
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL)
        return LIBOSPF_ERR_INVALID;

    if (iface->config.version != LIBOSPF_VERSION_3 ||
        (iface->config.type != LIBOSPF_IF_BROADCAST &&
         iface->config.type != LIBOSPF_IF_NBMA))
        return LIBOSPF_OK;

    if (iface->state != LIBOSPF_INTERFACE_DR ||
        count_full_neighbors_on_interface(impl, iface->id) == 0)
        return ospf_origin_flush_v3_network_lsa(impl, iface);

    rc = collect_attached_routers(impl, iface, &routers, &router_count);
    if (rc != LIBOSPF_OK)
        return rc;

    libospf_lsa_init(&lsa);
    rc = ospf_origin_build_v3_network_lsa(impl->config.router_id, iface,
                                          routers, router_count, &lsa);
    libospf_free(routers);
    if (rc != LIBOSPF_OK)
        return rc;

    if (self_lsa_min_interval_active_for_lsa(impl, iface, &lsa)) {
        libospf_lsa_destroy(&lsa);
        return LIBOSPF_OK;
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
            (iface->config.type == LIBOSPF_IF_BROADCAST ||
         iface->config.type == LIBOSPF_IF_NBMA) &&
            iface->state == LIBOSPF_INTERFACE_DR)
            iface->pending_v2_network_lsa_refresh = 1;
        return rc;
    }

    iface->pending_v2_network_lsa_refresh = 0;
    if (iface->config.version == LIBOSPF_VERSION_2 &&
        (iface->config.type == LIBOSPF_IF_BROADCAST ||
         iface->config.type == LIBOSPF_IF_NBMA) &&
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
    libospf_lsdb_t *lsdb;
    libospf_lsa_t lsa;
    uint32_t *routers = NULL;
    size_t router_count = 0;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL)
        return LIBOSPF_ERR_INVALID;

    if (iface->config.version != LIBOSPF_VERSION_2 ||
        (iface->config.type != LIBOSPF_IF_BROADCAST &&
         iface->config.type != LIBOSPF_IF_NBMA))
        return LIBOSPF_OK;

    libospf_lsa_init(&lsa);
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsdb = origin_lsdb_for_lsa(impl, iface, &lsa);
    if (lsdb == NULL)
        return LIBOSPF_ERR_INVALID;

    existing = libospf_lsdb_lookup(lsdb, LIBOSPF_LSA_SCOPE_AREA,
                                   LIBOSPF_LSA_NETWORK, iface->config.ipv4_addr,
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

libospf_err_t ospf_origin_flush_v3_network_lsa(ospf_engine_impl_t *impl,
                                               const ospf_interface_t *iface)
{
    const libospf_lsa_t *existing;
    libospf_lsdb_t *lsdb;
    libospf_lsa_t key;
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL)
        return LIBOSPF_ERR_INVALID;
    if (iface->config.version != LIBOSPF_VERSION_3)
        return LIBOSPF_OK;

    libospf_lsa_init(&key);
    key.version = LIBOSPF_VERSION_3;
    key.type = LIBOSPF_LSA_NETWORK;
    key.scope = LIBOSPF_LSA_SCOPE_AREA;
    key.raw_type = (uint16_t)(OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_NETWORK);
    lsdb = origin_lsdb_for_lsa(impl, iface, &key);
    if (lsdb == NULL)
        return LIBOSPF_ERR_INVALID;

    existing = libospf_lsdb_lookup_raw_type(
        lsdb, LIBOSPF_LSA_SCOPE_AREA, key.raw_type, iface->config.interface_id,
        impl->config.router_id);
    if (existing == NULL)
        return LIBOSPF_OK;

    libospf_lsa_init(&lsa);
    rc = lsa_copy(&lsa, existing);
    if (rc == LIBOSPF_OK) {
        lsa.age = OSPF_V2_LSA_MAX_AGE;
        rc = install_event_and_flood(impl, iface, &lsa);
    }
    libospf_lsa_destroy(&lsa);
    return rc;
}

libospf_err_t ospf_origin_flush_v3_intra_area_prefix_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface)
{
    const libospf_lsa_t *existing;
    libospf_lsdb_t *lsdb;
    libospf_lsa_t key;
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL)
        return LIBOSPF_ERR_INVALID;
    if (iface->config.version != LIBOSPF_VERSION_3)
        return LIBOSPF_OK;

    libospf_lsa_init(&key);
    key.version = LIBOSPF_VERSION_3;
    key.type = LIBOSPF_LSA_V3_INTRA_AREA_PREFIX;
    key.scope = LIBOSPF_LSA_SCOPE_AREA;
    key.raw_type = (uint16_t)(OSPF_V3_LSA_SCOPE_AREA |
                              LIBOSPF_LSA_V3_INTRA_AREA_PREFIX);
    lsdb = origin_lsdb_for_lsa(impl, iface, &key);
    if (lsdb == NULL)
        return LIBOSPF_ERR_INVALID;

    existing = libospf_lsdb_lookup_raw_type(
        lsdb, LIBOSPF_LSA_SCOPE_AREA, key.raw_type, iface->config.interface_id,
        impl->config.router_id);
    if (existing == NULL)
        return LIBOSPF_OK;

    libospf_lsa_init(&lsa);
    rc = lsa_copy(&lsa, existing);
    if (rc == LIBOSPF_OK) {
        lsa.age = OSPF_V2_LSA_MAX_AGE;
        rc = install_event_and_flood(impl, iface, &lsa);
    }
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
            (iface->config.type == LIBOSPF_IF_BROADCAST ||
         iface->config.type == LIBOSPF_IF_NBMA) &&
            iface->state != LIBOSPF_INTERFACE_DR)
            iface->pending_v2_network_lsa_flush = 1;
        return rc;
    }

    iface->pending_v2_network_lsa_flush = 0;
    if (iface->config.version == LIBOSPF_VERSION_2 &&
        (iface->config.type == LIBOSPF_IF_BROADCAST ||
         iface->config.type == LIBOSPF_IF_NBMA) &&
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

libospf_err_t ospf_origin_refresh_v3_router_lsa(ospf_engine_impl_t *impl)
{
    uint32_t *areas;
    size_t area_count = 0;
    libospf_err_t rc;

    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

    areas = libospf_calloc(impl->interface_count, sizeof(*areas));
    if (areas == NULL && impl->interface_count != 0)
        return LIBOSPF_ERR_NOMEM;

    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];
        const libospf_lsa_t *existing;
        libospf_lsa_t key;
        libospf_lsa_t lsa;
        libospf_lsdb_t *lsdb;

        if (iface->config.version != LIBOSPF_VERSION_3)
            continue;
        if (v2_router_lsa_area_seen(areas, area_count,
                                    iface->config.area_id))
            continue;

        libospf_lsa_init(&key);
        key.version = LIBOSPF_VERSION_3;
        key.type = LIBOSPF_LSA_ROUTER;
        key.scope = LIBOSPF_LSA_SCOPE_AREA;
        key.raw_type = (uint16_t)(OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_ROUTER);
        lsdb = origin_lsdb_for_lsa(impl, iface, &key);
        if (lsdb == NULL)
            return LIBOSPF_ERR_INVALID;
        existing = libospf_lsdb_lookup_raw_type(
            lsdb, LIBOSPF_LSA_SCOPE_AREA, key.raw_type, 0u,
            impl->config.router_id);
        if (v3_router_lsa_count_area_links(impl, iface->config.area_id) == 0 &&
            !v3_router_lsa_area_has_prefix(impl, iface->config.area_id) &&
            existing == NULL)
            continue;

        areas[area_count++] = iface->config.area_id;
        libospf_lsa_init(&lsa);
        rc = ospf_origin_build_v3_router_lsa_for_area(
            impl, iface->config.area_id, &lsa);
        if (rc != LIBOSPF_OK) {
            libospf_free(areas);
            return rc;
        }
        if (self_lsa_min_interval_active_for_lsa(impl, iface, &lsa)) {
            libospf_lsa_destroy(&lsa);
            continue;
        }
        rc = install_event_and_flood(impl, iface, &lsa);
        libospf_lsa_destroy(&lsa);
        if (rc != LIBOSPF_OK) {
            libospf_free(areas);
            return rc;
        }
    }

    libospf_free(areas);
    return LIBOSPF_OK;
}

static libospf_err_t refresh_v3_network_lsas(ospf_engine_impl_t *impl)
{
    libospf_err_t rc;

    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->config.version != LIBOSPF_VERSION_3 ||
            (iface->config.type != LIBOSPF_IF_BROADCAST &&
             iface->config.type != LIBOSPF_IF_NBMA))
            continue;

        rc = ospf_origin_refresh_v3_network_lsa(impl, iface);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

static libospf_err_t refresh_v3_intra_area_prefix_lsas(
    ospf_engine_impl_t *impl)
{
    libospf_err_t rc;

    for (size_t i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];
        uint16_t ref_raw_type;
        uint32_t ref_lsa_id;
        uint32_t ref_adv_router;
        libospf_lsa_t lsa;

        if (iface->config.version != LIBOSPF_VERSION_3 ||
            iface->config.ipv6_prefix.family != LIBOSPF_ADDR_FAMILY_IPV6 ||
            iface->config.ipv6_prefix_len == 0u)
            continue;

        if (iface->config.ipv6_prefix_len > 128u)
            return LIBOSPF_ERR_INVALID;

        if ((iface->config.type == LIBOSPF_IF_BROADCAST ||
             iface->config.type == LIBOSPF_IF_NBMA) &&
            iface->state == LIBOSPF_INTERFACE_DR &&
            count_full_neighbors_on_interface(impl, iface->id) != 0) {
            ref_raw_type =
                (uint16_t)(OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_NETWORK);
            ref_lsa_id = iface->config.interface_id;
            ref_adv_router = impl->config.router_id;
        } else {
            ref_raw_type =
                (uint16_t)(OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_ROUTER);
            ref_lsa_id = 0u;
            ref_adv_router = impl->config.router_id;
        }

        libospf_lsa_init(&lsa);
        rc = ospf_origin_build_v3_intra_area_prefix_lsa_for_iface(
            impl->config.router_id, iface, ref_raw_type, ref_lsa_id,
            ref_adv_router, &lsa);
        if (rc != LIBOSPF_OK)
            return rc;

        if (self_lsa_min_interval_active_for_lsa(impl, iface, &lsa)) {
            libospf_lsa_destroy(&lsa);
            continue;
        }

        rc = install_event_and_flood(impl, iface, &lsa);
        libospf_lsa_destroy(&lsa);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

libospf_err_t ospf_origin_refresh_due_self_lsas(ospf_engine_impl_t *impl,
                                                uint64_t now_ms)
{
    libospf_err_t rc;

    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

    for (size_t i = 0; i < impl->self_lsa_count; i++) {
        ospf_self_lsa_t self = impl->self_lsas[i];

        if (self.refresh_deadline_ms == 0u ||
            self.refresh_deadline_ms > now_ms)
            continue;

        if (self.scope == LIBOSPF_LSA_SCOPE_AREA &&
            self.key.raw_type == LIBOSPF_LSA_ROUTER) {
            rc = refresh_v2_router_lsa(impl);
            if (rc != LIBOSPF_OK)
                return rc;
        } else if (self.scope == LIBOSPF_LSA_SCOPE_AREA &&
                   self.key.raw_type == LIBOSPF_LSA_NETWORK) {
            ospf_interface_t *iface = NULL;

            for (size_t j = 0; j < impl->interface_count; j++) {
                if (impl->interfaces[j].id == self.if_id) {
                    iface = &impl->interfaces[j];
                    break;
                }
            }
            if (iface == NULL)
                continue;

            rc = ospf_origin_refresh_v2_network_lsa_with_retry(impl, iface);
            if (rc != LIBOSPF_OK)
                return rc;
        } else if (self.scope == LIBOSPF_LSA_SCOPE_AREA &&
                   self.key.raw_type ==
                       (OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_ROUTER)) {
            rc = ospf_origin_refresh_v3_router_lsa(impl);
            if (rc != LIBOSPF_OK)
                return rc;
        } else if (self.scope == LIBOSPF_LSA_SCOPE_AREA &&
                   self.key.raw_type ==
                       (OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_NETWORK)) {
            ospf_interface_t *iface = NULL;

            for (size_t j = 0; j < impl->interface_count; j++) {
                if (impl->interfaces[j].id == self.if_id) {
                    iface = &impl->interfaces[j];
                    break;
                }
            }
            if (iface == NULL)
                continue;

            rc = ospf_origin_refresh_v3_network_lsa(impl, iface);
            if (rc != LIBOSPF_OK)
                return rc;
        } else if (self.scope == LIBOSPF_LSA_SCOPE_LINK &&
                   self.key.raw_type == LIBOSPF_LSA_V3_LINK) {
            rc = refresh_v3_link_lsas(impl);
            if (rc != LIBOSPF_OK)
                return rc;
        } else if (self.scope == LIBOSPF_LSA_SCOPE_AREA &&
                   self.key.raw_type ==
                       (OSPF_V3_LSA_SCOPE_AREA |
                        LIBOSPF_LSA_V3_INTRA_AREA_PREFIX)) {
            rc = refresh_v3_intra_area_prefix_lsas(impl);
            if (rc != LIBOSPF_OK)
                return rc;
        }

        if (i < impl->self_lsa_count &&
            self_lsa_matches(&impl->self_lsas[i], self.scope, self.area_id,
                             self.if_id, self.key.raw_type, self.key.id,
                             self.key.adv_router) &&
            impl->self_lsas[i].refresh_deadline_ms <= now_ms) {
            uint64_t min_deadline =
                self_lsa_min_interval_deadline(&impl->self_lsas[i]);

            impl->self_lsas[i].refresh_deadline_ms =
                min_deadline > now_ms
                    ? min_deadline
                    : origin_saturating_add_u64(now_ms,
                                                OSPF_LS_REFRESH_TIME_MS);
        }
    }

    return LIBOSPF_OK;
}

libospf_err_t ospf_origin_fight_back_v2_self_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    const libospf_lsa_t *received)
{
    libospf_lsa_t lsa;
    uint32_t sequence;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL || received == NULL)
        return LIBOSPF_ERR_INVALID;
    if (received->version != LIBOSPF_VERSION_2 ||
        received->adv_router != impl->config.router_id ||
        received->sequence == OSPF_V2_ROUTER_LSA_MAX_SEQUENCE)
        return LIBOSPF_OK;

    sequence = received->sequence + 1u;
    libospf_lsa_init(&lsa);
    if (received->type == LIBOSPF_LSA_ROUTER) {
        rc = ospf_origin_build_v2_router_lsa_for_area(impl,
                                                      iface->config.area_id,
                                                      &lsa);
    } else if (received->type == LIBOSPF_LSA_NETWORK) {
        uint32_t *routers = NULL;
        size_t router_count = 0;

        rc = collect_attached_routers(impl, iface, &routers, &router_count);
        if (rc == LIBOSPF_OK) {
            rc = ospf_origin_build_v2_network_lsa(
                impl->config.router_id, received->id, iface->config.ipv4_mask,
                routers, router_count, &lsa);
        }
        libospf_free(routers);
    } else {
        return LIBOSPF_OK;
    }
    if (rc == LIBOSPF_OK)
        rc = install_event_and_flood_with_sequence(impl, iface, &lsa, sequence,
                                                  1);
    libospf_lsa_destroy(&lsa);
    return rc;
}

libospf_err_t ospf_origin_flush_received_v2_self_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    const libospf_lsa_t *received)
{
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL || received == NULL)
        return LIBOSPF_ERR_INVALID;
    if (received->version != LIBOSPF_VERSION_2 ||
        received->adv_router != impl->config.router_id)
        return LIBOSPF_OK;

    libospf_lsa_init(&lsa);
    rc = lsa_copy(&lsa, received);
    if (rc == LIBOSPF_OK) {
        lsa.age = OSPF_V2_LSA_MAX_AGE;
        rc = install_event_and_flood_with_sequence(impl, iface, &lsa,
                                                  received->sequence, 1);
    }
    libospf_lsa_destroy(&lsa);
    return rc;
}

libospf_err_t ospf_origin_fight_back_v3_self_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    const libospf_lsa_t *received)
{
    libospf_lsa_t lsa;
    uint32_t sequence;
    libospf_err_t rc = LIBOSPF_OK;

    if (impl == NULL || iface == NULL || received == NULL)
        return LIBOSPF_ERR_INVALID;
    if (received->version != LIBOSPF_VERSION_3 ||
        received->adv_router != impl->config.router_id ||
        received->sequence == OSPF_V2_ROUTER_LSA_MAX_SEQUENCE)
        return LIBOSPF_OK;

    sequence = received->sequence + 1u;
    libospf_lsa_init(&lsa);
    if (received->type == LIBOSPF_LSA_ROUTER) {
        rc = ospf_origin_build_v3_router_lsa(
            impl->config.router_id, iface, impl->neighbors,
            impl->neighbor_count, &lsa);
    } else if (received->type == LIBOSPF_LSA_NETWORK) {
        rc = ospf_origin_build_v3_network_lsa(impl->config.router_id, iface,
                                             NULL, 0u, &lsa);
    } else if (received->type == LIBOSPF_LSA_V3_LINK) {
        if (iface->config.tx_src.family != LIBOSPF_ADDR_FAMILY_IPV6)
            rc = LIBOSPF_ERR_INVALID;
        else
            rc = ospf_origin_build_v3_link_lsa(
                impl->config.router_id, iface->config.interface_id,
                iface->config.priority, 0u, iface->config.tx_src.bytes.ipv6,
                NULL, 0u, &lsa);
    } else if (received->type == LIBOSPF_LSA_V3_INTRA_AREA_PREFIX) {
        rc = ospf_origin_build_v3_intra_area_prefix_lsa_for_iface(
            impl->config.router_id, iface,
            (uint16_t)(OSPF_V3_LSA_SCOPE_AREA | LIBOSPF_LSA_ROUTER), 0u,
            impl->config.router_id, &lsa);
    } else {
        return LIBOSPF_OK;
    }

    if (rc == LIBOSPF_OK)
        rc = install_event_and_flood_with_sequence(impl, iface, &lsa,
                                                  sequence, 1);
    libospf_lsa_destroy(&lsa);
    return rc;
}

libospf_err_t ospf_origin_flush_received_v3_self_lsa(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    const libospf_lsa_t *received)
{
    libospf_lsa_t lsa;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL || received == NULL)
        return LIBOSPF_ERR_INVALID;
    if (received->version != LIBOSPF_VERSION_3 ||
        received->adv_router != impl->config.router_id)
        return LIBOSPF_OK;

    libospf_lsa_init(&lsa);
    rc = lsa_copy(&lsa, received);
    if (rc == LIBOSPF_OK) {
        lsa.age = OSPF_V2_LSA_MAX_AGE;
        rc = install_event_and_flood_with_sequence(impl, iface, &lsa,
                                                  received->sequence, 1);
    }
    libospf_lsa_destroy(&lsa);
    return rc;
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

        if (self_lsa_min_interval_active_for_lsa(impl, iface, &lsa)) {
            libospf_lsa_destroy(&lsa);
            continue;
        }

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

    rc = ospf_origin_refresh_v3_router_lsa(impl);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = refresh_v3_network_lsas(impl);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = refresh_v3_link_lsas(impl);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = refresh_v3_intra_area_prefix_lsas(impl);
    if (rc != LIBOSPF_OK)
        return rc;

    return LIBOSPF_OK;
}
