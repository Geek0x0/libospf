#include <libospf/alloc.h>
#include <libospf/event.h>
#include <libospf/packet.h>

#include "internal.h"

#include <string.h>

#define OSPF_V2_ROUTER_LSA_BODY_LEN 28u
#define OSPF_V2_ROUTER_LSA_WIRE_LEN 48u
#define OSPF_V2_ROUTER_LSA_INITIAL_SEQUENCE 0x80000001u
#define OSPF_V2_ROUTER_LSA_MAX_SEQUENCE 0x7fffffffu
#define OSPF_V2_P2P_DEFAULT_COST 10u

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

static libospf_err_t enqueue_lsa_event(ospf_engine_impl_t *impl,
                                       libospf_event_type_t type,
                                       libospf_if_id_t if_id,
                                       const libospf_lsa_t *lsa)
{
    libospf_event_t *event;
    libospf_err_t rc;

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

    rc = ospf_queue_push(impl->events, event);
    if (rc != LIBOSPF_OK) {
        libospf_event_destroy(event);
        libospf_free(event);
    }
    return rc;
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
    libospf_outgoing_t out;
    size_t written = 0;
    libospf_err_t rc;

    memset(&out, 0, sizeof(out));
    libospf_packet_init(&update);
    update.version = LIBOSPF_VERSION_2;
    update.type = LIBOSPF_PACKET_LS_UPDATE;
    update.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    update.header.router_id = impl->config.router_id;
    update.header.area_id = iface->config.area_id;
    update.body.ls_update.lsa_count = 1;
    update.body.ls_update.lsas = (libospf_lsa_t *)lsa;

    out.if_id = iface->id;
    out.ttl = 1;
    out.dst.family = LIBOSPF_ADDR_FAMILY_IPV4;
    out.dst.bytes.ipv4[0] = 224;
    out.dst.bytes.ipv4[3] = 5;
    out.data = libospf_malloc(LIBOSPF_MAX_PACKET_LEN);
    if (out.data == NULL) {
        update.body.ls_update.lsas = NULL;
        update.body.ls_update.lsa_count = 0;
        libospf_packet_destroy(&update);
        return LIBOSPF_ERR_NOMEM;
    }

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

libospf_err_t ospf_origin_refresh_self_lsas(ospf_engine_impl_t *impl)
{
    const ospf_interface_t *origin_iface = NULL;
    const ospf_neighbor_t *origin_neighbor = NULL;
    const libospf_lsa_t *existing;
    libospf_lsa_t lsa;
    libospf_event_type_t event_type;
    uint32_t stub_network;
    size_t i;
    libospf_err_t rc;

    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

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

    existing = libospf_lsdb_lookup(&impl->lsdb, lsa.scope, lsa.type, lsa.id,
                                   lsa.adv_router);
    if (existing != NULL &&
        !origin_next_sequence(existing->sequence, &lsa.sequence)) {
        /* Proper MaxSequenceNumber handling needs a MaxAge flush before wrap. */
        libospf_lsa_destroy(&lsa);
        return LIBOSPF_OK;
    }

    event_type = existing == NULL ? LIBOSPF_EVENT_LSA_INSTALLED
                                  : LIBOSPF_EVENT_LSA_REPLACED;
    if (existing != NULL) {
        lsa.checksum = 0;
        rc = libospf_lsa_checksum(&lsa, &lsa.checksum);
        if (rc != LIBOSPF_OK) {
            libospf_lsa_destroy(&lsa);
            return rc;
        }
    }

    rc = libospf_lsdb_install(&impl->lsdb, &lsa);
    if (rc != LIBOSPF_OK) {
        libospf_lsa_destroy(&lsa);
        return rc;
    }

    rc = enqueue_lsa_event(impl, event_type, origin_iface->id, &lsa);
    if (rc != LIBOSPF_OK) {
        libospf_lsa_destroy(&lsa);
        return rc;
    }

    for (i = 0; i < impl->interface_count; i++) {
        const ospf_interface_t *iface = &impl->interfaces[i];

        if (iface->config.version != LIBOSPF_VERSION_2 ||
            iface->config.area_id != origin_iface->config.area_id ||
            !interface_has_exchange_neighbor(impl, iface->id))
            continue;

        rc = queue_lsa_update(impl, iface, &lsa);
        if (rc != LIBOSPF_OK) {
            libospf_lsa_destroy(&lsa);
            return rc;
        }
    }

    libospf_lsa_destroy(&lsa);
    return LIBOSPF_OK;
}
