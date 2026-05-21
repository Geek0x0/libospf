#include <libospf/engine.h>
#include <libospf/auth.h>
#include <libospf/packet.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

#define OSPF_DEFAULT_MIN_LS_ARRIVAL_MS 1000u
#define OSPF_DELAYED_ACK_MS 1000u
#define OSPF_LSA_HEADER_LEN 20u
#define OSPF_LSA_MAX_AGE 3600u

static uint64_t saturating_add_u64(uint64_t a, uint64_t b)
{
    if (UINT64_MAX - a < b)
        return UINT64_MAX;

    return a + b;
}

static void free_event_item(void *item)
{
    libospf_event_t *event = item;

    libospf_event_destroy(event);
    libospf_free(event);
}

static void free_outgoing_item(void *item)
{
    libospf_outgoing_t *out = item;

    libospf_outgoing_destroy(out);
    libospf_free(out);
}

static int valid_version_mode(libospf_engine_version_mode_t mode)
{
    return mode == LIBOSPF_ENGINE_VERSION_2 ||
           mode == LIBOSPF_ENGINE_VERSION_3 ||
           mode == LIBOSPF_ENGINE_VERSION_DUAL;
}

static int engine_allows_version(const ospf_engine_impl_t *impl,
                                 libospf_version_t version)
{
    if (impl->config.version_mode == LIBOSPF_ENGINE_VERSION_DUAL)
        return 1;

    if (impl->config.version_mode == LIBOSPF_ENGINE_VERSION_2)
        return version == LIBOSPF_VERSION_2;

    return version == LIBOSPF_VERSION_3;
}

static int valid_interface_version(libospf_version_t version)
{
    return version == LIBOSPF_VERSION_2 || version == LIBOSPF_VERSION_3;
}

static int valid_interface_type(libospf_interface_type_t type)
{
    return type == LIBOSPF_IF_BROADCAST ||
           type == LIBOSPF_IF_POINT_TO_POINT || type == LIBOSPF_IF_NBMA ||
           type == LIBOSPF_IF_POINT_TO_MULTIPOINT ||
           type == LIBOSPF_IF_VIRTUAL_LINK;
}

static int ospfv3_addr_is_link_local(const libospf_addr_t *addr)
{
    if (addr == NULL || addr->family != LIBOSPF_ADDR_FAMILY_IPV6)
        return 0;
    return addr->bytes.ipv6[0] == 0xfe &&
           (addr->bytes.ipv6[1] & 0xc0u) == 0x80u;
}

static int valid_ospfv3_tx_src(const libospf_addr_t *addr)
{
    return ospfv3_addr_is_link_local(addr);
}

static int rx_meta_link_scope_valid(const ospf_interface_t *iface,
                                    const libospf_rx_meta_t *meta)
{
    if (iface == NULL || meta == NULL)
        return 0;
    if (meta->ttl != 1u)
        return 0;
    if (iface->config.version == LIBOSPF_VERSION_3 &&
        !ospfv3_addr_is_link_local(&meta->src))
        return 0;
    return 1;
}

static int interface_config_valid(const libospf_interface_config_t *cfg)
{
    if (cfg == NULL)
        return 0;

    if (!valid_interface_version(cfg->version) ||
        !valid_interface_type(cfg->type))
        return 0;

    if (cfg->cost > UINT16_MAX)
        return 0;
    if (cfg->ipv6_prefix.family != 0 &&
        cfg->ipv6_prefix.family != LIBOSPF_ADDR_FAMILY_IPV6)
        return 0;
    if (cfg->ipv6_prefix_len > 128u)
        return 0;

    if (cfg->version == LIBOSPF_VERSION_3)
        return valid_ospfv3_tx_src(&cfg->tx_src);

    return 1;
}

static ospf_interface_t *find_interface(ospf_engine_impl_t *impl,
                                        libospf_if_id_t if_id)
{
    size_t i;

    for (i = 0; i < impl->interface_count; i++) {
        if (impl->interfaces[i].id == if_id)
            return &impl->interfaces[i];
    }

    return NULL;
}

static ospf_neighbor_t *find_neighbor(ospf_engine_impl_t *impl,
                                      libospf_if_id_t if_id,
                                      uint32_t router_id)
{
    size_t i;

    for (i = 0; i < impl->neighbor_count; i++) {
        if (impl->neighbors[i].if_id == if_id &&
            impl->neighbors[i].router_id == router_id)
            return &impl->neighbors[i];
    }

    return NULL;
}

static libospf_lsdb_t *engine_lsdb_for_lsa(ospf_engine_impl_t *impl,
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

static const libospf_lsdb_t *engine_lsdb_for_lsa_const(
    const ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    const libospf_lsa_t *lsa)
{
    const ospf_area_t *area;

    if (impl == NULL || lsa == NULL)
        return NULL;
    if (lsa->scope == LIBOSPF_LSA_SCOPE_AS)
        return &impl->as_lsdb;
    if (lsa->scope == LIBOSPF_LSA_SCOPE_LINK && iface != NULL)
        return &iface->link_lsdb;
    if (iface == NULL)
        return NULL;

    area = ospf_area_find_const(impl, iface->config.area_id);
    return area != NULL ? &area->lsdb : NULL;
}

static uint32_t engine_lsa_raw_type_key(const libospf_lsa_t *lsa)
{
    uint32_t scope_bits;

    if (lsa->raw_type != 0u)
        return lsa->raw_type;
    if (lsa->version != LIBOSPF_VERSION_3)
        return (uint32_t)lsa->type;

    switch (lsa->scope) {
    case LIBOSPF_LSA_SCOPE_LINK:
        scope_bits = 0x0000u;
        break;
    case LIBOSPF_LSA_SCOPE_AREA:
        scope_bits = 0x2000u;
        break;
    case LIBOSPF_LSA_SCOPE_AS:
    default:
        scope_bits = 0x4000u;
        break;
    }

    return scope_bits | (uint32_t)lsa->type;
}

static libospf_err_t age_lsdb_collection(ospf_engine_impl_t *impl,
                                         uint16_t seconds)
{
    libospf_err_t rc;

    for (size_t i = 0; i < impl->area_count; i++) {
        rc = libospf_lsdb_age(&impl->areas[i].lsdb, seconds);
        if (rc != LIBOSPF_OK)
            return rc;
    }
    for (size_t i = 0; i < impl->interface_count; i++) {
        rc = libospf_lsdb_age(&impl->interfaces[i].link_lsdb, seconds);
        if (rc != LIBOSPF_OK)
            return rc;
    }
    return libospf_lsdb_age(&impl->as_lsdb, seconds);
}

static int engine_has_retransmission_for_key(const ospf_engine_impl_t *impl,
                                             const libospf_lsa_t *lsa)
{
    uint32_t raw_type;

    if (impl == NULL || lsa == NULL)
        return 0;

    raw_type = engine_lsa_raw_type_key(lsa);
    for (size_t i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        for (size_t j = 0; j < neighbor->retrans_count; j++) {
            const ospf_retrans_entry_t *entry = &neighbor->retransmissions[j];

            if (entry->key.raw_type == raw_type && entry->key.id == lsa->id &&
                entry->key.adv_router == lsa->adv_router)
                return 1;
        }
    }

    return 0;
}

static libospf_err_t remove_maxage_without_retransmissions(libospf_lsdb_t *db,
                                                           ospf_engine_impl_t *impl)
{
    libospf_lsdb_snapshot_t snapshot = {0};
    libospf_err_t rc;

    rc = libospf_lsdb_snapshot(db, &snapshot);
    if (rc != LIBOSPF_OK)
        return rc;

    for (size_t i = 0; i < snapshot.count; i++) {
        const libospf_lsa_t *lsa = snapshot.items[i];
        uint32_t raw_type;

        if (lsa->age != OSPF_LSA_MAX_AGE ||
            engine_has_retransmission_for_key(impl, lsa))
            continue;

        raw_type = engine_lsa_raw_type_key(lsa);
        rc = libospf_lsdb_remove(db, lsa->scope, raw_type, lsa->id,
                                 lsa->adv_router);
        if (rc != LIBOSPF_OK && rc != LIBOSPF_ERR_NOT_FOUND)
            break;
        rc = LIBOSPF_OK;
    }

    libospf_lsdb_snapshot_destroy(&snapshot);
    return rc;
}

static libospf_err_t remove_maxage_collection(ospf_engine_impl_t *impl)
{
    libospf_err_t rc;

    for (size_t i = 0; i < impl->area_count; i++) {
        rc = remove_maxage_without_retransmissions(&impl->areas[i].lsdb, impl);
        if (rc != LIBOSPF_OK)
            return rc;
    }
    for (size_t i = 0; i < impl->interface_count; i++) {
        rc = remove_maxage_without_retransmissions(
            &impl->interfaces[i].link_lsdb, impl);
        if (rc != LIBOSPF_OK)
            return rc;
    }
    return remove_maxage_without_retransmissions(&impl->as_lsdb, impl);
}

static libospf_err_t engine_age_lsas(ospf_engine_impl_t *impl,
                                     uint64_t now_ms)
{
    uint64_t delta_ms;
    uint16_t seconds;
    libospf_err_t rc;

    if (impl->last_lsa_age_ms == 0u) {
        impl->last_lsa_age_ms = now_ms;
        return LIBOSPF_OK;
    }
    if (now_ms <= impl->last_lsa_age_ms)
        return LIBOSPF_OK;

    delta_ms = now_ms - impl->last_lsa_age_ms;
    seconds = (uint16_t)(delta_ms / 1000u);
    if (seconds == 0u)
        return LIBOSPF_OK;

    impl->last_lsa_age_ms += (uint64_t)seconds * 1000u;
    rc = age_lsdb_collection(impl, seconds);
    if (rc != LIBOSPF_OK)
        return rc;

    return remove_maxage_collection(impl);
}

static int neighbor_state_at_least(const ospf_engine_impl_t *impl,
                                   libospf_if_id_t if_id, uint32_t router_id,
                                   libospf_neighbor_state_t state)
{
    size_t i;

    for (i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id == if_id && neighbor->router_id == router_id)
            return neighbor->state >= state;
    }

    return 0;
}

static void arrival_owner_for_lsa(const ospf_interface_t *iface,
                                  const libospf_lsa_t *lsa,
                                  uint32_t *area_id, libospf_if_id_t *if_id)
{
    *area_id = 0;
    *if_id = 0;
    if (lsa->scope == LIBOSPF_LSA_SCOPE_AREA && iface != NULL)
        *area_id = iface->config.area_id;
    if (lsa->scope == LIBOSPF_LSA_SCOPE_LINK && iface != NULL)
        *if_id = iface->id;
}

static int lsa_arrival_entry_matches(const ospf_lsa_arrival_entry_t *entry,
                                     const libospf_lsa_t *lsa,
                                     uint32_t area_id,
                                     libospf_if_id_t if_id)
{
    return entry->scope == lsa->scope && entry->area_id == area_id &&
           entry->if_id == if_id && entry->key.raw_type == lsa->raw_type &&
           entry->key.id == lsa->id &&
           entry->key.adv_router == lsa->adv_router;
}

static ospf_lsa_arrival_entry_t *find_lsa_arrival_entry(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    const libospf_lsa_t *lsa)
{
    uint32_t area_id;
    libospf_if_id_t if_id;
    size_t i;

    arrival_owner_for_lsa(iface, lsa, &area_id, &if_id);
    for (i = 0; i < impl->lsa_arrival_count; i++) {
        if (lsa_arrival_entry_matches(&impl->lsa_arrivals[i], lsa, area_id,
                                      if_id))
            return &impl->lsa_arrivals[i];
    }

    return NULL;
}

static libospf_err_t ensure_lsa_arrival_capacity(ospf_engine_impl_t *impl)
{
    ospf_lsa_arrival_entry_t *grown;
    size_t new_capacity;

    if (impl->lsa_arrival_count < impl->lsa_arrival_capacity)
        return LIBOSPF_OK;

    if (impl->lsa_arrival_capacity == 0) {
        new_capacity = 16;
    } else {
        if (impl->lsa_arrival_capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        new_capacity = impl->lsa_arrival_capacity * 2u;
    }
    if (new_capacity > SIZE_MAX / sizeof(*impl->lsa_arrivals))
        return LIBOSPF_ERR_NOMEM;

    grown = libospf_realloc(impl->lsa_arrivals,
                            new_capacity * sizeof(*impl->lsa_arrivals));
    if (grown == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->lsa_arrivals = grown;
    impl->lsa_arrival_capacity = new_capacity;
    return LIBOSPF_OK;
}

static libospf_err_t record_lsa_arrival(ospf_engine_impl_t *impl,
                                        const ospf_interface_t *iface,
                                        const libospf_lsa_t *lsa)
{
    ospf_lsa_arrival_entry_t *entry;
    uint32_t area_id;
    libospf_if_id_t if_id;
    libospf_err_t rc;

    entry = find_lsa_arrival_entry(impl, iface, lsa);
    if (entry == NULL) {
        rc = ensure_lsa_arrival_capacity(impl);
        if (rc != LIBOSPF_OK)
            return rc;

        entry = &impl->lsa_arrivals[impl->lsa_arrival_count++];
        memset(entry, 0, sizeof(*entry));
        arrival_owner_for_lsa(iface, lsa, &area_id, &if_id);
        entry->scope = lsa->scope;
        entry->area_id = area_id;
        entry->if_id = if_id;
        entry->key.raw_type = lsa->raw_type;
        entry->key.id = lsa->id;
        entry->key.adv_router = lsa->adv_router;
    }

    entry->last_arrival_ms = impl->now_ms;
    return LIBOSPF_OK;
}

static libospf_err_t prepare_lsa_arrival_record(ospf_engine_impl_t *impl,
                                                const ospf_interface_t *iface,
                                                const libospf_lsa_t *lsa)
{
    if (find_lsa_arrival_entry(impl, iface, lsa) != NULL)
        return LIBOSPF_OK;

    return ensure_lsa_arrival_capacity(impl);
}

static int ospf_addr_active_equal(const libospf_addr_t *a,
                                  const libospf_addr_t *b)
{
    if (a == NULL || b == NULL || a->family != b->family)
        return 0;

    if (a->family == LIBOSPF_ADDR_FAMILY_IPV4)
        return memcmp(a->bytes.ipv4, b->bytes.ipv4, sizeof(a->bytes.ipv4)) ==
               0;
    if (a->family == LIBOSPF_ADDR_FAMILY_IPV6)
        return memcmp(a->bytes.ipv6, b->bytes.ipv6, sizeof(a->bytes.ipv6)) ==
               0;

    return 0;
}

static int delayed_ack_entry_matches(const ospf_delayed_ack_entry_t *entry,
                                     libospf_if_id_t if_id,
                                     uint32_t router_id,
                                     const libospf_addr_t *dst,
                                     uint8_t instance_id,
                                     const libospf_lsa_t *lsa)
{
    uint32_t raw_type = lsa->raw_type != 0 ? lsa->raw_type : (uint32_t)lsa->type;
    uint32_t entry_raw_type = entry->header.raw_type != 0
                                  ? entry->header.raw_type
                                  : (uint32_t)entry->header.type;

    return entry->if_id == if_id && entry->router_id == router_id &&
           entry->instance_id == instance_id &&
           ospf_addr_active_equal(&entry->dst, dst) &&
           entry->header.scope == lsa->scope && entry_raw_type == raw_type &&
           entry->header.id == lsa->id &&
           entry->header.adv_router == lsa->adv_router;
}

static libospf_err_t ensure_delayed_ack_capacity(ospf_engine_impl_t *impl)
{
    ospf_delayed_ack_entry_t *grown;
    size_t new_capacity;

    if (impl->delayed_ack_count < impl->delayed_ack_capacity)
        return LIBOSPF_OK;

    if (impl->delayed_ack_capacity == 0) {
        new_capacity = 8;
    } else {
        if (impl->delayed_ack_capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        new_capacity = impl->delayed_ack_capacity * 2u;
    }
    if (new_capacity > SIZE_MAX / sizeof(*impl->delayed_acks))
        return LIBOSPF_ERR_NOMEM;

    grown = libospf_realloc(impl->delayed_acks,
                            new_capacity * sizeof(*impl->delayed_acks));
    if (grown == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->delayed_acks = grown;
    impl->delayed_ack_capacity = new_capacity;
    return LIBOSPF_OK;
}

static libospf_err_t queue_delayed_lsa_ack(ospf_engine_impl_t *impl,
                                           const ospf_interface_t *iface,
                                           const libospf_rx_meta_t *meta,
                                           const libospf_packet_t *pkt,
                                           const libospf_lsa_t *lsa)
{
    ospf_delayed_ack_entry_t *entry;
    size_t i;

    for (i = 0; i < impl->delayed_ack_count; i++) {
        entry = &impl->delayed_acks[i];
        if (!delayed_ack_entry_matches(entry, iface->id, pkt->header.router_id,
                                       &meta->src, pkt->header.instance_id,
                                       lsa))
            continue;
        return LIBOSPF_OK;
    }

    if (ensure_delayed_ack_capacity(impl) != LIBOSPF_OK)
        return LIBOSPF_ERR_NOMEM;

    entry = &impl->delayed_acks[impl->delayed_ack_count++];
    memset(entry, 0, sizeof(*entry));
    entry->if_id = iface->id;
    entry->router_id = pkt->header.router_id;
    entry->deadline_ms = saturating_add_u64(impl->now_ms, OSPF_DELAYED_ACK_MS);
    entry->dst = meta->src;
    entry->instance_id = pkt->header.instance_id;
    entry->header = *lsa;
    entry->header.body = NULL;
    entry->header.body_len = 0;
    return LIBOSPF_OK;
}

static void remove_delayed_ack_at(ospf_engine_impl_t *impl, size_t index)
{
    if (index + 1u < impl->delayed_ack_count) {
        memmove(&impl->delayed_acks[index], &impl->delayed_acks[index + 1u],
                (impl->delayed_ack_count - index - 1u) *
                    sizeof(*impl->delayed_acks));
    }
    impl->delayed_ack_count--;
}

static libospf_err_t ensure_interface_capacity(ospf_engine_impl_t *impl)
{
    ospf_interface_t *grown;
    size_t new_capacity;

    if (impl->interface_count < impl->interface_capacity)
        return LIBOSPF_OK;

    if (impl->interface_capacity == 0) {
        new_capacity = 4;
    } else {
        if (impl->interface_capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        new_capacity = impl->interface_capacity * 2u;
    }
    if (new_capacity > SIZE_MAX / sizeof(*impl->interfaces))
        return LIBOSPF_ERR_NOMEM;

    grown = libospf_realloc(impl->interfaces,
                            new_capacity * sizeof(*impl->interfaces));
    if (grown == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->interfaces = grown;
    impl->interface_capacity = new_capacity;
    return LIBOSPF_OK;
}

static libospf_err_t enqueue_event(ospf_engine_impl_t *impl,
                                   const libospf_event_t *event)
{
    libospf_event_t *queued;
    libospf_err_t rc;

    queued = libospf_malloc(sizeof(*queued));
    if (queued == NULL)
        return LIBOSPF_ERR_NOMEM;

    *queued = *event;
    rc = ospf_queue_push(impl->events, queued);
    if (rc != LIBOSPF_OK)
        libospf_free(queued);

    return rc;
}

static libospf_err_t enqueue_packet_event(ospf_engine_impl_t *impl,
                                          libospf_event_type_t type,
                                          libospf_if_id_t if_id,
                                          const uint8_t *buf, size_t len,
                                          const libospf_packet_t *pkt)
{
    libospf_event_t event;

    libospf_event_init(&event);
    event.type = type;
    event.if_id = if_id;
    if (pkt != NULL) {
        event.data.packet.version = pkt->version;
        event.data.packet.packet_type = pkt->raw_type;
        event.data.packet.length = pkt->header.length;
    } else {
        if (len > 0 && (buf[0] == LIBOSPF_VERSION_2 ||
                        buf[0] == LIBOSPF_VERSION_3))
            event.data.packet.version = (libospf_version_t)buf[0];
        if (len > 1)
            event.data.packet.packet_type = buf[1];
        event.data.packet.length = len;
    }

    return enqueue_event(impl, &event);
}

static const ospf_neighbor_t *find_neighbor_const(const ospf_engine_impl_t *impl,
                                                  libospf_if_id_t if_id,
                                                  uint32_t router_id)
{
    size_t i;

    for (i = 0; i < impl->neighbor_count; i++) {
        if (impl->neighbors[i].if_id == if_id &&
            impl->neighbors[i].router_id == router_id)
            return &impl->neighbors[i];
    }

    return NULL;
}

static int neighbor_allows_database_exchange(const ospf_engine_impl_t *impl,
                                             libospf_if_id_t if_id,
                                             uint32_t router_id)
{
    const ospf_neighbor_t *neighbor =
        find_neighbor_const(impl, if_id, router_id);

    return neighbor != NULL && neighbor->state >= LIBOSPF_NEIGHBOR_EXCHANGE;
}

static libospf_err_t enqueue_lsa_event(ospf_engine_impl_t *impl,
                                       libospf_event_type_t type,
                                       libospf_if_id_t if_id,
                                       const libospf_lsa_t *lsa)
{
    libospf_event_t event;

    libospf_event_init(&event);
    event.type = type;
    event.if_id = if_id;
    event.data.lsa.lsa_type =
        lsa->raw_type != 0 ? lsa->raw_type : (uint16_t)lsa->type;
    event.data.lsa.lsa_id = lsa->id;
    event.data.lsa.advertising_router = lsa->adv_router;
    return enqueue_event(impl, &event);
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

    rc = libospf_packet_write_with_context(pkt, ctx, stack_buf,
                                           sizeof(stack_buf), &written);
    if (rc == LIBOSPF_ERR_BUFFER) {
        out->data = libospf_malloc(LIBOSPF_MAX_PACKET_LEN);
        if (out->data == NULL)
            return LIBOSPF_ERR_NOMEM;
        rc = libospf_packet_write_with_context(pkt, ctx, out->data,
                                               LIBOSPF_MAX_PACKET_LEN,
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

static void apply_ospfv2_auth_from_interface(libospf_packet_t *pkt,
                                             libospf_packet_io_context_t *ctx,
                                             const ospf_interface_t *iface)
{
    const libospf_auth_key_t *key;

    if (pkt == NULL || ctx == NULL || iface == NULL ||
        iface->config.version != LIBOSPF_VERSION_2 ||
        iface->config.auth_keyring == NULL)
        return;

    ctx->auth_keyring = (libospf_auth_keyring_t *)iface->config.auth_keyring;
    key = libospf_auth_keyring_lookup_algorithm(iface->config.auth_keyring,
                                                "md5");
    if (key == NULL && iface->config.auth_keyring->key_count != 0u)
        key = &iface->config.auth_keyring->keys[0];
    if (key == NULL)
        return;

    pkt->header.auth_type = LIBOSPF_AUTH_CRYPTO;
    pkt->header.crypto_key_id = key->key_id;
    pkt->header.crypto_auth_data_len = key->digest_len;
    pkt->header.crypto_sequence = key->sequence_valid
                                      ? key->last_sequence + 1u
                                      : 1u;
}

static libospf_err_t collect_hello_neighbors(const ospf_engine_impl_t *impl,
                                             libospf_if_id_t if_id,
                                             uint32_t **neighbors,
                                             uint32_t *neighbor_count)
{
    uint32_t *list;
    size_t i;
    uint32_t count = 0;

    *neighbors = NULL;
    *neighbor_count = 0;
    for (i = 0; i < impl->neighbor_count; i++) {
        if (impl->neighbors[i].if_id == if_id &&
            impl->neighbors[i].state != LIBOSPF_NEIGHBOR_DOWN)
            count++;
    }

    if (count == 0)
        return LIBOSPF_OK;

    list = libospf_calloc(count, sizeof(*list));
    if (list == NULL)
        return LIBOSPF_ERR_NOMEM;

    count = 0;
    for (i = 0; i < impl->neighbor_count; i++) {
        if (impl->neighbors[i].if_id == if_id &&
            impl->neighbors[i].state != LIBOSPF_NEIGHBOR_DOWN)
            list[count++] = impl->neighbors[i].router_id;
    }

    *neighbors = list;
    *neighbor_count = count;
    return LIBOSPF_OK;
}

static uint32_t hello_dr_field_value(const ospf_engine_impl_t *impl,
                                     const ospf_interface_t *iface,
                                     uint32_t router_id)
{
    size_t i;

    if (router_id == 0u)
        return 0u;

    if (iface->config.version != LIBOSPF_VERSION_2)
        return router_id;

    if (router_id == impl->config.router_id)
        return iface->config.ipv4_addr;

    for (i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id == iface->id &&
            neighbor->router_id == router_id &&
            neighbor->ipv4_addr != 0u)
            return neighbor->ipv4_addr;
    }

    return router_id;
}

static libospf_err_t queue_hello(ospf_engine_impl_t *impl,
                                 const ospf_interface_t *iface)
{
    libospf_packet_t hello;
    libospf_packet_io_context_t ctx;
    libospf_outgoing_t out;
    uint32_t *neighbors = NULL;
    uint32_t neighbor_count = 0;
    libospf_err_t rc;

    rc = collect_hello_neighbors(impl, iface->id, &neighbors, &neighbor_count);
    if (rc != LIBOSPF_OK)
        return rc;

    memset(&out, 0, sizeof(out));
    memset(&ctx, 0, sizeof(ctx));
    libospf_packet_init(&hello);
    hello.version = iface->config.version;
    hello.type = LIBOSPF_PACKET_HELLO;
    hello.raw_type = LIBOSPF_PACKET_HELLO;
    hello.header.router_id = impl->config.router_id;
    hello.header.area_id = iface->config.area_id;
    hello.header.instance_id = iface->config.instance_id;
    hello.body.hello.network_mask = iface->config.ipv4_mask;
    hello.body.hello.hello_interval =
        (uint16_t)(iface->config.hello_interval_ms / 1000u);
    hello.body.hello.dead_interval =
        (uint32_t)(iface->config.dead_interval_ms / 1000u);
    hello.body.hello.priority = iface->config.priority;
    hello.body.hello.interface_id = iface->config.interface_id;
    hello.body.hello.designated_router =
        hello_dr_field_value(impl, iface, iface->designated_router);
    hello.body.hello.backup_designated_router =
        hello_dr_field_value(impl, iface, iface->backup_designated_router);
    hello.body.hello.neighbor_count = neighbor_count;
    hello.body.hello.neighbors = neighbors;
    apply_ospfv2_auth_from_interface(&hello, &ctx, iface);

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
        out.dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
        out.dst.bytes.ipv6[0] = 0xff;
        out.dst.bytes.ipv6[1] = 0x02;
        out.dst.bytes.ipv6[15] = 0x05;
    }

    rc = write_packet_to_outgoing(&hello, &ctx, &out);
    libospf_packet_destroy(&hello);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = enqueue_outgoing(impl, &out);
    if (rc != LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    return rc;
}

static void advance_deadline_past(uint64_t *deadline, uint64_t interval,
                                  uint64_t now_ms)
{
    uint64_t next;

    if (interval == 0) {
        *deadline = UINT64_MAX;
        return;
    }

    while (*deadline <= now_ms) {
        next = saturating_add_u64(*deadline, interval);
        if (next <= *deadline) {
            *deadline = UINT64_MAX;
            return;
        }
        *deadline = next;
    }
}

static libospf_err_t handle_neighbor_full_drop_side_effects(
    ospf_engine_impl_t *impl, ospf_interface_t *iface,
    libospf_neighbor_state_t old_state, const ospf_neighbor_t *neighbor)
{
    if (iface == NULL || neighbor == NULL ||
        old_state < LIBOSPF_NEIGHBOR_FULL ||
        neighbor->state >= LIBOSPF_NEIGHBOR_FULL)
        return LIBOSPF_OK;

    if (iface->config.version == LIBOSPF_VERSION_2 &&
        iface->config.type == LIBOSPF_IF_BROADCAST &&
        iface->state == LIBOSPF_INTERFACE_DR)
        return ospf_origin_refresh_v2_network_lsa_with_retry(impl, iface);

    if (iface->config.version == LIBOSPF_VERSION_3)
        return ospf_origin_refresh_self_lsas(impl);

    return LIBOSPF_OK;
}

static libospf_err_t queue_lsa_ack_headers(ospf_engine_impl_t *impl,
                                           const ospf_interface_t *iface,
                                           const libospf_addr_t *dst,
                                           uint8_t instance_id,
                                           const libospf_lsa_t *headers,
                                           size_t header_count)
{
    libospf_packet_t ack;
    libospf_packet_io_context_t ctx;
    libospf_outgoing_t out;
    libospf_err_t rc;

    if (header_count > UINT32_MAX)
        return LIBOSPF_ERR_INVALID;

    memset(&out, 0, sizeof(out));
    memset(&ctx, 0, sizeof(ctx));
    libospf_packet_init(&ack);
    ack.version = iface->config.version;
    ack.type = LIBOSPF_PACKET_LS_ACK;
    ack.raw_type = LIBOSPF_PACKET_LS_ACK;
    ack.header.router_id = impl->config.router_id;
    ack.header.area_id = iface->config.area_id;
    ack.header.instance_id = instance_id;
    ack.body.ls_ack.lsa_count = (uint32_t)header_count;
    ack.body.ls_ack.headers = (libospf_lsa_t *)headers;
    apply_ospfv2_auth_from_interface(&ack, &ctx, iface);

    out.if_id = iface->id;
    out.dst = *dst;
    out.ttl = 1;
    if (iface->config.version == LIBOSPF_VERSION_3) {
        ctx.src = iface->config.tx_src;
        ctx.dst = *dst;
    }
    rc = write_packet_to_outgoing(&ack, &ctx, &out);
    ack.body.ls_ack.headers = NULL;
    ack.body.ls_ack.lsa_count = 0;
    libospf_packet_destroy(&ack);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = enqueue_outgoing(impl, &out);
    if (rc != LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    return rc;
}

static libospf_lsa_scope_t v2_lsa_scope_from_request_type(uint32_t raw_type)
{
    switch (raw_type) {
    case LIBOSPF_LSA_AS_EXTERNAL:
    case LIBOSPF_LSA_OPAQUE_AS:
        return LIBOSPF_LSA_SCOPE_AS;
    case LIBOSPF_LSA_OPAQUE_LINK:
        return LIBOSPF_LSA_SCOPE_LINK;
    default:
        return LIBOSPF_LSA_SCOPE_AREA;
    }
}

static libospf_lsa_scope_t v3_lsa_scope_from_request_type(uint32_t raw_type)
{
    switch ((raw_type & 0x6000u) >> 13u) {
    case 0:
        return LIBOSPF_LSA_SCOPE_LINK;
    case 1:
        return LIBOSPF_LSA_SCOPE_AREA;
    case 2:
    case 3:
    default:
        return LIBOSPF_LSA_SCOPE_AS;
    }
}

static libospf_lsa_scope_t lsa_scope_from_request_type(libospf_version_t version,
                                                       uint32_t raw_type)
{
    if (version == LIBOSPF_VERSION_3)
        return v3_lsa_scope_from_request_type(raw_type);

    return v2_lsa_scope_from_request_type(raw_type);
}

static libospf_lsa_type_t lsa_type_from_request_type(
    libospf_version_t version, uint32_t raw_type)
{
    uint32_t function;

    if (version == LIBOSPF_VERSION_3) {
        function = raw_type & 0x1fffu;
        switch (function) {
        case LIBOSPF_LSA_ROUTER:
            return LIBOSPF_LSA_ROUTER;
        case LIBOSPF_LSA_NETWORK:
            return LIBOSPF_LSA_NETWORK;
        case LIBOSPF_LSA_SUMMARY:
            return LIBOSPF_LSA_SUMMARY;
        case LIBOSPF_LSA_ASBR_SUMMARY:
            return LIBOSPF_LSA_ASBR_SUMMARY;
        case LIBOSPF_LSA_AS_EXTERNAL:
            return LIBOSPF_LSA_AS_EXTERNAL;
        case LIBOSPF_LSA_NSSA:
            return LIBOSPF_LSA_NSSA;
        case LIBOSPF_LSA_V3_LINK:
            return LIBOSPF_LSA_V3_LINK;
        case LIBOSPF_LSA_V3_INTRA_AREA_PREFIX:
            return LIBOSPF_LSA_V3_INTRA_AREA_PREFIX;
        default:
            return LIBOSPF_LSA_UNKNOWN;
        }
    }

    function = raw_type;
    switch (function) {
    case LIBOSPF_LSA_ROUTER:
        return LIBOSPF_LSA_ROUTER;
    case LIBOSPF_LSA_NETWORK:
        return LIBOSPF_LSA_NETWORK;
    case LIBOSPF_LSA_SUMMARY:
        return LIBOSPF_LSA_SUMMARY;
    case LIBOSPF_LSA_ASBR_SUMMARY:
        return LIBOSPF_LSA_ASBR_SUMMARY;
    case LIBOSPF_LSA_AS_EXTERNAL:
        return LIBOSPF_LSA_AS_EXTERNAL;
    case LIBOSPF_LSA_NSSA:
        return LIBOSPF_LSA_NSSA;
    case LIBOSPF_LSA_OPAQUE_LINK:
        return LIBOSPF_LSA_OPAQUE_LINK;
    case LIBOSPF_LSA_OPAQUE_AREA:
        return LIBOSPF_LSA_OPAQUE_AREA;
    case LIBOSPF_LSA_OPAQUE_AS:
        return LIBOSPF_LSA_OPAQUE_AS;
    default:
        return LIBOSPF_LSA_UNKNOWN;
    }
}

static void init_lsa_header_from_request_type(libospf_lsa_t *lsa,
                                              libospf_version_t version,
                                              uint32_t raw_type)
{
    libospf_lsa_init(lsa);
    lsa->version = version;
    lsa->raw_type = (uint16_t)raw_type;
    lsa->type = lsa_type_from_request_type(version, raw_type);
    lsa->scope = lsa_scope_from_request_type(version, raw_type);
}

static int ls_request_lsa_allowed_for_area(
    const ospf_area_t *area, libospf_version_t version,
    const libospf_ls_request_entry_t *entry)
{
    libospf_lsa_type_t type;

    if (area == NULL)
        return 1;

    type = lsa_type_from_request_type(version, entry->type);
    if ((area->type == LIBOSPF_AREA_STUB ||
         area->type == LIBOSPF_AREA_TOTALLY_STUB ||
         area->type == LIBOSPF_AREA_NSSA) &&
        type == LIBOSPF_LSA_AS_EXTERNAL)
        return 0;
    if (area->type != LIBOSPF_AREA_NSSA && type == LIBOSPF_LSA_NSSA)
        return 0;
    if ((area->type == LIBOSPF_AREA_STUB ||
         area->type == LIBOSPF_AREA_TOTALLY_STUB) &&
        type == LIBOSPF_LSA_ASBR_SUMMARY)
        return 0;
    if (version == LIBOSPF_VERSION_2 &&
        area->type == LIBOSPF_AREA_TOTALLY_STUB &&
        type == LIBOSPF_LSA_SUMMARY && entry->id != 0u)
        return 0;

    return 1;
}

static libospf_err_t queue_ls_update_response(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    const libospf_rx_meta_t *meta, const libospf_packet_t *request)
{
    libospf_packet_t update;
    libospf_packet_io_context_t ctx;
    libospf_outgoing_t out;
    uint8_t *raw_body = NULL;
    size_t raw_body_len;
    size_t lsa_count;
    size_t offset;
    size_t i;
    libospf_err_t rc;
    const ospf_area_t *area;

    area = ospf_area_find_const(impl, iface->config.area_id);
    raw_body_len = 4u;
    lsa_count = 0;
    for (i = 0; i < request->body.ls_req.request_count; i++) {
        const libospf_ls_request_entry_t *entry;
        const libospf_lsa_t *lsa;
        libospf_lsa_t requested;
        libospf_lsdb_t *lsdb;

        entry = &request->body.ls_req.requests[i];
        init_lsa_header_from_request_type(&requested, request->version,
                                          entry->type);
        if (!ls_request_lsa_allowed_for_area(area, request->version, entry)) {
            (void)ospf_neighbor_restart_exchange(impl, iface->id,
                                                 request->header.router_id);
            (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED,
                                       iface->id, NULL, 0, request);
            return LIBOSPF_ERR_NOT_FOUND;
        }
        lsdb = engine_lsdb_for_lsa(impl, iface, &requested);
        lsa = libospf_lsdb_lookup_raw_type(lsdb, requested.scope, entry->type,
                                           entry->id, entry->adv_router);
        if (lsa == NULL || !ospf_area_lsa_allowed(area, lsa)) {
            (void)ospf_neighbor_restart_exchange(impl, iface->id,
                                                 request->header.router_id);
            (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED,
                                       iface->id, NULL, 0, request);
            return LIBOSPF_ERR_NOT_FOUND;
        }
        if (lsa->length > LIBOSPF_MAX_PACKET_LEN - raw_body_len)
            return LIBOSPF_ERR_BUFFER;
        raw_body_len += lsa->length;
        lsa_count++;
    }
    if (lsa_count == 0)
        return LIBOSPF_OK;

    raw_body = libospf_malloc(raw_body_len);
    if (raw_body == NULL)
        return LIBOSPF_ERR_NOMEM;

    memset(raw_body, 0, raw_body_len);
    ospf_put_u32(raw_body, (uint32_t)lsa_count);
    offset = 4u;
    for (i = 0; i < request->body.ls_req.request_count; i++) {
        const libospf_ls_request_entry_t *entry;
        const libospf_lsa_t *lsa;
        libospf_lsa_t requested;
        libospf_lsdb_t *lsdb;
        size_t lsa_len = 0;

        entry = &request->body.ls_req.requests[i];
        init_lsa_header_from_request_type(&requested, request->version,
                                          entry->type);
        lsdb = engine_lsdb_for_lsa(impl, iface, &requested);
        lsa = libospf_lsdb_lookup_raw_type(lsdb, requested.scope, entry->type,
                                           entry->id, entry->adv_router);
        rc = libospf_lsa_write(lsa, raw_body + offset,
                               raw_body_len - offset, &lsa_len);
        if (rc != LIBOSPF_OK) {
            libospf_free(raw_body);
            return rc;
        }
        offset += lsa_len;
    }

    memset(&out, 0, sizeof(out));
    memset(&ctx, 0, sizeof(ctx));
    libospf_packet_init(&update);
    update.version = request->version;
    update.type = LIBOSPF_PACKET_LS_UPDATE;
    update.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    update.header.router_id = impl->config.router_id;
    update.header.area_id = iface->config.area_id;
    update.header.instance_id = request->header.instance_id;
    update.raw_body = raw_body;
    update.raw_body_len = raw_body_len;
    apply_ospfv2_auth_from_interface(&update, &ctx, iface);

    out.if_id = iface->id;
    out.dst = meta->src;
    out.ttl = 1;
    if (request->version == LIBOSPF_VERSION_3) {
        ctx.src = iface->config.tx_src;
        ctx.dst = meta->src;
    }

    rc = write_packet_to_outgoing(&update, &ctx, &out);
    update.raw_body = NULL;
    update.raw_body_len = 0;
    libospf_packet_destroy(&update);
    libospf_free(raw_body);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = enqueue_outgoing(impl, &out);
    if (rc != LIBOSPF_OK) {
        libospf_outgoing_destroy(&out);
        return rc;
    }
    for (i = 0; i < request->body.ls_req.request_count; i++) {
        const libospf_ls_request_entry_t *entry;
        const libospf_lsa_t *lsa;
        libospf_lsa_t requested;
        libospf_lsdb_t *lsdb;

        entry = &request->body.ls_req.requests[i];
        init_lsa_header_from_request_type(&requested, request->version,
                                          entry->type);
        lsdb = engine_lsdb_for_lsa(impl, iface, &requested);
        lsa = libospf_lsdb_lookup_raw_type(lsdb, requested.scope, entry->type,
                                           entry->id, entry->adv_router);
        if (lsa == NULL || !ospf_area_lsa_allowed(area, lsa))
            continue;
        rc = ospf_neighbor_record_retransmission(
            impl, iface->id, request->header.router_id, lsa, &out.dst,
            saturating_add_u64(impl->now_ms, iface->config.rxmt_interval_ms));
        if (rc != LIBOSPF_OK)
            return rc;
    }
    return rc;
}

static libospf_err_t handle_ls_request(ospf_engine_impl_t *impl,
                                       const ospf_interface_t *iface,
                                       const libospf_rx_meta_t *meta,
                                       const libospf_packet_t *pkt)
{
    if (!neighbor_allows_database_exchange(impl, iface->id,
                                           pkt->header.router_id)) {
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED,
                                   iface->id, NULL, 0, pkt);
        return LIBOSPF_ERR_INVALID;
    }

    return queue_ls_update_response(impl, iface, meta, pkt);
}

static void write_lsa_header_for_dd(libospf_version_t version,
                                    const libospf_lsa_t *lsa, uint8_t *buf)
{
    uint16_t length = lsa->length != 0u
                          ? lsa->length
                          : (uint16_t)(20u + lsa->body_len);
    uint32_t raw_type = lsa->raw_type != 0u ? lsa->raw_type
                                            : (uint32_t)lsa->type;

    ospf_put_u16(buf, lsa->age);
    if (version == LIBOSPF_VERSION_3) {
        ospf_put_u16(buf + 2, (uint16_t)raw_type);
    } else {
        buf[2] = lsa->options;
        buf[3] = (uint8_t)raw_type;
    }
    ospf_put_u32(buf + 4, lsa->id);
    ospf_put_u32(buf + 8, lsa->adv_router);
    ospf_put_u32(buf + 12, lsa->sequence);
    ospf_put_u16(buf + 16, lsa->checksum);
    ospf_put_u16(buf + 18, length);
}

typedef struct engine_db_summary_ctx {
    ospf_neighbor_t *neighbor;
} engine_db_summary_ctx_t;

static libospf_err_t engine_append_db_summary_lsa(const libospf_lsa_t *lsa,
                                                  void *ctx)
{
    engine_db_summary_ctx_t *summary = ctx;

    if (lsa->age == 3600u)
        return LIBOSPF_OK;
    return ospf_neighbor_db_summary_append(summary->neighbor, lsa);
}

static libospf_err_t engine_append_db_summary_from_lsdb(
    ospf_neighbor_t *neighbor, const libospf_lsdb_t *db)
{
    engine_db_summary_ctx_t ctx;

    ctx.neighbor = neighbor;
    return ospf_lsdb_walk_borrowed(db, engine_append_db_summary_lsa, &ctx);
}

libospf_err_t neighbor_build_db_summary(ospf_engine_impl_t *impl,
                                        const ospf_interface_t *iface,
                                        ospf_neighbor_t *neighbor)
{
    const ospf_area_t *area;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL || neighbor == NULL)
        return LIBOSPF_ERR_INVALID;

    neighbor->db_summary_count = 0;
    neighbor->db_summary_index = 0;

    if (iface->config.version == LIBOSPF_VERSION_3) {
        rc = engine_append_db_summary_from_lsdb(neighbor, &iface->link_lsdb);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    area = ospf_area_find_const(impl, iface->config.area_id);
    if (area != NULL) {
        rc = engine_append_db_summary_from_lsdb(neighbor, &area->lsdb);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    if (ospf_area_lsa_allowed(area, &(libospf_lsa_t){
                                      .version = iface->config.version,
                                      .type = LIBOSPF_LSA_AS_EXTERNAL,
                                      .scope = LIBOSPF_LSA_SCOPE_AS})) {
        rc = engine_append_db_summary_from_lsdb(neighbor, &impl->as_lsdb);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

static libospf_err_t fill_db_desc_summary_body(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    const ospf_neighbor_t *neighbor, libospf_packet_t *packet)
{
    const size_t header_len = 20u;
    size_t body_len;
    uint8_t *body;

    if (impl == NULL || iface == NULL || neighbor == NULL || packet == NULL)
        return LIBOSPF_ERR_INVALID;
    if (neighbor->db_summary_count == 0u)
        return LIBOSPF_OK;
    if (neighbor->db_summary_count > SIZE_MAX / header_len)
        return LIBOSPF_ERR_NOMEM;

    body_len = neighbor->db_summary_count * header_len;
    if (body_len > UINT16_MAX - LIBOSPF_OSPFV2_HEADER_LEN - 12u)
        return LIBOSPF_ERR_BUFFER;

    body = libospf_calloc(1u, body_len);
    if (body == NULL)
        return LIBOSPF_ERR_NOMEM;

    for (size_t i = 0; i < neighbor->db_summary_count; i++) {
        const ospf_lsa_key_t *key = &neighbor->db_summary[i];
        const libospf_lsa_t *lsa;
        libospf_lsa_t header_key;
        const libospf_lsdb_t *lsdb;

        memset(&header_key, 0, sizeof(header_key));
        header_key.version = iface->config.version;
        header_key.raw_type = (uint16_t)key->raw_type;
        header_key.type = lsa_type_from_request_type(iface->config.version,
                                                     key->raw_type);
        header_key.scope = lsa_scope_from_request_type(iface->config.version,
                                                       key->raw_type);
        lsdb = engine_lsdb_for_lsa_const(impl, iface, &header_key);
        if (lsdb == NULL) {
            libospf_free(body);
            return LIBOSPF_ERR_NOT_FOUND;
        }
        lsa = libospf_lsdb_lookup_raw_type(lsdb, header_key.scope,
                                           key->raw_type, key->id,
                                           key->adv_router);
        if (lsa == NULL) {
            libospf_free(body);
            return LIBOSPF_ERR_NOT_FOUND;
        }
        write_lsa_header_for_dd(iface->config.version, lsa,
                                body + (i * header_len));
    }

    packet->raw_body = body;
    packet->raw_body_len = body_len;
    return LIBOSPF_OK;
}

static libospf_err_t queue_db_desc_packet(ospf_engine_impl_t *impl,
                                          const ospf_interface_t *iface,
                                          const libospf_rx_meta_t *meta,
                                          const libospf_packet_t *request,
                                          const ospf_neighbor_t *neighbor,
                                          uint8_t flags, uint32_t sequence)
{
    libospf_packet_t response;
    libospf_packet_io_context_t ctx;
    libospf_outgoing_t out;
    libospf_err_t rc;

    memset(&out, 0, sizeof(out));
    memset(&ctx, 0, sizeof(ctx));
    libospf_packet_init(&response);
    response.version = request->version;
    response.type = LIBOSPF_PACKET_DB_DESC;
    response.raw_type = LIBOSPF_PACKET_DB_DESC;
    response.header.router_id = impl->config.router_id;
    response.header.area_id = iface->config.area_id;
    response.header.instance_id = request->header.instance_id;
    response.body.db_desc.interface_mtu = iface->config.mtu;
    response.body.db_desc.options = request->body.db_desc.options;
    response.body.db_desc.flags = flags;
    response.body.db_desc.sequence = sequence;
    apply_ospfv2_auth_from_interface(&response, &ctx, iface);

    rc = fill_db_desc_summary_body(impl, iface, neighbor, &response);
    if (rc != LIBOSPF_OK) {
        libospf_packet_destroy(&response);
        return rc;
    }

    out.if_id = iface->id;
    out.dst = meta->src;
    out.ttl = 1;
    if (request->version == LIBOSPF_VERSION_3) {
        ctx.src = iface->config.tx_src;
        ctx.dst = meta->src;
    }

    rc = write_packet_to_outgoing(&response, &ctx, &out);
    libospf_packet_destroy(&response);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = enqueue_outgoing(impl, &out);
    if (rc != LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    return rc;
}

static libospf_err_t queue_db_desc_response(ospf_engine_impl_t *impl,
                                            const ospf_interface_t *iface,
                                            const libospf_rx_meta_t *meta,
                                            const libospf_packet_t *request,
                                            const ospf_neighbor_t *neighbor)
{
    return queue_db_desc_packet(impl, iface, meta, request, neighbor, 0,
                                request->body.db_desc.sequence);
}

static libospf_err_t queue_initial_db_desc(ospf_engine_impl_t *impl,
                                           const ospf_interface_t *iface,
                                           const libospf_rx_meta_t *meta,
                                           const ospf_neighbor_t *neighbor,
                                           uint32_t sequence)
{
    libospf_packet_t packet;
    libospf_packet_io_context_t ctx;
    libospf_outgoing_t out;
    libospf_err_t rc;

    memset(&out, 0, sizeof(out));
    memset(&ctx, 0, sizeof(ctx));
    libospf_packet_init(&packet);
    packet.version = iface->config.version;
    packet.type = LIBOSPF_PACKET_DB_DESC;
    packet.raw_type = LIBOSPF_PACKET_DB_DESC;
    packet.header.router_id = impl->config.router_id;
    packet.header.area_id = iface->config.area_id;
    packet.header.instance_id = iface->config.instance_id;
    packet.body.db_desc.interface_mtu = iface->config.mtu;
    packet.body.db_desc.options = 0x02u;
    packet.body.db_desc.flags = 0x07u;
    packet.body.db_desc.sequence = sequence;
    apply_ospfv2_auth_from_interface(&packet, &ctx, iface);

    rc = fill_db_desc_summary_body(impl, iface, neighbor, &packet);
    if (rc != LIBOSPF_OK) {
        libospf_packet_destroy(&packet);
        return rc;
    }

    out.if_id = iface->id;
    out.dst = meta->src;
    out.ttl = 1;
    if (iface->config.version == LIBOSPF_VERSION_3) {
        ctx.src = iface->config.tx_src;
        ctx.dst = meta->src;
    }

    rc = write_packet_to_outgoing(&packet, &ctx, &out);
    libospf_packet_destroy(&packet);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = enqueue_outgoing(impl, &out);
    if (rc != LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    return rc;
}

static libospf_err_t reserve_initial_db_desc(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    const libospf_rx_meta_t *meta, const ospf_neighbor_t *neighbor,
    uint32_t sequence,
    ospf_pending_outgoing_t *pending)
{
    libospf_packet_t packet;
    libospf_packet_io_context_t ctx;
    libospf_err_t rc;

    if (impl == NULL || iface == NULL || meta == NULL || pending == NULL)
        return LIBOSPF_ERR_INVALID;

    memset(pending, 0, sizeof(*pending));
    memset(&ctx, 0, sizeof(ctx));
    pending->out = libospf_calloc(1u, sizeof(*pending->out));
    if (pending->out == NULL)
        return LIBOSPF_ERR_NOMEM;

    libospf_packet_init(&packet);
    packet.version = iface->config.version;
    packet.type = LIBOSPF_PACKET_DB_DESC;
    packet.raw_type = LIBOSPF_PACKET_DB_DESC;
    packet.header.router_id = impl->config.router_id;
    packet.header.area_id = iface->config.area_id;
    packet.header.instance_id = iface->config.instance_id;
    packet.body.db_desc.interface_mtu = iface->config.mtu;
    packet.body.db_desc.options = 0x02u;
    packet.body.db_desc.flags = 0x07u;
    packet.body.db_desc.sequence = sequence;
    apply_ospfv2_auth_from_interface(&packet, &ctx, iface);

    rc = fill_db_desc_summary_body(impl, iface, neighbor, &packet);
    if (rc != LIBOSPF_OK) {
        libospf_packet_destroy(&packet);
        ospf_engine_abort_pending_outgoing(pending);
        return rc;
    }

    pending->out->if_id = iface->id;
    pending->out->dst = meta->src;
    pending->out->ttl = 1;
    if (iface->config.version == LIBOSPF_VERSION_3) {
        ctx.src = iface->config.tx_src;
        ctx.dst = meta->src;
    }

    rc = write_packet_to_outgoing(&packet, &ctx, pending->out);
    libospf_packet_destroy(&packet);
    if (rc != LIBOSPF_OK) {
        ospf_engine_abort_pending_outgoing(pending);
        return rc;
    }

    rc = ospf_queue_reserve_push(impl->outgoing, pending->out,
                                 &pending->node);
    if (rc != LIBOSPF_OK) {
        ospf_engine_abort_pending_outgoing(pending);
        return rc;
    }

    return LIBOSPF_OK;
}

void ospf_engine_abort_pending_outgoing(ospf_pending_outgoing_t *pending)
{
    if (pending == NULL)
        return;

    ospf_queue_abort_reserved_push(&pending->node);
    if (pending->out != NULL) {
        libospf_outgoing_destroy(pending->out);
        libospf_free(pending->out);
        pending->out = NULL;
    }
}

void ospf_engine_commit_pending_outgoing(ospf_engine_impl_t *impl,
                                         ospf_pending_outgoing_t *pending)
{
    if (impl == NULL || pending == NULL || pending->out == NULL)
        return;

    ospf_queue_commit_reserved_push(impl->outgoing, &pending->node);
    pending->out = NULL;
}

libospf_err_t ospf_engine_reserve_initial_db_desc_to_neighbor(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    const ospf_neighbor_t *neighbor, uint32_t sequence,
    ospf_pending_outgoing_t *pending)
{
    libospf_rx_meta_t meta;

    if (impl == NULL || iface == NULL || neighbor == NULL || pending == NULL)
        return LIBOSPF_ERR_INVALID;

    memset(&meta, 0, sizeof(meta));
    if (iface->config.version == LIBOSPF_VERSION_2) {
        meta.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
        meta.src.bytes.ipv4[0] = (uint8_t)(neighbor->ipv4_addr >> 24);
        meta.src.bytes.ipv4[1] = (uint8_t)(neighbor->ipv4_addr >> 16);
        meta.src.bytes.ipv4[2] = (uint8_t)(neighbor->ipv4_addr >> 8);
        meta.src.bytes.ipv4[3] = (uint8_t)neighbor->ipv4_addr;
    } else {
        return LIBOSPF_ERR_INVALID;
    }

    return reserve_initial_db_desc(impl, iface, &meta, neighbor, sequence,
                                   pending);
}

static uint32_t lsa_header_raw_type(libospf_version_t version,
                                    const uint8_t *header)
{
    if (version == LIBOSPF_VERSION_3)
        return ospf_get_u16(header + 2);

    return header[3];
}

static libospf_err_t queue_ls_request_for_missing_headers(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    const libospf_rx_meta_t *meta, const libospf_packet_t *db_desc,
    int *has_requests)
{
    libospf_ls_request_entry_t *requests = NULL;
    libospf_packet_t packet;
    libospf_packet_io_context_t ctx;
    libospf_outgoing_t out;
    size_t header_len;
    size_t count;
    size_t request_count;
    size_t i;
    libospf_err_t rc;
    const ospf_area_t *area;

    if (has_requests == NULL)
        return LIBOSPF_ERR_INVALID;

    *has_requests = 0;
    header_len = db_desc->version == LIBOSPF_VERSION_3 ? 20u : 20u;
    if (db_desc->raw_body_len == 0)
        return LIBOSPF_OK;
    if (db_desc->raw_body_len % header_len != 0)
        return LIBOSPF_ERR_BAD_LEN;

    count = db_desc->raw_body_len / header_len;
    requests = libospf_calloc(count, sizeof(*requests));
    if (requests == NULL)
        return LIBOSPF_ERR_NOMEM;

    area = ospf_area_find_const(impl, iface->config.area_id);
    request_count = 0;
    for (i = 0; i < count; i++) {
        const uint8_t *header = db_desc->raw_body + (i * header_len);
        uint32_t raw_type = lsa_header_raw_type(db_desc->version, header);
        uint32_t id = ospf_get_u32(header + 4);
        uint32_t adv_router = ospf_get_u32(header + 8);
        const libospf_lsa_t *existing;
        libospf_lsa_t advertised;
        libospf_lsa_freshness_t freshness;
        libospf_lsdb_t *lsdb;
        int added = 0;

        memset(&advertised, 0, sizeof(advertised));
        advertised.age = ospf_get_u16(header);
        advertised.options = header[2];
        advertised.version = db_desc->version;
        advertised.raw_type = (uint16_t)raw_type;
        advertised.type =
            lsa_type_from_request_type(db_desc->version, raw_type);
        advertised.scope =
            lsa_scope_from_request_type(db_desc->version, raw_type);
        advertised.id = id;
        advertised.adv_router = adv_router;
        advertised.sequence = ospf_get_u32(header + 12);
        advertised.checksum = ospf_get_u16(header + 16);
        advertised.length = ospf_get_u16(header + 18);

        if (!ospf_area_lsa_allowed(area, &advertised))
            continue;

        lsdb = engine_lsdb_for_lsa(impl, iface, &advertised);
        existing = libospf_lsdb_lookup_raw_type(
            lsdb, advertised.scope, raw_type, id, adv_router);
        if (existing != NULL) {
            rc = libospf_lsa_compare_freshness(&advertised, existing,
                                               &freshness);
            if (rc != LIBOSPF_OK) {
                libospf_free(requests);
                return rc;
            }
            if (freshness != LIBOSPF_LSA_NEWER)
                continue;
        }

        rc = ospf_neighbor_record_request(impl, iface->id,
                                          db_desc->header.router_id, raw_type,
                                          id, adv_router, &added);
        if (rc != LIBOSPF_OK) {
            libospf_free(requests);
            return rc;
        }
        if (!added)
            continue;

        requests[request_count].type = raw_type;
        requests[request_count].id = id;
        requests[request_count].adv_router = adv_router;
        request_count++;
    }

    if (request_count == 0) {
        libospf_free(requests);
        return LIBOSPF_OK;
    }

    memset(&out, 0, sizeof(out));
    memset(&ctx, 0, sizeof(ctx));
    libospf_packet_init(&packet);
    packet.version = db_desc->version;
    packet.type = LIBOSPF_PACKET_LS_REQ;
    packet.raw_type = LIBOSPF_PACKET_LS_REQ;
    packet.header.router_id = impl->config.router_id;
    packet.header.area_id = iface->config.area_id;
    packet.header.instance_id = db_desc->header.instance_id;
    packet.body.ls_req.request_count = request_count;
    packet.body.ls_req.requests = requests;
    apply_ospfv2_auth_from_interface(&packet, &ctx, iface);

    out.if_id = iface->id;
    out.dst = meta->src;
    out.ttl = 1;
    if (db_desc->version == LIBOSPF_VERSION_3) {
        ctx.src = iface->config.tx_src;
        ctx.dst = meta->src;
    }

    rc = write_packet_to_outgoing(&packet, &ctx, &out);
    packet.body.ls_req.requests = NULL;
    packet.body.ls_req.request_count = 0;
    libospf_packet_destroy(&packet);
    libospf_free(requests);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = enqueue_outgoing(impl, &out);
    if (rc != LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    if (rc == LIBOSPF_OK)
        *has_requests = 1;
    return rc;
}

static int interface_refreshes_v2_self_lsas_on_full(
    const ospf_interface_t *iface)
{
    return iface->config.version == LIBOSPF_VERSION_2 &&
           (iface->config.type == LIBOSPF_IF_POINT_TO_POINT ||
            (iface->config.type == LIBOSPF_IF_BROADCAST &&
             iface->state == LIBOSPF_INTERFACE_DR));
}

static libospf_err_t refresh_v2_self_lsas_on_full(ospf_engine_impl_t *impl,
                                                  const ospf_interface_t *iface)
{
    if (iface->config.version != LIBOSPF_VERSION_2)
        return LIBOSPF_OK;
    if (iface->config.type == LIBOSPF_IF_POINT_TO_POINT)
        return ospf_origin_refresh_v2_router_lsa(impl);
    if (iface->config.type == LIBOSPF_IF_BROADCAST &&
        iface->state == LIBOSPF_INTERFACE_DR) {
        ospf_interface_t *current_iface = find_interface(impl, iface->id);

        if (current_iface == NULL)
            return LIBOSPF_ERR_NOT_FOUND;
        return ospf_origin_refresh_v2_network_lsa_with_retry(impl,
                                                             current_iface);
    }

    return LIBOSPF_OK;
}

static int neighbor_has_pending_requests(const ospf_engine_impl_t *impl,
                                         libospf_if_id_t if_id,
                                         uint32_t router_id)
{
    for (size_t i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id == if_id && neighbor->router_id == router_id)
            return neighbor->request_count != 0;
    }

    return 0;
}

static libospf_err_t handle_db_desc(ospf_engine_impl_t *impl,
                                    const ospf_interface_t *iface,
                                    const libospf_rx_meta_t *meta,
                                    const libospf_packet_t *pkt)
{
    libospf_err_t rc;
    int has_requests = 0;
    int is_master = 0;
    int was_exstart = 0;
    int accepted_new = 0;
    int queue_slave_ack = 0;
    int pending_requests = 0;
    uint32_t master_sequence = 0;
    ospf_neighbor_t *neighbor;

    if (iface->config.mtu != 0 &&
        pkt->body.db_desc.interface_mtu > iface->config.mtu) {
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED,
                                   iface->id, NULL, 0, pkt);
        return LIBOSPF_ERR_INVALID;
    }

    rc = ospf_neighbor_on_db_desc(impl, iface->id, pkt->header.router_id,
                                  impl->config.router_id,
                                  pkt->body.db_desc.options,
                                  pkt->body.db_desc.flags,
                                  pkt->body.db_desc.sequence, &was_exstart,
                                  &accepted_new);
    if (rc != LIBOSPF_OK) {
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED,
                                   iface->id, NULL, 0, pkt);
        return rc;
    }

    rc = ospf_neighbor_dd_master(impl, iface->id, pkt->header.router_id,
                                 &is_master);
    if (rc != LIBOSPF_OK)
        return rc;

    neighbor = find_neighbor(impl, iface->id, pkt->header.router_id);
    if (neighbor == NULL)
        return LIBOSPF_ERR_NOT_FOUND;

    queue_slave_ack = !is_master;
    if (queue_slave_ack) {
        rc = queue_db_desc_response(impl, iface, meta, pkt, neighbor);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    if (accepted_new && pkt->raw_body_len != 0) {
        rc = queue_ls_request_for_missing_headers(impl, iface, meta, pkt,
                                                  &has_requests);
        if (rc != LIBOSPF_OK)
            return rc;
        if (is_master) {
            rc = ospf_neighbor_next_master_db_desc(
                impl, iface->id, pkt->header.router_id, &master_sequence);
            if (rc != LIBOSPF_OK)
                return rc;
            rc = queue_db_desc_packet(impl, iface, meta, pkt, neighbor, 0,
                                      master_sequence);
            if (rc != LIBOSPF_OK)
                return rc;
        }
    } else if (accepted_new && is_master && was_exstart) {
        rc = ospf_neighbor_next_master_db_desc(
            impl, iface->id, pkt->header.router_id, &master_sequence);
        if (rc != LIBOSPF_OK)
            return rc;
        rc = queue_db_desc_packet(impl, iface, meta, pkt, neighbor, 0,
                                  master_sequence);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    if (accepted_new && (pkt->body.db_desc.flags & 0x02u) == 0 &&
        (!is_master || !was_exstart)) {
        pending_requests = has_requests ||
                           neighbor_has_pending_requests(
                               impl, iface->id, pkt->header.router_id);
        rc = ospf_neighbor_on_exchange_done(impl, iface->id,
                                            pkt->header.router_id,
                                            has_requests);
        if (rc != LIBOSPF_OK)
            return rc;
        if (!pending_requests &&
            interface_refreshes_v2_self_lsas_on_full(iface)) {
            rc = refresh_v2_self_lsas_on_full(impl, iface);
            if (rc != LIBOSPF_OK)
                return rc;
        }
        if (!pending_requests && iface->config.version == LIBOSPF_VERSION_3) {
            rc = ospf_origin_refresh_self_lsas(impl);
            if (rc != LIBOSPF_OK)
                return rc;
        }
    }

    return LIBOSPF_OK;
}

static int neighbor_eligible_for_lsa_flood(const ospf_neighbor_t *neighbor,
                                           uint32_t rx_router_id)
{
    if (neighbor->state < LIBOSPF_NEIGHBOR_EXCHANGE)
        return 0;
    if (neighbor->router_id == rx_router_id)
        return 0;
    return 1;
}

static int neighbor_is_declared_dr_or_bdr(const ospf_neighbor_t *neighbor)
{
    return neighbor != NULL &&
           (neighbor->designated_router == neighbor->router_id ||
            neighbor->backup_designated_router == neighbor->router_id ||
            (neighbor->ipv4_addr != 0u &&
             (neighbor->designated_router == neighbor->ipv4_addr ||
              neighbor->backup_designated_router == neighbor->ipv4_addr)));
}

static int received_from_broadcast_dr_or_bdr(const ospf_engine_impl_t *impl,
                                             const ospf_interface_t *iface,
                                             uint32_t rx_router_id)
{
    if (iface->config.type != LIBOSPF_IF_BROADCAST &&
        iface->config.type != LIBOSPF_IF_NBMA)
        return 0;

    if (rx_router_id == iface->designated_router ||
        rx_router_id == iface->backup_designated_router)
        return 1;

    for (size_t i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id == iface->id &&
            neighbor->router_id == rx_router_id &&
            neighbor_is_declared_dr_or_bdr(neighbor))
            return 1;
    }

    return 0;
}

static int interface_has_eligible_flood_neighbor(
    const ospf_engine_impl_t *impl, const ospf_interface_t *rx_iface,
    const ospf_interface_t *tx_iface, uint32_t rx_router_id)
{
    if (tx_iface->id == rx_iface->id &&
        tx_iface->config.type != LIBOSPF_IF_BROADCAST &&
        tx_iface->config.type != LIBOSPF_IF_NBMA)
        return 0;
    if (tx_iface->id == rx_iface->id &&
        tx_iface->state == LIBOSPF_INTERFACE_DROTHER &&
        received_from_broadcast_dr_or_bdr(impl, tx_iface, rx_router_id))
        return 0;

    for (size_t i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];

        if (neighbor->if_id == tx_iface->id &&
            neighbor_eligible_for_lsa_flood(neighbor, rx_router_id))
            return 1;
    }

    return 0;
}

static int lsa_scope_allows_interface_flood(const ospf_engine_impl_t *impl,
                                            const ospf_interface_t *rx_iface,
                                            const ospf_interface_t *tx_iface,
                                            const libospf_lsa_t *lsa)
{
    if (tx_iface->config.version != rx_iface->config.version)
        return 0;

    switch (lsa->scope) {
    case LIBOSPF_LSA_SCOPE_LINK:
        return 0;
    case LIBOSPF_LSA_SCOPE_AREA:
        return tx_iface->config.area_id == rx_iface->config.area_id;
    case LIBOSPF_LSA_SCOPE_AS:
        return ospf_area_lsa_allowed(
            ospf_area_find_const(impl, tx_iface->config.area_id), lsa);
    default:
        return 0;
    }
}

static libospf_err_t queue_lsa_flood_to_other_interfaces(
    ospf_engine_impl_t *impl, const ospf_interface_t *rx_iface,
    uint32_t rx_router_id, const libospf_lsa_t *lsa)
{
    size_t i;
    libospf_err_t rc;

    for (i = 0; i < impl->interface_count; i++) {
        ospf_interface_t *iface = &impl->interfaces[i];
        libospf_packet_t update;
        libospf_packet_io_context_t ctx;
        libospf_outgoing_t out;

        if (!lsa_scope_allows_interface_flood(impl, rx_iface, iface, lsa) ||
            !interface_has_eligible_flood_neighbor(impl, rx_iface, iface,
                                                   rx_router_id))
            continue;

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
        apply_ospfv2_auth_from_interface(&update, &ctx, iface);
        if (iface->config.version == LIBOSPF_VERSION_2) {
            out.dst.family = LIBOSPF_ADDR_FAMILY_IPV4;
            out.dst.bytes.ipv4[0] = 224;
            out.dst.bytes.ipv4[3] =
                (iface->config.type == LIBOSPF_IF_BROADCAST ||
                 iface->config.type == LIBOSPF_IF_NBMA) &&
                        iface->state == LIBOSPF_INTERFACE_DROTHER
                    ? 6u
                    : 5u;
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

        for (size_t j = 0; j < impl->neighbor_count; j++) {
            if (impl->neighbors[j].if_id != iface->id ||
                !neighbor_eligible_for_lsa_flood(&impl->neighbors[j],
                                                 rx_router_id))
                continue;

            rc = ospf_neighbor_record_retransmission(
                impl, iface->id, impl->neighbors[j].router_id, lsa, &out.dst,
                saturating_add_u64(impl->now_ms,
                                   iface->config.rxmt_interval_ms));
            if (rc != LIBOSPF_OK)
                return rc;
        }
    }

    return LIBOSPF_OK;
}

static libospf_err_t handle_ls_update(ospf_engine_impl_t *impl,
                                      const ospf_interface_t *iface,
                                      const libospf_rx_meta_t *meta,
                                      const libospf_packet_t *pkt)
{
    size_t i;
    libospf_err_t rc;
    libospf_lsa_t *direct_ack_headers = NULL;
    size_t direct_ack_count = 0;
    size_t delayed_ack_count_before = 0;

    if (!neighbor_allows_database_exchange(impl, iface->id,
                                           pkt->header.router_id)) {
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED,
                                   iface->id, NULL, 0, pkt);
        return LIBOSPF_ERR_INVALID;
    }

    for (i = 0; i < pkt->body.ls_update.lsa_count; i++) {
        const libospf_lsa_t *lsa = &pkt->body.ls_update.lsas[i];
        unsigned int flags;

        flags = LIBOSPF_LSA_VALIDATE_LENGTH | LIBOSPF_LSA_VALIDATE_CHECKSUM |
                LIBOSPF_LSA_VALIDATE_SCOPE;
        rc = libospf_lsa_validate(lsa, flags);
        if (rc != LIBOSPF_OK) {
            (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED,
                                       iface->id, NULL, 0, pkt);
            return rc;
        }
    }

    if (pkt->body.ls_update.lsa_count == 0u)
        return LIBOSPF_OK;

    direct_ack_headers = libospf_calloc(pkt->body.ls_update.lsa_count,
                                        sizeof(*direct_ack_headers));
    if (direct_ack_headers == NULL)
        return LIBOSPF_ERR_NOMEM;
    delayed_ack_count_before = impl->delayed_ack_count;

    for (i = 0; i < pkt->body.ls_update.lsa_count; i++) {
        const libospf_lsa_t *lsa = &pkt->body.ls_update.lsas[i];
        const ospf_area_t *area;
        const libospf_lsa_t *existing;
        libospf_lsdb_t *lsdb;
        ospf_flood_decision_t decision;
        ospf_lsa_arrival_t arrival;
        ospf_lsa_arrival_entry_t *arrival_entry;
        int record_arrival;
        int neighbor_was_loading;

        area = ospf_area_find_const(impl, iface->config.area_id);
        if (!ospf_area_lsa_allowed(area, lsa)) {
            rc = enqueue_lsa_event(impl, LIBOSPF_EVENT_LSA_IGNORED,
                                   iface->id, lsa);
            if (rc != LIBOSPF_OK)
                goto done;
            direct_ack_headers[direct_ack_count++] = *lsa;
            continue;
        }
        lsdb = engine_lsdb_for_lsa(impl, iface, lsa);
        if (lsdb == NULL) {
            rc = LIBOSPF_ERR_INVALID;
            goto done;
        }

        existing = NULL;
        record_arrival = lsa->adv_router != impl->config.router_id;
        if (lsa->adv_router == impl->config.router_id) {
            rc = ospf_flood_decide_self_originated(impl->config.router_id, lsa,
                                                   &decision);
        } else {
            memset(&arrival, 0, sizeof(arrival));
            arrival_entry = find_lsa_arrival_entry(impl, iface, lsa);
            if (arrival_entry != NULL) {
                arrival.valid = 1;
                arrival.last_arrival_ms = arrival_entry->last_arrival_ms;
                arrival.now_ms = impl->now_ms;
                arrival.min_ls_arrival_ms = OSPF_DEFAULT_MIN_LS_ARRIVAL_MS;
            }
            existing = libospf_lsdb_lookup(lsdb, lsa->scope, lsa->type,
                                           lsa->id, lsa->adv_router);
            rc = prepare_lsa_arrival_record(impl, iface, lsa);
            if (rc != LIBOSPF_OK)
                goto done;
            if (existing != NULL && ospf_neighbor_has_retransmission(
                                        impl, iface->id, pkt->header.router_id,
                                        lsa)) {
                rc = ospf_flood_decide_retransmitted_lsa(existing, lsa,
                                                         &decision);
                if (rc == LIBOSPF_OK && !decision.implicit_ack)
                    rc = ospf_flood_decide_received_lsa_with_arrival(
                        existing, lsa, &arrival, &decision);
            } else {
                rc = ospf_flood_decide_received_lsa_with_arrival(
                    existing, lsa, &arrival, &decision);
            }
        }
        if (rc != LIBOSPF_OK)
            goto done;
        if (decision.ack_action == OSPF_LSA_ACK_DIRECT) {
            direct_ack_headers[direct_ack_count++] = *lsa;
        } else if (decision.ack_action == OSPF_LSA_ACK_DELAYED) {
            rc = queue_delayed_lsa_ack(impl, iface, meta, pkt, lsa);
            if (rc != LIBOSPF_OK)
                goto done;
        }
        if (decision.implicit_ack) {
            rc = ospf_neighbor_on_lsa_ack(impl, iface->id,
                                          pkt->header.router_id, lsa);
            if (rc != LIBOSPF_OK && rc != LIBOSPF_ERR_NOT_FOUND)
                goto done;
        }
        if (decision.fight_back) {
            if (lsa->version == LIBOSPF_VERSION_3)
                rc = ospf_origin_fight_back_v3_self_lsa(impl, iface, lsa);
            else
                rc = ospf_origin_fight_back_v2_self_lsa(impl, iface, lsa);
            if (rc != LIBOSPF_OK)
                goto done;
            continue;
        }
        if (decision.flush_self) {
            if (lsa->version == LIBOSPF_VERSION_3)
                rc = ospf_origin_flush_received_v3_self_lsa(impl, iface, lsa);
            else
                rc = ospf_origin_flush_received_v2_self_lsa(impl, iface, lsa);
            if (rc != LIBOSPF_OK)
                goto done;
            continue;
        }

        if (!decision.install) {
            rc = enqueue_lsa_event(impl, decision.event_type, iface->id, lsa);
            if (rc != LIBOSPF_OK)
                goto done;
            if (record_arrival) {
                rc = record_lsa_arrival(impl, iface, lsa);
                if (rc != LIBOSPF_OK)
                    goto done;
            }
            continue;
        }

        if (decision.install) {
            rc = libospf_lsdb_install(lsdb, lsa);
            if (rc != LIBOSPF_OK)
                goto done;
            if (area != NULL && area->type == LIBOSPF_AREA_NSSA &&
                lsa->version == LIBOSPF_VERSION_2 &&
                lsa->scope == LIBOSPF_LSA_SCOPE_AREA &&
                (lsa->type == LIBOSPF_LSA_ROUTER ||
                 lsa->type == LIBOSPF_LSA_NSSA)) {
                rc = ospf_area_refresh_nssa_translator(
                    impl, iface->config.area_id);
                if (rc != LIBOSPF_OK)
                    goto done;
            }

            rc = enqueue_lsa_event(impl, decision.event_type, iface->id, lsa);
            if (rc != LIBOSPF_OK)
                goto done;
        }

        if (decision.flood_same_area) {
            rc = queue_lsa_flood_to_other_interfaces(impl, iface,
                                                     pkt->header.router_id,
                                                     lsa);
            if (rc != LIBOSPF_OK)
                goto done;
        }

        if (record_arrival) {
            rc = record_lsa_arrival(impl, iface, lsa);
            if (rc != LIBOSPF_OK)
                goto done;
        }

        neighbor_was_loading =
            find_neighbor_const(impl, iface->id, pkt->header.router_id)
                ->state == LIBOSPF_NEIGHBOR_LOADING;
        rc = ospf_neighbor_on_lsa_received(impl, iface->id,
                                           pkt->header.router_id, lsa);
        if (rc != LIBOSPF_OK)
            goto done;
        if (neighbor_was_loading &&
            interface_refreshes_v2_self_lsas_on_full(iface) &&
            neighbor_state_at_least(impl, iface->id, pkt->header.router_id,
                                    LIBOSPF_NEIGHBOR_FULL)) {
            rc = refresh_v2_self_lsas_on_full(impl, iface);
            if (rc != LIBOSPF_OK)
                goto done;
        }
    }

    if (direct_ack_count != 0u) {
        rc = queue_lsa_ack_headers(impl, iface, &meta->src,
                                   pkt->header.instance_id,
                                   direct_ack_headers, direct_ack_count);
    } else {
        rc = LIBOSPF_OK;
    }

done:
    while (rc != LIBOSPF_OK &&
           impl->delayed_ack_count > delayed_ack_count_before)
        remove_delayed_ack_at(impl, impl->delayed_ack_count - 1u);
    libospf_free(direct_ack_headers);
    return rc;
}

static libospf_err_t handle_ls_ack(ospf_engine_impl_t *impl,
                                   const ospf_interface_t *iface,
                                   const libospf_packet_t *pkt)
{
    size_t i;
    libospf_err_t rc;

    if (!neighbor_allows_database_exchange(impl, iface->id,
                                           pkt->header.router_id)) {
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED,
                                   iface->id, NULL, 0, pkt);
        return LIBOSPF_ERR_INVALID;
    }

    for (i = 0; i < pkt->body.ls_ack.lsa_count; i++) {
        rc = ospf_neighbor_on_lsa_ack(impl, iface->id, pkt->header.router_id,
                                      &pkt->body.ls_ack.headers[i]);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

static libospf_err_t queue_retransmission_update(ospf_engine_impl_t *impl,
                                                 ospf_interface_t *iface,
                                                 ospf_neighbor_t *neighbor,
                                                 uint64_t now_ms,
                                                 int *queued)
{
    libospf_packet_t update;
    libospf_packet_io_context_t ctx;
    libospf_outgoing_t out;
    uint8_t *raw_body = NULL;
    size_t raw_body_len = 4u;
    size_t offset = 4u;
    size_t due_count = 0;
    const libospf_addr_t *batch_dst = NULL;
    libospf_err_t rc;

    if (queued != NULL)
        *queued = 0;

    for (size_t i = 0; i < neighbor->retrans_count; i++) {
        const ospf_retrans_entry_t *entry = &neighbor->retransmissions[i];
        const libospf_lsa_t *lsa;
        libospf_lsa_t key_lsa;
        libospf_lsdb_t *lsdb;
        libospf_lsa_scope_t scope;

        if (entry->next_rxmt_ms > now_ms)
            continue;
        if (batch_dst == NULL)
            batch_dst = &entry->dst;
        else if (!ospf_addr_active_equal(&entry->dst, batch_dst))
            continue;

        scope = lsa_scope_from_request_type(iface->config.version,
                                            entry->key.raw_type);
        memset(&key_lsa, 0, sizeof(key_lsa));
        key_lsa.scope = scope;
        lsdb = engine_lsdb_for_lsa(impl, iface, &key_lsa);
        lsa = libospf_lsdb_lookup_raw_type(lsdb, scope,
                                           entry->key.raw_type, entry->key.id,
                                           entry->key.adv_router);
        if (lsa == NULL)
            continue;
        if (lsa->length > LIBOSPF_MAX_PACKET_LEN - raw_body_len)
            return LIBOSPF_ERR_BUFFER;
        raw_body_len += lsa->length;
        due_count++;
    }

    if (due_count == 0 || batch_dst == NULL)
        return LIBOSPF_OK;

    raw_body = libospf_malloc(raw_body_len);
    if (raw_body == NULL)
        return LIBOSPF_ERR_NOMEM;
    memset(raw_body, 0, raw_body_len);
    ospf_put_u32(raw_body, (uint32_t)due_count);

    for (size_t i = 0; i < neighbor->retrans_count; i++) {
        ospf_retrans_entry_t *entry = &neighbor->retransmissions[i];
        const libospf_lsa_t *lsa;
        libospf_lsa_t key_lsa;
        libospf_lsdb_t *lsdb;
        libospf_lsa_scope_t scope;
        size_t lsa_len = 0;

        if (entry->next_rxmt_ms > now_ms)
            continue;
        if (!ospf_addr_active_equal(&entry->dst, batch_dst))
            continue;

        scope = lsa_scope_from_request_type(iface->config.version,
                                            entry->key.raw_type);
        memset(&key_lsa, 0, sizeof(key_lsa));
        key_lsa.scope = scope;
        lsdb = engine_lsdb_for_lsa(impl, iface, &key_lsa);
        lsa = libospf_lsdb_lookup_raw_type(lsdb, scope,
                                           entry->key.raw_type, entry->key.id,
                                           entry->key.adv_router);
        if (lsa == NULL)
            continue;

        rc = libospf_lsa_write(lsa, raw_body + offset,
                               raw_body_len - offset, &lsa_len);
        if (rc != LIBOSPF_OK) {
            libospf_free(raw_body);
            return rc;
        }
        offset += lsa_len;
        entry->next_rxmt_ms =
            iface->config.rxmt_interval_ms == 0
                ? UINT64_MAX
                : saturating_add_u64(now_ms, iface->config.rxmt_interval_ms);
    }

    memset(&out, 0, sizeof(out));
    memset(&ctx, 0, sizeof(ctx));
    libospf_packet_init(&update);
    update.version = iface->config.version;
    update.type = LIBOSPF_PACKET_LS_UPDATE;
    update.raw_type = LIBOSPF_PACKET_LS_UPDATE;
    update.header.router_id = impl->config.router_id;
    update.header.area_id = iface->config.area_id;
    update.header.instance_id = iface->config.instance_id;
    update.raw_body = raw_body;
    update.raw_body_len = raw_body_len;
    apply_ospfv2_auth_from_interface(&update, &ctx, iface);

    out.if_id = iface->id;
    out.dst = *batch_dst;
    out.ttl = 1;
    if (iface->config.version == LIBOSPF_VERSION_3) {
        ctx.src = iface->config.tx_src;
        ctx.dst = out.dst;
    }

    rc = write_packet_to_outgoing(&update, &ctx, &out);
    update.raw_body = NULL;
    update.raw_body_len = 0;
    libospf_packet_destroy(&update);
    libospf_free(raw_body);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = enqueue_outgoing(impl, &out);
    if (rc != LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    else if (queued != NULL)
        *queued = 1;
    return rc;
}

static size_t lsa_ack_max_header_count(libospf_version_t version)
{
    size_t header_len = version == LIBOSPF_VERSION_3 ? LIBOSPF_OSPFV3_HEADER_LEN
                                                     : LIBOSPF_OSPFV2_HEADER_LEN;

    return (LIBOSPF_MAX_PACKET_LEN - header_len) / OSPF_LSA_HEADER_LEN;
}

static libospf_err_t flush_due_delayed_acks(ospf_engine_impl_t *impl,
                                             uint64_t now_ms)
{
    size_t i = 0;
    libospf_lsa_t *headers = NULL;
    size_t *remove_indexes = NULL;
    size_t scratch_capacity = 0;
    libospf_err_t rc = LIBOSPF_OK;

    while (i < impl->delayed_ack_count) {
        ospf_delayed_ack_entry_t *entry = &impl->delayed_acks[i];
        ospf_interface_t *iface;
        size_t max_header_count;
        size_t header_count = 0;
        size_t remove_count = 0;
        size_t j;

        if (entry->deadline_ms > now_ms) {
            i++;
            continue;
        }

        iface = find_interface(impl, entry->if_id);
        if (iface == NULL) {
            remove_delayed_ack_at(impl, i);
            continue;
        }
        max_header_count = lsa_ack_max_header_count(iface->config.version);
        if (scratch_capacity < max_header_count) {
            libospf_lsa_t *new_headers;
            size_t *new_remove_indexes;

            new_headers = libospf_realloc(headers,
                                          max_header_count * sizeof(*headers));
            if (new_headers == NULL) {
                rc = LIBOSPF_ERR_NOMEM;
                break;
            }
            headers = new_headers;
            new_remove_indexes = libospf_realloc(
                remove_indexes, max_header_count * sizeof(*remove_indexes));
            if (new_remove_indexes == NULL) {
                rc = LIBOSPF_ERR_NOMEM;
                break;
            }
            remove_indexes = new_remove_indexes;
            scratch_capacity = max_header_count;
        }
        if (headers == NULL || remove_indexes == NULL) {
            libospf_free(remove_indexes);
            libospf_free(headers);
            return LIBOSPF_ERR_NOMEM;
        }

        headers[header_count++] = entry->header;
        remove_indexes[remove_count++] = i;
        for (j = i + 1u; j < impl->delayed_ack_count; j++) {
            ospf_delayed_ack_entry_t *candidate = &impl->delayed_acks[j];

            if (candidate->deadline_ms <= now_ms &&
                candidate->if_id == entry->if_id &&
                candidate->router_id == entry->router_id &&
                candidate->instance_id == entry->instance_id &&
                ospf_addr_active_equal(&candidate->dst, &entry->dst) &&
                header_count < max_header_count) {
                headers[header_count++] = candidate->header;
                remove_indexes[remove_count++] = j;
            }
        }

        rc = queue_lsa_ack_headers(impl, iface, &entry->dst, entry->instance_id,
                                   headers, header_count);
        if (rc != LIBOSPF_OK)
            break;
        while (remove_count > 0u)
            remove_delayed_ack_at(impl, remove_indexes[--remove_count]);
    }

    libospf_free(remove_indexes);
    libospf_free(headers);
    return rc;
}

static uint32_t interval_ms_to_seconds(uint64_t interval_ms)
{
    return (uint32_t)(interval_ms / 1000u);
}

static int hello_parameters_valid(const ospf_engine_impl_t *impl,
                                  const ospf_interface_t *iface,
                                  const libospf_packet_t *pkt)
{
    const libospf_hello_body_t *hello = &pkt->body.hello;
    const uint32_t ospfv2_external_routing_capability = 0x02u;
    const ospf_area_t *area;

    if (hello->hello_interval !=
        interval_ms_to_seconds(iface->config.hello_interval_ms))
        return 0;
    if (hello->dead_interval !=
        interval_ms_to_seconds(iface->config.dead_interval_ms))
        return 0;

    if (iface->config.version == LIBOSPF_VERSION_2 &&
        (iface->config.type == LIBOSPF_IF_BROADCAST ||
         iface->config.type == LIBOSPF_IF_NBMA) &&
        hello->network_mask != iface->config.ipv4_mask)
        return 0;

    area = ospf_area_find_const(impl, iface->config.area_id);
    if (iface->config.version == LIBOSPF_VERSION_2) {
        int external_capable_area =
            area == NULL || area->type == LIBOSPF_AREA_NORMAL;
        int hello_external_capable =
            (hello->options & ospfv2_external_routing_capability) != 0u;

        if (external_capable_area != hello_external_capable)
            return 0;
    }

    return 1;
}

static libospf_err_t validate_ospfv2_auth(const ospf_interface_t *iface,
                                          const libospf_rx_meta_t *meta,
                                          const libospf_packet_t *pkt,
                                          const uint8_t *buf, size_t len)
{
    libospf_auth_verify_request_t req;

    if (pkt->header.auth_type == LIBOSPF_AUTH_NONE)
        return LIBOSPF_OK;
    if (iface->config.auth_keyring == NULL)
        return LIBOSPF_ERR_AUTH;

    memset(&req, 0, sizeof(req));
    req.version = LIBOSPF_VERSION_2;
    req.packet = buf;
    req.packet_len = len;
    req.external_security_valid =
        meta != NULL ? meta->external_security_valid : 0;

    if (pkt->header.auth_type == LIBOSPF_AUTH_SIMPLE) {
        req.digest = pkt->header.auth_data;
        req.digest_len = sizeof(pkt->header.auth_data);
    } else if (pkt->header.auth_type == LIBOSPF_AUTH_CRYPTO) {
        req.key_id = pkt->header.crypto_key_id;
        req.sequence = pkt->header.crypto_sequence;
        req.digest = pkt->header.crypto_digest;
        req.digest_len = pkt->header.crypto_auth_data_len;
    }

    return libospf_auth_keyring_verify(iface->config.auth_keyring, &req);
}

static libospf_err_t validate_received_packet(const ospf_engine_impl_t *impl,
                                              const ospf_interface_t *iface,
                                              const libospf_rx_meta_t *meta,
                                              const libospf_packet_t *pkt,
                                              const uint8_t *buf, size_t len)
{
    if (!rx_meta_link_scope_valid(iface, meta))
        return LIBOSPF_ERR_INVALID;
    if (pkt->header.area_id != iface->config.area_id)
        return LIBOSPF_ERR_INVALID;
    if (pkt->header.router_id == impl->config.router_id)
        return LIBOSPF_ERR_INVALID;
    if (iface->config.version == LIBOSPF_VERSION_2) {
        libospf_err_t rc = validate_ospfv2_auth(iface, meta, pkt, buf, len);
        if (rc != LIBOSPF_OK)
            return rc;
    }
    if (iface->config.version == LIBOSPF_VERSION_3 &&
        (pkt->header.instance_id != iface->config.instance_id ||
         pkt->header.reserved != 0))
        return LIBOSPF_ERR_INVALID;
    if (pkt->type == LIBOSPF_PACKET_HELLO &&
        !hello_parameters_valid(impl, iface, pkt))
        return LIBOSPF_ERR_INVALID;

    return LIBOSPF_OK;
}

libospf_err_t libospf_engine_init(libospf_engine_t *engine,
                                  const libospf_engine_config_t *cfg)
{
    ospf_engine_impl_t *impl;

    if (engine == NULL || cfg == NULL || !valid_version_mode(cfg->version_mode))
        return LIBOSPF_ERR_INVALID;

    memset(engine, 0, sizeof(*engine));

    impl = libospf_calloc(1, sizeof(*impl));
    if (impl == NULL)
        return LIBOSPF_ERR_NOMEM;

    if (libospf_lsdb_init(&impl->as_lsdb) != LIBOSPF_OK) {
        libospf_free(impl);
        return LIBOSPF_ERR_NOMEM;
    }

    impl->events = ospf_queue_new(free_event_item);
    impl->outgoing = ospf_queue_new(free_outgoing_item);
    if (impl->events == NULL || impl->outgoing == NULL ||
        ospf_lock_init(&impl->lock) != 0) {
        libospf_lsdb_destroy(&impl->as_lsdb);
        ospf_queue_free(impl->events);
        ospf_queue_free(impl->outgoing);
        libospf_free(impl);
        return LIBOSPF_ERR_NOMEM;
    }

    impl->config = *cfg;
    impl->next_if_id = 1;
    engine->impl = impl;

    return LIBOSPF_OK;
}

void libospf_engine_destroy(libospf_engine_t *engine)
{
    ospf_engine_impl_t *impl;
    size_t i;

    if (engine == NULL || engine->impl == NULL)
        return;

    impl = engine->impl;
    ospf_lock_destroy(&impl->lock);
    libospf_lsdb_destroy(&impl->as_lsdb);
    ospf_queue_free(impl->events);
    ospf_queue_free(impl->outgoing);
    for (i = 0; i < impl->area_count; i++) {
        libospf_free(impl->areas[i].nssa_translated_type5s);
        if (impl->areas[i].lsdb_initialized)
            libospf_lsdb_destroy(&impl->areas[i].lsdb);
    }
    for (i = 0; i < impl->interface_count; i++) {
        if (impl->interfaces[i].link_lsdb_initialized)
            libospf_lsdb_destroy(&impl->interfaces[i].link_lsdb);
    }
    for (i = 0; i < impl->neighbor_count; i++) {
        libospf_free(impl->neighbors[i].requests);
        libospf_free(impl->neighbors[i].db_summary);
        libospf_free(impl->neighbors[i].retransmissions);
    }
    libospf_free(impl->neighbors);
    libospf_free(impl->lsa_arrivals);
    libospf_free(impl->self_lsas);
    libospf_free(impl->delayed_acks);
    libospf_free(impl->virtual_links);
    libospf_free(impl->areas);
    libospf_free(impl->interfaces);
    libospf_free(impl);
    engine->impl = NULL;
}

libospf_err_t
libospf_engine_add_interface(libospf_engine_t *engine,
                             const libospf_interface_config_t *cfg,
                             libospf_if_id_t *if_id)
{
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    libospf_err_t rc;

    if (engine == NULL || engine->impl == NULL || cfg == NULL ||
        if_id == NULL || !interface_config_valid(cfg))
        return LIBOSPF_ERR_INVALID;
    if (cfg->type == LIBOSPF_IF_VIRTUAL_LINK)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    if (!engine_allows_version(impl, cfg->version))
        return LIBOSPF_ERR_INVALID;

    ospf_lock_lock(&impl->lock);
    if (impl->area_registry_active &&
        ospf_area_find_const(impl, cfg->area_id) == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    rc = ensure_interface_capacity(impl);
    if (rc != LIBOSPF_OK) {
        ospf_lock_unlock(&impl->lock);
        return rc;
    }

    if (impl->next_if_id == 0) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_INVALID;
    }

    iface = &impl->interfaces[impl->interface_count++];
    memset(iface, 0, sizeof(*iface));
    rc = libospf_lsdb_init(&iface->link_lsdb);
    if (rc != LIBOSPF_OK) {
        impl->interface_count--;
        ospf_lock_unlock(&impl->lock);
        return rc;
    }
    iface->link_lsdb_initialized = 1;
    iface->id = impl->next_if_id++;
    iface->config = *cfg;
    if (!impl->area_registry_active &&
        ospf_area_ensure(impl, cfg->area_id, LIBOSPF_AREA_NORMAL) == NULL) {
        libospf_lsdb_destroy(&iface->link_lsdb);
        iface->link_lsdb_initialized = 0;
        impl->interface_count--;
        impl->next_if_id = iface->id;
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOMEM;
    }
    rc = ospf_interface_enter_initial_state(impl, iface);
    if (rc != LIBOSPF_OK) {
        libospf_lsdb_destroy(&iface->link_lsdb);
        iface->link_lsdb_initialized = 0;
        impl->interface_count--;
        impl->next_if_id = iface->id;
        ospf_lock_unlock(&impl->lock);
        return rc;
    }
    iface->hello_deadline_ms = cfg->hello_interval_ms;
    if ((cfg->type == LIBOSPF_IF_BROADCAST || cfg->type == LIBOSPF_IF_NBMA) &&
        cfg->dead_interval_ms != 0u)
        iface->waiting_deadline_ms =
            saturating_add_u64(impl->now_ms, cfg->dead_interval_ms);
    *if_id = iface->id;
    if (cfg->version == LIBOSPF_VERSION_3) {
        rc = ospf_origin_refresh_v3_router_lsa(impl);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            return rc;
        }
    }
    ospf_lock_unlock(&impl->lock);

    return LIBOSPF_OK;
}

libospf_err_t libospf_engine_feed_datagram(libospf_engine_t *engine,
                                           libospf_if_id_t if_id,
                                           const libospf_rx_meta_t *meta,
                                           const uint8_t *buf, size_t len)
{
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    ospf_interface_t iface_snapshot;
    libospf_packet_t pkt;
    size_t header_len;
    uint16_t declared_len;
    size_t consumed;
    libospf_err_t rc;

    if (engine == NULL || engine->impl == NULL || meta == NULL ||
        (buf == NULL && len != 0))
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    libospf_packet_init(&pkt);
    ospf_lock_lock(&impl->lock);
    iface = find_interface(impl, if_id);
    if (iface == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }
    iface_snapshot = *iface;
    ospf_lock_unlock(&impl->lock);

    if (buf == NULL || len == 0) {
        ospf_lock_lock(&impl->lock);
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED, if_id,
                                   buf, len, NULL);
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_BAD_LEN;
    }

    if (len > LIBOSPF_MAX_PACKET_LEN) {
        ospf_lock_lock(&impl->lock);
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED, if_id,
                                   buf, len, NULL);
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_BAD_LEN;
    }

    if (len != 0 && buf[0] != (uint8_t)iface_snapshot.config.version) {
        ospf_lock_lock(&impl->lock);
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED, if_id,
                                   buf, len, NULL);
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_BAD_TYPE;
    }

    header_len = iface_snapshot.config.version == LIBOSPF_VERSION_2 ?
                     LIBOSPF_OSPFV2_HEADER_LEN :
                     LIBOSPF_OSPFV3_HEADER_LEN;
    if (len < header_len) {
        ospf_lock_lock(&impl->lock);
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED, if_id,
                                   buf, len, NULL);
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_BAD_LEN;
    }

    declared_len = ospf_get_u16(buf + 2);
    if (declared_len < header_len || declared_len > len) {
        ospf_lock_lock(&impl->lock);
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED, if_id,
                                   buf, len, NULL);
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_BAD_LEN;
    }
    if (iface_snapshot.config.version == LIBOSPF_VERSION_2 &&
        ospf_get_u16(buf + 14) == LIBOSPF_AUTH_CRYPTO) {
        size_t digest_len = buf[19];
        size_t expected_len;

        if (digest_len > SIZE_MAX - (size_t)declared_len) {
            ospf_lock_lock(&impl->lock);
            (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED,
                                       if_id, buf, len, NULL);
            ospf_lock_unlock(&impl->lock);
            return LIBOSPF_ERR_BAD_LEN;
        }
        expected_len = (size_t)declared_len + digest_len;
        if (expected_len != len) {
            ospf_lock_lock(&impl->lock);
            (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED,
                                       if_id, buf, len, NULL);
            ospf_lock_unlock(&impl->lock);
            return LIBOSPF_ERR_BAD_LEN;
        }
    } else if (declared_len != len) {
        ospf_lock_lock(&impl->lock);
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED, if_id,
                                   buf, len, NULL);
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_BAD_LEN;
    }

    if (!rx_meta_link_scope_valid(&iface_snapshot, meta)) {
        ospf_lock_lock(&impl->lock);
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED, if_id,
                                   buf, len, NULL);
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_INVALID;
    }

    consumed = 0;
    if (iface_snapshot.config.version == LIBOSPF_VERSION_3) {
        libospf_packet_io_context_t ctx;

        memset(&ctx, 0, sizeof(ctx));
        ctx.src = meta->src;
        ctx.dst = meta->dst;
        rc = libospf_packet_parse_with_context(&pkt,
                                               iface_snapshot.config.version,
                                               &ctx, buf, len, &consumed);
    } else {
        rc = libospf_packet_parse(&pkt, iface_snapshot.config.version, buf, len,
                                  &consumed);
    }
    if (rc == LIBOSPF_OK && consumed != len)
        rc = LIBOSPF_ERR_BAD_LEN;
    if (rc != LIBOSPF_OK) {
        ospf_lock_lock(&impl->lock);
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED, if_id,
                                   buf, len, NULL);
        ospf_lock_unlock(&impl->lock);
        libospf_packet_destroy(&pkt);
        return rc;
    }

    rc = validate_received_packet(impl, &iface_snapshot, meta, &pkt, buf, len);
    if (rc != LIBOSPF_OK) {
        ospf_lock_lock(&impl->lock);
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED, if_id,
                                   buf, len, &pkt);
        ospf_lock_unlock(&impl->lock);
        libospf_packet_destroy(&pkt);
        return rc;
    }

    if (pkt.type == LIBOSPF_PACKET_UNKNOWN) {
        ospf_lock_lock(&impl->lock);
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED, if_id,
                                   buf, len, &pkt);
        ospf_lock_unlock(&impl->lock);
        libospf_packet_destroy(&pkt);
        return LIBOSPF_ERR_BAD_TYPE;
    }

    ospf_lock_lock(&impl->lock);
    if (pkt.type == LIBOSPF_PACKET_HELLO) {
        ospf_interface_t *current_iface = find_interface(impl, if_id);
        int adjacency_started = 0;
        int adjacency_db_desc_reserved = 0;
        int was_two_way_or_higher = 0;
        int was_full = 0;
        ospf_pending_outgoing_t pending_db_desc;
        uint32_t dd_sequence;

        memset(&pending_db_desc, 0, sizeof(pending_db_desc));
        if (current_iface == NULL) {
            ospf_lock_unlock(&impl->lock);
            libospf_packet_destroy(&pkt);
            return LIBOSPF_ERR_NOT_FOUND;
        }
        was_two_way_or_higher =
            neighbor_state_at_least(impl, current_iface->id,
                                    pkt.header.router_id,
                                    LIBOSPF_NEIGHBOR_TWO_WAY);
        was_full = neighbor_state_at_least(impl, current_iface->id,
                                           pkt.header.router_id,
                                           LIBOSPF_NEIGHBOR_FULL);
        rc = ospf_neighbor_on_hello(impl, current_iface, meta, &pkt);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            libospf_packet_destroy(&pkt);
            return rc;
        }
        if (current_iface->config.version == LIBOSPF_VERSION_2 &&
            current_iface->config.type == LIBOSPF_IF_BROADCAST &&
            current_iface->state == LIBOSPF_INTERFACE_DR && was_full &&
            !neighbor_state_at_least(impl, current_iface->id,
                                     pkt.header.router_id,
                                     LIBOSPF_NEIGHBOR_FULL)) {
            rc = ospf_origin_refresh_v2_network_lsa_with_retry(impl,
                                                               current_iface);
            if (rc != LIBOSPF_OK) {
                ospf_lock_unlock(&impl->lock);
                libospf_packet_destroy(&pkt);
                return rc;
            }
        }
        if (current_iface->config.version == LIBOSPF_VERSION_3 && was_full &&
            !neighbor_state_at_least(impl, current_iface->id,
                                     pkt.header.router_id,
                                     LIBOSPF_NEIGHBOR_FULL)) {
            rc = ospf_origin_refresh_self_lsas(impl);
            if (rc != LIBOSPF_OK) {
                ospf_lock_unlock(&impl->lock);
                libospf_packet_destroy(&pkt);
                return rc;
            }
        }
        if ((current_iface->config.version == LIBOSPF_VERSION_2 ||
             current_iface->config.version == LIBOSPF_VERSION_3) &&
            (current_iface->config.type == LIBOSPF_IF_BROADCAST ||
             current_iface->config.type == LIBOSPF_IF_NBMA) &&
            (current_iface->state != LIBOSPF_INTERFACE_WAITING ||
             pkt.body.hello.designated_router != 0u ||
             pkt.body.hello.backup_designated_router != 0u)) {
            rc = ospf_interface_recalculate_dr(impl, current_iface);
            if (rc != LIBOSPF_OK) {
                ospf_lock_unlock(&impl->lock);
                libospf_packet_destroy(&pkt);
                return rc;
            }
        }
        dd_sequence = (uint32_t)(impl->now_ms + impl->config.router_id +
                                 pkt.header.router_id);
        if (dd_sequence == 0u)
            dd_sequence = 1u;
        if (!was_two_way_or_higher) {
            if (current_iface->config.type == LIBOSPF_IF_POINT_TO_POINT ||
                current_iface->config.type == LIBOSPF_IF_VIRTUAL_LINK) {
                ospf_neighbor_t *neighbor =
                    find_neighbor(impl, current_iface->id,
                                  pkt.header.router_id);

                if (neighbor != NULL) {
                    rc = neighbor_build_db_summary(impl, current_iface,
                                                   neighbor);
                    if (rc != LIBOSPF_OK) {
                        ospf_lock_unlock(&impl->lock);
                        libospf_packet_destroy(&pkt);
                        return rc;
                    }
                    rc = reserve_initial_db_desc(impl, current_iface, meta,
                                                 neighbor, dd_sequence,
                                                 &pending_db_desc);
                    if (rc != LIBOSPF_OK) {
                        ospf_lock_unlock(&impl->lock);
                        libospf_packet_destroy(&pkt);
                        return rc;
                    }
                    adjacency_db_desc_reserved = 1;
                }
            }
            rc = ospf_neighbor_maybe_start_adjacency(
                impl, current_iface, pkt.header.router_id, dd_sequence,
                &adjacency_started);
            if (rc != LIBOSPF_OK) {
                ospf_engine_abort_pending_outgoing(&pending_db_desc);
                ospf_lock_unlock(&impl->lock);
                libospf_packet_destroy(&pkt);
                return rc;
            }
        }
        if (adjacency_started) {
            if (!adjacency_db_desc_reserved) {
                ospf_neighbor_t *neighbor =
                    find_neighbor(impl, current_iface->id,
                                  pkt.header.router_id);

                if (neighbor == NULL) {
                    ospf_lock_unlock(&impl->lock);
                    libospf_packet_destroy(&pkt);
                    return LIBOSPF_ERR_NOT_FOUND;
                }
                rc = neighbor_build_db_summary(impl, current_iface, neighbor);
                if (rc != LIBOSPF_OK) {
                    ospf_lock_unlock(&impl->lock);
                    libospf_packet_destroy(&pkt);
                    return rc;
                }
                rc = queue_initial_db_desc(impl, current_iface, meta,
                                           neighbor, dd_sequence);
                if (rc != LIBOSPF_OK) {
                    ospf_lock_unlock(&impl->lock);
                    libospf_packet_destroy(&pkt);
                    return rc;
                }
            } else {
                ospf_engine_commit_pending_outgoing(impl, &pending_db_desc);
            }
        } else {
            ospf_engine_abort_pending_outgoing(&pending_db_desc);
        }
    } else if (pkt.type == LIBOSPF_PACKET_LS_UPDATE) {
        rc = handle_ls_update(impl, &iface_snapshot, meta, &pkt);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            libospf_packet_destroy(&pkt);
            return rc;
        }
    } else if (pkt.type == LIBOSPF_PACKET_LS_REQ) {
        rc = handle_ls_request(impl, &iface_snapshot, meta, &pkt);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            libospf_packet_destroy(&pkt);
            return rc;
        }
    } else if (pkt.type == LIBOSPF_PACKET_DB_DESC) {
        rc = handle_db_desc(impl, &iface_snapshot, meta, &pkt);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            libospf_packet_destroy(&pkt);
            return rc;
        }
    } else if (pkt.type == LIBOSPF_PACKET_LS_ACK) {
        rc = handle_ls_ack(impl, &iface_snapshot, &pkt);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            libospf_packet_destroy(&pkt);
            return rc;
        }
    }

    rc = enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_ACCEPTED, if_id, buf,
                              len, &pkt);
    ospf_lock_unlock(&impl->lock);
    libospf_packet_destroy(&pkt);

    return rc;
}

libospf_err_t libospf_engine_tick(libospf_engine_t *engine, uint64_t now_ms)
{
    ospf_engine_impl_t *impl;
    size_t i;
    libospf_err_t rc = LIBOSPF_OK;

    if (engine == NULL || engine->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    impl->now_ms = now_ms;
    rc = ospf_origin_retry_pending_v2_network_lsas(impl);
    if (rc == LIBOSPF_OK)
        rc = ospf_origin_refresh_due_self_lsas(impl, now_ms);
    if (rc == LIBOSPF_OK) {
        for (i = 0; i < impl->interface_count; i++) {
            ospf_interface_t *iface = &impl->interfaces[i];

            if (iface->state == LIBOSPF_INTERFACE_WAITING &&
                iface->waiting_deadline_ms != 0u &&
                iface->waiting_deadline_ms <= now_ms) {
                rc = ospf_interface_on_wait_timer(impl, iface);
                if (rc != LIBOSPF_OK)
                    break;
            }
        }
    }
    if (rc == LIBOSPF_OK) {
        for (i = 0; i < impl->interface_count; i++) {
            ospf_interface_t *iface = &impl->interfaces[i];

            if (iface->hello_deadline_ms <= now_ms) {
                rc = queue_hello(impl, iface);
                if (rc != LIBOSPF_OK)
                    break;
                advance_deadline_past(&iface->hello_deadline_ms,
                                      iface->config.hello_interval_ms, now_ms);
            }
        }
    }
    if (rc == LIBOSPF_OK) {
        for (i = 0; i < impl->neighbor_count; i++) {
            ospf_neighbor_t *neighbor = &impl->neighbors[i];
            ospf_interface_t *iface = find_interface(impl, neighbor->if_id);
            libospf_neighbor_state_t old_state = neighbor->state;

            rc = ospf_neighbor_on_deadline(impl, neighbor, now_ms);
            if (rc != LIBOSPF_OK)
                break;
            rc = handle_neighbor_full_drop_side_effects(impl, iface,
                                                        old_state, neighbor);
            if (rc != LIBOSPF_OK)
                break;
        }
    }
    if (rc == LIBOSPF_OK)
        rc = flush_due_delayed_acks(impl, now_ms);
    if (rc == LIBOSPF_OK) {
        for (i = 0; i < impl->neighbor_count; i++) {
            ospf_neighbor_t *neighbor = &impl->neighbors[i];
            ospf_interface_t *iface = find_interface(impl, neighbor->if_id);
            int queued;

            if (iface == NULL || neighbor->state < LIBOSPF_NEIGHBOR_EXCHANGE)
                continue;
            do {
                rc = queue_retransmission_update(impl, iface, neighbor,
                                                 now_ms, &queued);
                if (rc != LIBOSPF_OK)
                    break;
            } while (queued);
            if (rc != LIBOSPF_OK)
                break;
        }
    }
    if (rc == LIBOSPF_OK)
        rc = engine_age_lsas(impl, now_ms);
    ospf_lock_unlock(&impl->lock);

    return rc;
}

libospf_err_t libospf_engine_next_deadline(const libospf_engine_t *engine,
                                           uint64_t *deadline_ms)
{
    ospf_engine_impl_t *impl;
    uint64_t earliest = 0;
    size_t i;
    int found = 0;

    if (engine == NULL || engine->impl == NULL || deadline_ms == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    for (i = 0; i < impl->interface_count; i++) {
        uint64_t candidate = impl->interfaces[i].hello_deadline_ms;

        if (!found || candidate < earliest) {
            earliest = candidate;
            found = 1;
        }
        if (impl->interfaces[i].state == LIBOSPF_INTERFACE_WAITING &&
            impl->interfaces[i].waiting_deadline_ms != 0u) {
            candidate = impl->interfaces[i].waiting_deadline_ms;
            if (!found || candidate < earliest) {
                earliest = candidate;
                found = 1;
            }
        }
    }
    for (i = 0; i < impl->neighbor_count; i++) {
        uint64_t candidate = impl->neighbors[i].dead_deadline_ms;

        if (impl->neighbors[i].state == LIBOSPF_NEIGHBOR_DOWN)
            continue;
        if (!found || candidate < earliest) {
            earliest = candidate;
            found = 1;
        }
        for (size_t j = 0; j < impl->neighbors[i].retrans_count; j++) {
            candidate = impl->neighbors[i].retransmissions[j].next_rxmt_ms;
            if (!found || candidate < earliest) {
                earliest = candidate;
                found = 1;
            }
        }
    }
    for (i = 0; i < impl->delayed_ack_count; i++) {
        uint64_t candidate = impl->delayed_acks[i].deadline_ms;

        if (!found || candidate < earliest) {
            earliest = candidate;
            found = 1;
        }
    }
    for (i = 0; i < impl->self_lsa_count; i++) {
        uint64_t candidate = impl->self_lsas[i].refresh_deadline_ms;

        if (candidate == 0u)
            continue;
        if (!found || candidate < earliest) {
            earliest = candidate;
            found = 1;
        }
    }

    if (!found) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    *deadline_ms = earliest;
    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

libospf_err_t
libospf_engine_neighbor_liveness(libospf_engine_t *engine,
                                 libospf_if_id_t if_id, uint32_t router_id,
                                 libospf_neighbor_liveness_t liveness)
{
    ospf_engine_impl_t *impl;
    ospf_neighbor_t *neighbor;
    ospf_interface_t *iface;
    libospf_neighbor_state_t old_state;
    libospf_err_t rc = LIBOSPF_OK;

    if (engine == NULL || engine->impl == NULL ||
        (liveness != LIBOSPF_NEIGHBOR_LIVENESS_UP &&
         liveness != LIBOSPF_NEIGHBOR_LIVENESS_DOWN))
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    neighbor = find_neighbor(impl, if_id, router_id);
    if (neighbor == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    if (liveness == LIBOSPF_NEIGHBOR_LIVENESS_DOWN) {
        iface = find_interface(impl, if_id);
        old_state = neighbor->state;
        neighbor->dead_deadline_ms = impl->now_ms;
        rc = ospf_neighbor_on_deadline(impl, neighbor, impl->now_ms);
        if (rc == LIBOSPF_OK)
            rc = handle_neighbor_full_drop_side_effects(impl, iface,
                                                        old_state, neighbor);
    }

    ospf_lock_unlock(&impl->lock);
    return rc;
}

static libospf_err_t
engine_lsdb_snapshot_filtered(const libospf_engine_t *engine,
                              const libospf_lsdb_filter_t *filter,
                              libospf_lsdb_snapshot_t *snapshot);

libospf_err_t
libospf_engine_lsdb_snapshot(const libospf_engine_t *engine,
                             libospf_lsdb_snapshot_t *snapshot)
{
    return engine_lsdb_snapshot_filtered(engine, NULL, snapshot);
}

static int engine_snapshot_include_area(
    const libospf_lsdb_filter_t *filter, const ospf_area_t *area)
{
    if (filter == NULL)
        return 1;
    if (filter->match_area_id && filter->area_id != area->id)
        return 0;
    if (filter->match_if_id)
        return 0;
    return 1;
}

static int engine_snapshot_include_link(
    const libospf_lsdb_filter_t *filter, const ospf_interface_t *iface)
{
    if (filter == NULL)
        return 1;
    if (filter->match_area_id && filter->area_id != iface->config.area_id)
        return 0;
    if (filter->match_if_id && filter->if_id != iface->id)
        return 0;
    return 1;
}

static int engine_snapshot_include_as(const libospf_lsdb_filter_t *filter)
{
    if (filter == NULL)
        return 1;
    return !filter->match_area_id && !filter->match_if_id;
}

static libospf_err_t
engine_snapshot_append(libospf_lsdb_snapshot_t *dst,
                       libospf_lsdb_snapshot_t *src)
{
    const libospf_lsa_t **items;
    size_t new_count;
    size_t i;

    if (src->count == 0) {
        libospf_free(src->items);
        src->items = NULL;
        return LIBOSPF_OK;
    }

    new_count = dst->count + src->count;
    if (new_count < dst->count)
        return LIBOSPF_ERR_NOMEM;
    items = libospf_realloc(dst->items, new_count * sizeof(*items));
    if (items == NULL)
        return LIBOSPF_ERR_NOMEM;

    dst->items = items;
    for (i = 0; i < src->count; i++)
        dst->items[dst->count + i] = src->items[i];
    dst->count = new_count;
    libospf_free(src->items);
    src->items = NULL;
    src->count = 0;
    return LIBOSPF_OK;
}

static libospf_err_t
engine_snapshot_append_lsdb(libospf_lsdb_snapshot_t *dst,
                            const libospf_lsdb_t *lsdb,
                            const libospf_lsdb_filter_t *filter)
{
    libospf_lsdb_snapshot_t partial = {0};
    libospf_err_t rc;

    rc = libospf_lsdb_snapshot_filtered(lsdb, filter, &partial);
    if (rc != LIBOSPF_OK)
        return rc;

    rc = engine_snapshot_append(dst, &partial);
    if (rc != LIBOSPF_OK)
        libospf_lsdb_snapshot_destroy(&partial);
    return rc;
}

static libospf_err_t
engine_lsdb_snapshot_filtered(const libospf_engine_t *engine,
                              const libospf_lsdb_filter_t *filter,
                              libospf_lsdb_snapshot_t *snapshot)
{
    ospf_engine_impl_t *impl;
    libospf_err_t rc;
    size_t i;

    if (engine == NULL || engine->impl == NULL || snapshot == NULL)
        return LIBOSPF_ERR_INVALID;

    snapshot->items = NULL;
    snapshot->count = 0;
    impl = engine->impl;

    ospf_lock_lock(&impl->lock);
    for (i = 0; i < impl->area_count; i++) {
        if (!engine_snapshot_include_area(filter, &impl->areas[i]))
            continue;
        rc = engine_snapshot_append_lsdb(snapshot, &impl->areas[i].lsdb,
                                        filter);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            libospf_lsdb_snapshot_destroy(snapshot);
            return rc;
        }
    }
    for (i = 0; i < impl->interface_count; i++) {
        if (!engine_snapshot_include_link(filter, &impl->interfaces[i]))
            continue;
        rc = engine_snapshot_append_lsdb(snapshot,
                                        &impl->interfaces[i].link_lsdb,
                                        filter);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            libospf_lsdb_snapshot_destroy(snapshot);
            return rc;
        }
    }
    if (engine_snapshot_include_as(filter)) {
        rc = engine_snapshot_append_lsdb(snapshot, &impl->as_lsdb, filter);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            libospf_lsdb_snapshot_destroy(snapshot);
            return rc;
        }
    }
    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

libospf_err_t libospf_engine_pop_event(libospf_engine_t *engine,
                                       libospf_event_t *event)
{
    ospf_engine_impl_t *impl;
    libospf_event_t *queued;

    if (engine == NULL || engine->impl == NULL || event == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    queued = ospf_queue_pop(impl->events);
    ospf_lock_unlock(&impl->lock);
    if (queued == NULL)
        return LIBOSPF_ERR_NOT_FOUND;

    *event = *queued;
    libospf_free(queued);
    return LIBOSPF_OK;
}

libospf_err_t libospf_engine_pop_outgoing(libospf_engine_t *engine,
                                          libospf_outgoing_t *out)
{
    ospf_engine_impl_t *impl;
    libospf_outgoing_t *queued;

    if (engine == NULL || engine->impl == NULL || out == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    queued = ospf_queue_pop(impl->outgoing);
    ospf_lock_unlock(&impl->lock);
    if (queued == NULL)
        return LIBOSPF_ERR_NOT_FOUND;

    *out = *queued;
    libospf_free(queued);
    return LIBOSPF_OK;
}

void libospf_outgoing_destroy(libospf_outgoing_t *out)
{
    if (out == NULL)
        return;

    libospf_free(out->data);
    memset(out, 0, sizeof(*out));
}

#ifdef LIBOSPF_ENABLE_TEST_API
libospf_err_t
libospf_engine_test_neighbor_advance(libospf_engine_t *engine,
                                     libospf_if_id_t if_id,
                                     uint32_t router_id,
                                     libospf_neighbor_state_t target)
{
    return ospf_neighbor_test_advance(engine, if_id, router_id, target);
}

libospf_err_t
libospf_engine_test_install_lsa(libospf_engine_t *engine,
                                libospf_if_id_t if_id,
                                const libospf_lsa_t *lsa)
{
    ospf_engine_impl_t *impl;
    ospf_interface_t *iface;
    libospf_lsdb_t *lsdb;
    libospf_err_t rc;

    if (engine == NULL || engine->impl == NULL || lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    iface = find_interface(impl, if_id);
    if (iface == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }
    lsdb = engine_lsdb_for_lsa(impl, iface, lsa);
    if (lsdb == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_INVALID;
    }
    rc = libospf_lsdb_install(lsdb, lsa);
    if (rc == LIBOSPF_OK && lsa->version == LIBOSPF_VERSION_2 &&
        lsa->scope == LIBOSPF_LSA_SCOPE_AREA &&
        (lsa->type == LIBOSPF_LSA_ROUTER || lsa->type == LIBOSPF_LSA_NSSA))
        rc = ospf_area_refresh_nssa_translator(impl, iface->config.area_id);
    ospf_lock_unlock(&impl->lock);
    return rc;
}

libospf_err_t
libospf_engine_test_schedule_lsa_refresh(libospf_engine_t *engine,
                                         uint64_t now_ms, uint64_t delay_ms)
{
    ospf_engine_impl_t *impl;
    ospf_self_lsa_t *grown;
    ospf_self_lsa_t *entry;
    uint64_t deadline;
    size_t new_capacity;

    if (engine == NULL || engine->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    impl->now_ms = now_ms;
    entry = ospf_origin_find_self_lsa(impl, LIBOSPF_LSA_SCOPE_AREA, 0, 0,
                                      LIBOSPF_LSA_ROUTER,
                                      impl->config.router_id,
                                      impl->config.router_id);
    if (entry == NULL) {
        if (impl->self_lsa_count == impl->self_lsa_capacity) {
            if (impl->self_lsa_capacity == 0u) {
                new_capacity = 8u;
            } else {
                if (impl->self_lsa_capacity > SIZE_MAX / 2u) {
                    ospf_lock_unlock(&impl->lock);
                    return LIBOSPF_ERR_NOMEM;
                }
                new_capacity = impl->self_lsa_capacity * 2u;
            }
            if (new_capacity > SIZE_MAX / sizeof(*impl->self_lsas)) {
                ospf_lock_unlock(&impl->lock);
                return LIBOSPF_ERR_NOMEM;
            }
            grown = libospf_realloc(
                impl->self_lsas, new_capacity * sizeof(*impl->self_lsas));
            if (grown == NULL) {
                ospf_lock_unlock(&impl->lock);
                return LIBOSPF_ERR_NOMEM;
            }
            impl->self_lsas = grown;
            impl->self_lsa_capacity = new_capacity;
        }
        entry = &impl->self_lsas[impl->self_lsa_count++];
        memset(entry, 0, sizeof(*entry));
        entry->scope = LIBOSPF_LSA_SCOPE_AREA;
        entry->key.raw_type = LIBOSPF_LSA_ROUTER;
        entry->key.id = impl->config.router_id;
        entry->key.adv_router = impl->config.router_id;
    }

    deadline = saturating_add_u64(now_ms, delay_ms);
    entry->last_originated_ms = now_ms;
    entry->refresh_deadline_ms = deadline;
    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

unsigned int libospf_engine_test_static_branch_coverage(void)
/* GCOVR_EXCL_START */
{
    ospf_engine_impl_t impl;
    ospf_interface_t iface;
    ospf_interface_t ifaces[2];
    ospf_area_t areas[1];
    ospf_neighbor_t neighbors[1];
    ospf_retrans_entry_t retrans[1];
    ospf_lsa_arrival_entry_t arrivals[1];
    ospf_delayed_ack_entry_t delayed[2];
    libospf_auth_keyring_t keyring;
    libospf_lsa_t lsa;
    libospf_addr_t a;
    libospf_addr_t b;
    unsigned int hits = 0;

    memset(&impl, 0, sizeof(impl));
    memset(&iface, 0, sizeof(iface));
    memset(ifaces, 0, sizeof(ifaces));
    memset(areas, 0, sizeof(areas));
    memset(neighbors, 0, sizeof(neighbors));
    memset(retrans, 0, sizeof(retrans));
    memset(arrivals, 0, sizeof(arrivals));
    memset(delayed, 0, sizeof(delayed));
    libospf_auth_keyring_init(&keyring);
    libospf_lsa_init(&lsa);

    impl.config.version_mode = LIBOSPF_ENGINE_VERSION_DUAL;
    hits += engine_allows_version(&impl, LIBOSPF_VERSION_2) ? 1u : 0u;
    hits += engine_allows_version(&impl, LIBOSPF_VERSION_3) ? 1u : 0u;
    impl.config.version_mode = LIBOSPF_ENGINE_VERSION_2;
    hits += engine_allows_version(&impl, LIBOSPF_VERSION_2) ? 1u : 0u;
    hits += !engine_allows_version(&impl, LIBOSPF_VERSION_3) ? 1u : 0u;
    impl.config.version_mode = LIBOSPF_ENGINE_VERSION_3;
    hits += !engine_allows_version(&impl, LIBOSPF_VERSION_2) ? 1u : 0u;
    hits += engine_allows_version(&impl, LIBOSPF_VERSION_3) ? 1u : 0u;

    hits += valid_interface_version(LIBOSPF_VERSION_2) ? 1u : 0u;
    hits += valid_interface_version(LIBOSPF_VERSION_3) ? 1u : 0u;
    hits += !valid_interface_version((libospf_version_t)99) ? 1u : 0u;
    hits += valid_interface_type(LIBOSPF_IF_BROADCAST) ? 1u : 0u;
    hits += valid_interface_type(LIBOSPF_IF_POINT_TO_POINT) ? 1u : 0u;
    hits += valid_interface_type(LIBOSPF_IF_NBMA) ? 1u : 0u;
    hits += valid_interface_type(LIBOSPF_IF_POINT_TO_MULTIPOINT) ? 1u : 0u;
    hits += valid_interface_type(LIBOSPF_IF_VIRTUAL_LINK) ? 1u : 0u;
    hits += !valid_interface_type((libospf_interface_type_t)99) ? 1u : 0u;
    hits += valid_version_mode(LIBOSPF_ENGINE_VERSION_2) ? 1u : 0u;
    hits += valid_version_mode(LIBOSPF_ENGINE_VERSION_3) ? 1u : 0u;
    hits += valid_version_mode(LIBOSPF_ENGINE_VERSION_DUAL) ? 1u : 0u;
    hits += !valid_version_mode((libospf_engine_version_mode_t)99) ? 1u : 0u;

    hits += saturating_add_u64(1u, 2u) == 3u ? 1u : 0u;
    hits += saturating_add_u64(UINT64_MAX - 1u, 2u) == UINT64_MAX ? 1u : 0u;

    {
        libospf_interface_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        hits += !interface_config_valid(NULL) ? 1u : 0u;
        cfg.version = LIBOSPF_VERSION_2;
        cfg.type = LIBOSPF_IF_BROADCAST;
        cfg.cost = UINT16_MAX;
        hits += interface_config_valid(&cfg) ? 1u : 0u;
        cfg.cost = (uint32_t)UINT16_MAX + 1u;
        hits += !interface_config_valid(&cfg) ? 1u : 0u;
        cfg.cost = 1u;
        cfg.ipv6_prefix.family = LIBOSPF_ADDR_FAMILY_IPV4;
        hits += !interface_config_valid(&cfg) ? 1u : 0u;
        cfg.ipv6_prefix.family = LIBOSPF_ADDR_FAMILY_IPV6;
        cfg.ipv6_prefix_len = 129u;
        hits += !interface_config_valid(&cfg) ? 1u : 0u;
        cfg.ipv6_prefix_len = 64u;
        cfg.version = LIBOSPF_VERSION_3;
        hits += !interface_config_valid(&cfg) ? 1u : 0u;
        cfg.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
        cfg.tx_src.bytes.ipv6[0] = 0xfe;
        cfg.tx_src.bytes.ipv6[1] = 0x80;
        hits += interface_config_valid(&cfg) ? 1u : 0u;
        cfg.version = (libospf_version_t)99;
        hits += !interface_config_valid(&cfg) ? 1u : 0u;
    }

    memset(&a, 0, sizeof(a));
    hits += !ospfv3_addr_is_link_local(NULL) ? 1u : 0u;
    hits += !ospfv3_addr_is_link_local(&a) ? 1u : 0u;
    a.family = LIBOSPF_ADDR_FAMILY_IPV6;
    a.bytes.ipv6[0] = 0xfe;
    a.bytes.ipv6[1] = 0x80;
    hits += ospfv3_addr_is_link_local(&a) ? 1u : 0u;
    a.bytes.ipv6[1] = 0xc0;
    hits += !ospfv3_addr_is_link_local(&a) ? 1u : 0u;

    memset(&iface, 0, sizeof(iface));
    memset(&a, 0, sizeof(a));
    a.family = LIBOSPF_ADDR_FAMILY_IPV6;
    a.bytes.ipv6[0] = 0xfe;
    a.bytes.ipv6[1] = 0x80;
    iface.config.version = LIBOSPF_VERSION_3;
    hits += !rx_meta_link_scope_valid(NULL, NULL) ? 1u : 0u;
    hits += !rx_meta_link_scope_valid(&iface, NULL) ? 1u : 0u;
    {
        libospf_rx_meta_t meta;
        memset(&meta, 0, sizeof(meta));
        meta.ttl = 2u;
        hits += !rx_meta_link_scope_valid(&iface, &meta) ? 1u : 0u;
        meta.ttl = 1u;
        hits += !rx_meta_link_scope_valid(&iface, &meta) ? 1u : 0u;
        meta.src = a;
        hits += rx_meta_link_scope_valid(&iface, &meta) ? 1u : 0u;
        iface.config.version = LIBOSPF_VERSION_2;
        meta.src.family = LIBOSPF_ADDR_FAMILY_IPV4;
        hits += rx_meta_link_scope_valid(&iface, &meta) ? 1u : 0u;
    }

    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    hits += engine_lsdb_for_lsa(&impl, NULL, &lsa) == &impl.as_lsdb ? 1u : 0u;
    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    hits += engine_lsdb_for_lsa(&impl, NULL, &lsa) == NULL ? 1u : 0u;
    hits += engine_lsdb_for_lsa(&impl, &iface, &lsa) == &iface.link_lsdb ? 1u : 0u;
    lsa.version = LIBOSPF_VERSION_2;
    lsa.raw_type = 0u;
    lsa.type = LIBOSPF_LSA_ROUTER;
    hits += engine_lsa_raw_type_key(&lsa) == LIBOSPF_LSA_ROUTER ? 1u : 0u;
    lsa.version = LIBOSPF_VERSION_3;
    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    hits += engine_lsa_raw_type_key(&lsa) == LIBOSPF_LSA_ROUTER ? 1u : 0u;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    hits += engine_lsa_raw_type_key(&lsa) == (0x2000u | LIBOSPF_LSA_ROUTER) ? 1u : 0u;
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    hits += engine_lsa_raw_type_key(&lsa) == (0x4000u | LIBOSPF_LSA_ROUTER) ? 1u : 0u;
    lsa.raw_type = 0x8123u;
    hits += engine_lsa_raw_type_key(&lsa) == 0x8123u ? 1u : 0u;

    impl.interfaces = ifaces;
    impl.interface_count = 2u;
    impl.areas = areas;
    impl.area_count = 1u;
    impl.area_registry_active = 1;
    areas[0].id = 44u;
    ifaces[0].id = 11u;
    ifaces[0].config.area_id = 44u;
    ifaces[1].id = 12u;
    ifaces[1].config.area_id = 55u;
    hits += find_interface(&impl, 11u) == &ifaces[0] ? 1u : 0u;
    hits += find_interface(&impl, 99u) == NULL ? 1u : 0u;
    lsa.raw_type = 0u;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    hits += engine_lsdb_for_lsa(&impl, &ifaces[0], &lsa) == &areas[0].lsdb ? 1u : 0u;
    hits += engine_lsdb_for_lsa(&impl, &ifaces[1], &lsa) == NULL ? 1u : 0u;
    hits += engine_lsdb_for_lsa(NULL, &ifaces[0], &lsa) == NULL ? 1u : 0u;
    hits += engine_lsdb_for_lsa(&impl, &ifaces[0], NULL) == NULL ? 1u : 0u;
    hits += engine_lsdb_for_lsa_const(&impl, &ifaces[0], &lsa) == &areas[0].lsdb ? 1u : 0u;
    hits += engine_lsdb_for_lsa_const(&impl, &ifaces[1], &lsa) == NULL ? 1u : 0u;
    hits += engine_lsdb_for_lsa_const(NULL, &ifaces[0], &lsa) == NULL ? 1u : 0u;
    hits += engine_lsdb_for_lsa_const(&impl, &ifaces[0], NULL) == NULL ? 1u : 0u;
    lsa.scope = LIBOSPF_LSA_SCOPE_AS;
    hits += engine_lsdb_for_lsa_const(&impl, NULL, &lsa) == &impl.as_lsdb ? 1u : 0u;
    lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
    hits += engine_lsdb_for_lsa_const(&impl, NULL, &lsa) == NULL ? 1u : 0u;
    hits += engine_lsdb_for_lsa_const(&impl, &ifaces[0], &lsa) == &ifaces[0].link_lsdb ? 1u : 0u;

    impl.neighbors = neighbors;
    impl.neighbor_count = 1u;
    neighbors[0].if_id = 11u;
    neighbors[0].router_id = 0x02020202u;
    neighbors[0].state = LIBOSPF_NEIGHBOR_FULL;
    neighbors[0].retransmissions = retrans;
    neighbors[0].retrans_count = 1u;
    hits += find_neighbor(&impl, 11u, 0x02020202u) == &neighbors[0] ? 1u : 0u;
    hits += find_neighbor(&impl, 11u, 0x03030303u) == NULL ? 1u : 0u;
    hits += find_neighbor_const(&impl, 11u, 0x02020202u) == &neighbors[0]
                ? 1u
                : 0u;
    hits += find_neighbor_const(&impl, 12u, 0x02020202u) == NULL ? 1u : 0u;
    hits += neighbor_allows_database_exchange(&impl, 11u, 0x02020202u) ? 1u
                                                                        : 0u;
    neighbors[0].state = LIBOSPF_NEIGHBOR_TWO_WAY;
    hits += !neighbor_allows_database_exchange(&impl, 11u, 0x02020202u) ? 1u
                                                                         : 0u;
    neighbors[0].state = LIBOSPF_NEIGHBOR_FULL;
    lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
    lsa.raw_type = LIBOSPF_LSA_ROUTER;
    lsa.id = 0x01010101u;
    lsa.adv_router = 0x01010101u;
    retrans[0].key.raw_type = LIBOSPF_LSA_ROUTER;
    retrans[0].key.id = lsa.id;
    retrans[0].key.adv_router = lsa.adv_router;
    hits += engine_has_retransmission_for_key(&impl, &lsa) ? 1u : 0u;
    lsa.id = 0x03030303u;
    hits += !engine_has_retransmission_for_key(&impl, &lsa) ? 1u : 0u;
    hits += !engine_has_retransmission_for_key(NULL, &lsa) ? 1u : 0u;
    hits += !engine_has_retransmission_for_key(&impl, NULL) ? 1u : 0u;
    hits += neighbor_state_at_least(&impl, 11u, 0x02020202u,
                                    LIBOSPF_NEIGHBOR_TWO_WAY)
                ? 1u
                : 0u;
    hits += !neighbor_state_at_least(&impl, 11u, 0x03030303u,
                                     LIBOSPF_NEIGHBOR_TWO_WAY)
                ? 1u
                : 0u;

    lsa.id = 0x01010101u;
    {
        uint32_t owner_area = 99u;
        libospf_if_id_t owner_if = 99u;
        lsa.scope = LIBOSPF_LSA_SCOPE_AREA;
        arrival_owner_for_lsa(&ifaces[0], &lsa, &owner_area, &owner_if);
        hits += owner_area == 44u && owner_if == 0u ? 1u : 0u;
        lsa.scope = LIBOSPF_LSA_SCOPE_LINK;
        arrival_owner_for_lsa(&ifaces[0], &lsa, &owner_area, &owner_if);
        hits += owner_area == 0u && owner_if == 11u ? 1u : 0u;
        arrivals[0].scope = lsa.scope;
        arrivals[0].if_id = owner_if;
        arrivals[0].key.raw_type = lsa.raw_type;
        arrivals[0].key.id = lsa.id;
        arrivals[0].key.adv_router = lsa.adv_router;
        hits += lsa_arrival_entry_matches(&arrivals[0], &lsa, 0u,
                                          owner_if)
                    ? 1u
                    : 0u;
        impl.lsa_arrivals = arrivals;
        impl.lsa_arrival_count = 1u;
        hits += find_lsa_arrival_entry(&impl, &ifaces[0], &lsa) ==
                        &arrivals[0]
                    ? 1u
                    : 0u;
        hits += prepare_lsa_arrival_record(&impl, &ifaces[0], &lsa) ==
                        LIBOSPF_OK
                    ? 1u
                    : 0u;
        impl.lsa_arrival_capacity = SIZE_MAX / 2u + 1u;
        impl.lsa_arrival_count = impl.lsa_arrival_capacity;
        hits += ensure_lsa_arrival_capacity(&impl) == LIBOSPF_ERR_NOMEM
                    ? 1u
                    : 0u;
        impl.lsa_arrivals = NULL;
        impl.lsa_arrival_count = 0u;
        impl.lsa_arrival_capacity = 0u;
        hits += record_lsa_arrival(&impl, &ifaces[0], &lsa) == LIBOSPF_OK
                    ? 1u
                    : 0u;
        hits += impl.lsa_arrival_count == 1u ? 1u : 0u;
        impl.now_ms = 1234u;
        hits += record_lsa_arrival(&impl, &ifaces[0], &lsa) == LIBOSPF_OK &&
                        impl.lsa_arrivals[0].last_arrival_ms == 1234u
                    ? 1u
                    : 0u;
        libospf_free(impl.lsa_arrivals);
        impl.lsa_arrivals = arrivals;
        impl.lsa_arrival_count = 1u;
        impl.lsa_arrival_capacity = 1u;
        lsa.id = 0x01010101u;
    }

    delayed[0].if_id = 11u;
    delayed[0].router_id = 0x02020202u;
    delayed[0].dst = a;
    delayed[0].instance_id = 3u;
    delayed[0].header.scope = lsa.scope;
    delayed[0].header.type = lsa.type;
    delayed[0].header.raw_type = 0u;
    delayed[0].header.id = lsa.id;
    delayed[0].header.adv_router = lsa.adv_router;
    lsa.raw_type = 0u;
    hits += delayed_ack_entry_matches(&delayed[0], 11u, 0x02020202u, &a, 3u,
                                      &lsa)
                ? 1u
                : 0u;
    hits += !delayed_ack_entry_matches(&delayed[0], 12u, 0x02020202u, &a, 3u,
                                       &lsa)
                ? 1u
                : 0u;
    {
        ospf_engine_impl_t ack_impl;
        libospf_packet_t pkt;
        libospf_rx_meta_t meta;
        memset(&ack_impl, 0, sizeof(ack_impl));
        memset(&pkt, 0, sizeof(pkt));
        memset(&meta, 0, sizeof(meta));
        ack_impl.now_ms = UINT64_MAX - 1u;
        pkt.header.router_id = 0x02020202u;
        pkt.header.instance_id = 7u;
        meta.src = a;
        hits += queue_delayed_lsa_ack(&ack_impl, &ifaces[0], &meta, &pkt,
                                      &lsa) == LIBOSPF_OK
                    ? 1u
                    : 0u;
        hits += ack_impl.delayed_ack_count == 1u &&
                        ack_impl.delayed_acks[0].deadline_ms == UINT64_MAX
                    ? 1u
                    : 0u;
        hits += queue_delayed_lsa_ack(&ack_impl, &ifaces[0], &meta, &pkt,
                                      &lsa) == LIBOSPF_OK &&
                        ack_impl.delayed_ack_count == 1u
                    ? 1u
                    : 0u;
        libospf_free(ack_impl.delayed_acks);
        memset(&ack_impl, 0, sizeof(ack_impl));
        ack_impl.delayed_ack_capacity = SIZE_MAX / 2u + 1u;
        ack_impl.delayed_ack_count = ack_impl.delayed_ack_capacity;
        hits += ensure_delayed_ack_capacity(&ack_impl) == LIBOSPF_ERR_NOMEM
                    ? 1u
                    : 0u;
    }
    remove_delayed_ack_at(&(ospf_engine_impl_t){.delayed_acks = delayed,
                                                .delayed_ack_count = 2u},
                          0u);

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    hits += !ospf_addr_active_equal(NULL, &b) ? 1u : 0u;
    a.family = LIBOSPF_ADDR_FAMILY_IPV4;
    b.family = LIBOSPF_ADDR_FAMILY_IPV6;
    hits += !ospf_addr_active_equal(&a, &b) ? 1u : 0u;
    b.family = LIBOSPF_ADDR_FAMILY_IPV4;
    a.bytes.ipv4[3] = 1u;
    b.bytes.ipv4[3] = 1u;
    hits += ospf_addr_active_equal(&a, &b) ? 1u : 0u;
    b.bytes.ipv4[3] = 2u;
    hits += !ospf_addr_active_equal(&a, &b) ? 1u : 0u;
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    a.family = LIBOSPF_ADDR_FAMILY_IPV6;
    b.family = LIBOSPF_ADDR_FAMILY_IPV6;
    a.bytes.ipv6[15] = 1u;
    b.bytes.ipv6[15] = 1u;
    hits += ospf_addr_active_equal(&a, &b) ? 1u : 0u;
    b.bytes.ipv6[15] = 2u;
    hits += !ospf_addr_active_equal(&a, &b) ? 1u : 0u;

    {
        uint32_t *hello_neighbors = NULL;
        uint32_t hello_neighbor_count = 99u;
        uint64_t deadline = 0u;
        libospf_packet_t pkt;
        libospf_packet_io_context_t ctx;
        const uint8_t secret[] = {1u, 2u, 3u, 4u};

        memset(&pkt, 0, sizeof(pkt));
        memset(&ctx, 0, sizeof(ctx));
        neighbors[0].if_id = 11u;
        neighbors[0].router_id = 0x02020202u;
        neighbors[0].state = LIBOSPF_NEIGHBOR_DOWN;
        hits += collect_hello_neighbors(&impl, 11u, &hello_neighbors,
                                        &hello_neighbor_count) == LIBOSPF_OK &&
                        hello_neighbors == NULL && hello_neighbor_count == 0u
                    ? 1u
                    : 0u;
        neighbors[0].state = LIBOSPF_NEIGHBOR_INIT;
        hits += collect_hello_neighbors(&impl, 11u, &hello_neighbors,
                                        &hello_neighbor_count) == LIBOSPF_OK &&
                        hello_neighbor_count == 1u &&
                        hello_neighbors[0] == neighbors[0].router_id
                    ? 1u
                    : 0u;
        libospf_free(hello_neighbors);

        ifaces[0].id = 11u;
        ifaces[0].config.version = LIBOSPF_VERSION_2;
        ifaces[0].config.ipv4_addr = 0x0a000001u;
        ifaces[0].designated_router = impl.config.router_id;
        hits += hello_dr_field_value(&impl, &ifaces[0], 0u) == 0u ? 1u : 0u;
        hits += hello_dr_field_value(&impl, &ifaces[0], impl.config.router_id) ==
                        ifaces[0].config.ipv4_addr
                    ? 1u
                    : 0u;
        neighbors[0].ipv4_addr = 0x0a000002u;
        hits += hello_dr_field_value(&impl, &ifaces[0], neighbors[0].router_id) ==
                        neighbors[0].ipv4_addr
                    ? 1u
                    : 0u;
        ifaces[0].config.version = LIBOSPF_VERSION_3;
        hits += hello_dr_field_value(&impl, &ifaces[0], neighbors[0].router_id) ==
                        neighbors[0].router_id
                    ? 1u
                    : 0u;

        advance_deadline_past(&deadline, 0u, 100u);
        hits += deadline == UINT64_MAX ? 1u : 0u;
        deadline = 100u;
        advance_deadline_past(&deadline, 50u, 175u);
        hits += deadline == 200u ? 1u : 0u;
        deadline = UINT64_MAX - 1u;
        advance_deadline_past(&deadline, 10u, UINT64_MAX - 1u);
        hits += deadline == UINT64_MAX ? 1u : 0u;

        hits += v2_lsa_scope_from_request_type(LIBOSPF_LSA_AS_EXTERNAL) ==
                        LIBOSPF_LSA_SCOPE_AS
                    ? 1u
                    : 0u;
        hits += v2_lsa_scope_from_request_type(LIBOSPF_LSA_OPAQUE_LINK) ==
                        LIBOSPF_LSA_SCOPE_LINK
                    ? 1u
                    : 0u;
        hits += v2_lsa_scope_from_request_type(LIBOSPF_LSA_ROUTER) ==
                        LIBOSPF_LSA_SCOPE_AREA
                    ? 1u
                    : 0u;
        hits += v3_lsa_scope_from_request_type(0x0008u) ==
                        LIBOSPF_LSA_SCOPE_LINK
                    ? 1u
                    : 0u;
        hits += v3_lsa_scope_from_request_type(0x2008u) ==
                        LIBOSPF_LSA_SCOPE_AREA
                    ? 1u
                    : 0u;
        hits += v3_lsa_scope_from_request_type(0x4008u) ==
                        LIBOSPF_LSA_SCOPE_AS
                    ? 1u
                    : 0u;
        hits += lsa_scope_from_request_type(LIBOSPF_VERSION_3, 0x2001u) ==
                        LIBOSPF_LSA_SCOPE_AREA
                    ? 1u
                    : 0u;
        hits += lsa_type_from_request_type(LIBOSPF_VERSION_3, 0x2008u) ==
                        LIBOSPF_LSA_V3_LINK
                    ? 1u
                    : 0u;
        hits += lsa_type_from_request_type(LIBOSPF_VERSION_3, 0x2999u) ==
                        LIBOSPF_LSA_UNKNOWN
                    ? 1u
                    : 0u;
        hits += lsa_type_from_request_type(LIBOSPF_VERSION_2,
                                           LIBOSPF_LSA_OPAQUE_AS) ==
                        LIBOSPF_LSA_UNKNOWN
                    ? 1u
                    : 0u;

        {
            libospf_ls_request_entry_t entry;
            libospf_lsa_t requested;
            ospf_area_t area;

            memset(&entry, 0, sizeof(entry));
            memset(&area, 0, sizeof(area));
            init_lsa_header_from_request_type(&requested, LIBOSPF_VERSION_2,
                                              LIBOSPF_LSA_ROUTER);
            hits += requested.version == LIBOSPF_VERSION_2 &&
                            requested.type == LIBOSPF_LSA_ROUTER &&
                            requested.scope == LIBOSPF_LSA_SCOPE_AREA
                        ? 1u
                        : 0u;
            hits += ls_request_lsa_allowed_for_area(NULL, LIBOSPF_VERSION_2,
                                                    &entry)
                        ? 1u
                        : 0u;
            area.type = LIBOSPF_AREA_STUB;
            entry.type = LIBOSPF_LSA_AS_EXTERNAL;
            hits += !ls_request_lsa_allowed_for_area(&area, LIBOSPF_VERSION_2,
                                                     &entry)
                        ? 1u
                        : 0u;
            entry.type = LIBOSPF_LSA_ASBR_SUMMARY;
            hits += !ls_request_lsa_allowed_for_area(&area, LIBOSPF_VERSION_2,
                                                     &entry)
                        ? 1u
                        : 0u;
            area.type = LIBOSPF_AREA_TOTALLY_STUB;
            entry.type = LIBOSPF_LSA_SUMMARY;
            entry.id = 1u;
            hits += !ls_request_lsa_allowed_for_area(&area, LIBOSPF_VERSION_2,
                                                     &entry)
                        ? 1u
                        : 0u;
            entry.id = 0u;
            hits += ls_request_lsa_allowed_for_area(&area, LIBOSPF_VERSION_2,
                                                    &entry)
                        ? 1u
                        : 0u;
            area.type = LIBOSPF_AREA_NORMAL;
            entry.type = LIBOSPF_LSA_NSSA;
            hits += !ls_request_lsa_allowed_for_area(&area, LIBOSPF_VERSION_2,
                                                     &entry)
                        ? 1u
                        : 0u;
            area.type = LIBOSPF_AREA_NSSA;
            entry.type = LIBOSPF_LSA_NSSA;
            hits += ls_request_lsa_allowed_for_area(&area, LIBOSPF_VERSION_2,
                                                    &entry)
                        ? 1u
                        : 0u;
        }

        pkt.version = LIBOSPF_VERSION_2;
        ifaces[0].config.version = LIBOSPF_VERSION_2;
        apply_ospfv2_auth_from_interface(NULL, &ctx, &ifaces[0]);
        hits += ctx.auth_keyring == NULL ? 1u : 0u;
        ifaces[0].config.auth_keyring = &keyring;
        apply_ospfv2_auth_from_interface(&pkt, &ctx, &ifaces[0]);
        hits += ctx.auth_keyring == &keyring &&
                        pkt.header.auth_type == LIBOSPF_AUTH_NONE
                    ? 1u
                    : 0u;
        (void)libospf_auth_keyring_add_key(&keyring, 7u, "sha1", secret,
                                           sizeof(secret), 16u);
        apply_ospfv2_auth_from_interface(&pkt, &ctx, &ifaces[0]);
        hits += pkt.header.auth_type == LIBOSPF_AUTH_CRYPTO &&
                        pkt.header.crypto_key_id == 7u &&
                        pkt.header.crypto_sequence == 1u
                    ? 1u
                    : 0u;
    }

    {
        ospf_engine_impl_t qimpl;
        ospf_interface_t qifaces[2];
        ospf_neighbor_t qneighbors[2];
        libospf_rx_meta_t meta;
        libospf_packet_t pkt;
        libospf_lsa_t ack_headers[1];
        uint8_t header_body[4] = {0};
        uint8_t raw_packet[2] = {LIBOSPF_VERSION_2, LIBOSPF_PACKET_HELLO};

        memset(&qimpl, 0, sizeof(qimpl));
        memset(qifaces, 0, sizeof(qifaces));
        memset(qneighbors, 0, sizeof(qneighbors));
        memset(&meta, 0, sizeof(meta));
        libospf_packet_init(&pkt);
        libospf_lsa_init(&ack_headers[0]);

        qimpl.config.router_id = 0x01010101u;
        qimpl.events = ospf_queue_new(free_event_item);
        qimpl.outgoing = ospf_queue_new(free_outgoing_item);
        qimpl.interfaces = qifaces;
        qimpl.interface_count = 2u;
        qimpl.neighbors = qneighbors;
        qimpl.neighbor_count = 2u;

        qifaces[0].id = 1u;
        qifaces[0].config.version = LIBOSPF_VERSION_2;
        qifaces[0].config.type = LIBOSPF_IF_BROADCAST;
        qifaces[0].config.area_id = 0u;
        qifaces[0].config.ipv4_mask = 0xffffff00u;
        qifaces[0].config.hello_interval_ms = 10000u;
        qifaces[0].config.dead_interval_ms = 40000u;
        qifaces[0].config.priority = 1u;
        qifaces[0].config.ipv4_addr = 0x0a000001u;
        qifaces[0].designated_router = qimpl.config.router_id;
        qifaces[0].backup_designated_router = 0x02020202u;
        qifaces[1].id = 2u;
        qifaces[1].config.version = LIBOSPF_VERSION_3;
        qifaces[1].config.type = LIBOSPF_IF_POINT_TO_POINT;
        qifaces[1].config.area_id = 0u;
        qifaces[1].config.hello_interval_ms = 10000u;
        qifaces[1].config.dead_interval_ms = 40000u;
        qifaces[1].config.instance_id = 3u;
        qifaces[1].config.interface_id = 99u;
        qifaces[1].config.tx_src.family = LIBOSPF_ADDR_FAMILY_IPV6;
        qifaces[1].config.tx_src.bytes.ipv6[0] = 0xfe;
        qifaces[1].config.tx_src.bytes.ipv6[1] = 0x80;
        qifaces[1].config.tx_src.bytes.ipv6[15] = 1u;
        qneighbors[0].if_id = 1u;
        qneighbors[0].router_id = 0x02020202u;
        qneighbors[0].state = LIBOSPF_NEIGHBOR_FULL;
        qneighbors[0].ipv4_addr = 0x0a000002u;
        qneighbors[1].if_id = 2u;
        qneighbors[1].router_id = 0x03030303u;
        qneighbors[1].state = LIBOSPF_NEIGHBOR_INIT;

        if (qimpl.events != NULL && qimpl.outgoing != NULL) {
            hits += queue_hello(&qimpl, &qifaces[0]) == LIBOSPF_OK ? 1u : 0u;
            hits += queue_hello(&qimpl, &qifaces[1]) == LIBOSPF_OK ? 1u : 0u;

            ack_headers[0].version = LIBOSPF_VERSION_2;
            ack_headers[0].type = LIBOSPF_LSA_ROUTER;
            ack_headers[0].scope = LIBOSPF_LSA_SCOPE_AREA;
            ack_headers[0].age = 1u;
            ack_headers[0].id = qimpl.config.router_id;
            ack_headers[0].adv_router = qimpl.config.router_id;
            ack_headers[0].sequence = 0x80000001u;
            ack_headers[0].length = 24u;
            ack_headers[0].body = header_body;
            ack_headers[0].body_len = sizeof(header_body);
            hits += queue_lsa_ack_headers(&qimpl, &qifaces[0], &qifaces[0].config.tx_src,
                                          0u, ack_headers, 1u) == LIBOSPF_OK
                        ? 1u
                        : 0u;
            hits += queue_lsa_ack_headers(&qimpl, &qifaces[0], &qifaces[0].config.tx_src,
                                          0u, ack_headers, (size_t)UINT32_MAX + 1u) ==
                            LIBOSPF_ERR_INVALID
                        ? 1u
                        : 0u;

            hits += enqueue_packet_event(&qimpl, LIBOSPF_EVENT_PACKET_REJECTED,
                                         qifaces[0].id, raw_packet,
                                         sizeof(raw_packet), NULL) == LIBOSPF_OK
                        ? 1u
                        : 0u;
            pkt.version = LIBOSPF_VERSION_2;
            pkt.raw_type = LIBOSPF_PACKET_HELLO;
            pkt.header.length = 24u;
            hits += enqueue_packet_event(&qimpl, LIBOSPF_EVENT_PACKET_ACCEPTED,
                                         qifaces[0].id, NULL, 0u, &pkt) ==
                            LIBOSPF_OK
                        ? 1u
                        : 0u;
            hits += enqueue_lsa_event(&qimpl, LIBOSPF_EVENT_LSA_INSTALLED,
                                      qifaces[0].id, &ack_headers[0]) ==
                            LIBOSPF_OK
                        ? 1u
                        : 0u;

            hits += enqueue_packet_event(&qimpl, LIBOSPF_EVENT_PACKET_REJECTED,
                                         qifaces[0].id, NULL, 0u, NULL) ==
                            LIBOSPF_OK
                        ? 1u
                        : 0u;

            {
                libospf_packet_t dbdesc;
                uint8_t dd_header[20];

                libospf_packet_init(&dbdesc);
                hits += fill_db_desc_summary_body(NULL, &qifaces[0],
                                                  &qneighbors[0], &dbdesc) ==
                                LIBOSPF_ERR_INVALID
                            ? 1u
                            : 0u;
                hits += fill_db_desc_summary_body(&qimpl, &qifaces[0],
                                                  &qneighbors[0], NULL) ==
                                LIBOSPF_ERR_INVALID
                            ? 1u
                            : 0u;
                qneighbors[0].db_summary_count = 0u;
                hits += fill_db_desc_summary_body(&qimpl, &qifaces[0],
                                                  &qneighbors[0], &dbdesc) ==
                                LIBOSPF_OK &&
                                dbdesc.raw_body == NULL
                            ? 1u
                            : 0u;
                qneighbors[0].db_summary_count = SIZE_MAX / 20u + 1u;
                hits += fill_db_desc_summary_body(&qimpl, &qifaces[0],
                                                  &qneighbors[0], &dbdesc) ==
                                LIBOSPF_ERR_NOMEM
                            ? 1u
                            : 0u;
                qneighbors[0].db_summary_count = 1u;
                qneighbors[0].db_summary = &retrans[0].key;
                retrans[0].key.raw_type = LIBOSPF_LSA_OPAQUE_AS;
                retrans[0].key.id = 99u;
                retrans[0].key.adv_router = qimpl.config.router_id;
                hits += fill_db_desc_summary_body(&qimpl, &qifaces[0],
                                                  &qneighbors[0], &dbdesc) ==
                                LIBOSPF_ERR_NOT_FOUND
                            ? 1u
                            : 0u;
                qneighbors[0].db_summary_count = 0u;
                qneighbors[0].db_summary = NULL;

                memset(dd_header, 0, sizeof(dd_header));
                ack_headers[0].raw_type = 0u;
                ack_headers[0].length = 0u;
                ack_headers[0].body_len = 4u;
                write_lsa_header_for_dd(LIBOSPF_VERSION_2, &ack_headers[0],
                                        dd_header);
                hits += dd_header[3] == LIBOSPF_LSA_ROUTER &&
                                ospf_get_u16(dd_header + 18u) == 24u
                            ? 1u
                            : 0u;
                write_lsa_header_for_dd(LIBOSPF_VERSION_3, &ack_headers[0],
                                        dd_header);
                hits += ospf_get_u16(dd_header + 2u) == LIBOSPF_LSA_ROUTER
                            ? 1u
                            : 0u;
                ack_headers[0].length = 24u;
                libospf_packet_destroy(&dbdesc);
            }
        }
        ack_headers[0].body = NULL;
        ack_headers[0].body_len = 0u;
        libospf_packet_destroy(&pkt);
        ospf_queue_free(qimpl.events);
        ospf_queue_free(qimpl.outgoing);
    }

    libospf_auth_keyring_destroy(&keyring);

    return hits;
}
/* GCOVR_EXCL_STOP */

libospf_err_t
libospf_engine_lsdb_snapshot_filtered(
    const libospf_engine_t *engine, const libospf_lsdb_filter_t *filter,
    libospf_lsdb_snapshot_t *snapshot)
{
    return engine_lsdb_snapshot_filtered(engine, filter, snapshot);
}
#endif
