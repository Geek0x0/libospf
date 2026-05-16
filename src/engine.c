#include <libospf/engine.h>
#include <libospf/packet.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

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

static int interface_config_valid(const libospf_interface_config_t *cfg)
{
    if (cfg == NULL)
        return 0;

    return valid_interface_version(cfg->version) &&
           valid_interface_type(cfg->type);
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

static int lsa_newer_than_existing(const libospf_lsa_t *lsa,
                                   const libospf_lsa_t *existing)
{
    if (existing == NULL)
        return 1;
    if (lsa->sequence != existing->sequence)
        return lsa->sequence > existing->sequence;
    return lsa->checksum > existing->checksum;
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

static libospf_err_t queue_hello(ospf_engine_impl_t *impl,
                                 const ospf_interface_t *iface)
{
    libospf_packet_t hello;
    libospf_outgoing_t out;
    uint32_t *neighbors = NULL;
    uint32_t neighbor_count = 0;
    size_t written = 0;
    libospf_err_t rc;

    rc = collect_hello_neighbors(impl, iface->id, &neighbors, &neighbor_count);
    if (rc != LIBOSPF_OK)
        return rc;

    memset(&out, 0, sizeof(out));
    libospf_packet_init(&hello);
    hello.version = iface->config.version;
    hello.type = LIBOSPF_PACKET_HELLO;
    hello.raw_type = LIBOSPF_PACKET_HELLO;
    hello.header.router_id = impl->config.router_id;
    hello.header.area_id = iface->config.area_id;
    hello.body.hello.network_mask = iface->config.ipv4_mask;
    hello.body.hello.hello_interval =
        (uint16_t)(iface->config.hello_interval_ms / 1000u);
    hello.body.hello.dead_interval =
        (uint32_t)(iface->config.dead_interval_ms / 1000u);
    hello.body.hello.priority = iface->config.priority;
    hello.body.hello.interface_id = iface->config.interface_id;
    hello.body.hello.neighbor_count = neighbor_count;
    hello.body.hello.neighbors = neighbors;

    out.if_id = iface->id;
    out.ttl = 1;
    if (iface->config.version == LIBOSPF_VERSION_2) {
        out.dst.family = LIBOSPF_ADDR_FAMILY_IPV4;
        out.dst.bytes.ipv4[0] = 224;
        out.dst.bytes.ipv4[3] = 5;
    } else {
        out.dst.family = LIBOSPF_ADDR_FAMILY_IPV6;
        out.dst.bytes.ipv6[0] = 0xff;
        out.dst.bytes.ipv6[1] = 0x02;
        out.dst.bytes.ipv6[15] = 0x05;
    }

    out.data = libospf_malloc(LIBOSPF_MAX_PACKET_LEN);
    if (out.data == NULL) {
        libospf_packet_destroy(&hello);
        return LIBOSPF_ERR_NOMEM;
    }

    rc = libospf_packet_write(&hello, out.data, LIBOSPF_MAX_PACKET_LEN,
                              &written);
    libospf_packet_destroy(&hello);
    if (rc != LIBOSPF_OK) {
        libospf_free(out.data);
        return rc;
    }

    out.len = written;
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

static libospf_err_t queue_ls_ack(ospf_engine_impl_t *impl,
                                  const ospf_interface_t *iface,
                                  const libospf_rx_meta_t *meta,
                                  const libospf_packet_t *update)
{
    libospf_packet_t ack;
    libospf_outgoing_t out;
    size_t written = 0;
    libospf_err_t rc;

    memset(&out, 0, sizeof(out));
    libospf_packet_init(&ack);
    ack.version = update->version;
    ack.type = LIBOSPF_PACKET_LS_ACK;
    ack.raw_type = LIBOSPF_PACKET_LS_ACK;
    ack.header.router_id = impl->config.router_id;
    ack.header.area_id = iface->config.area_id;
    ack.header.instance_id = update->header.instance_id;
    ack.body.ls_ack.lsa_count = update->body.ls_update.lsa_count;
    ack.body.ls_ack.headers = update->body.ls_update.lsas;

    out.if_id = iface->id;
    out.dst = meta->src;
    out.ttl = 1;
    out.data = libospf_malloc(LIBOSPF_MAX_PACKET_LEN);
    if (out.data == NULL) {
        ack.body.ls_ack.headers = NULL;
        libospf_packet_destroy(&ack);
        return LIBOSPF_ERR_NOMEM;
    }

    rc = libospf_packet_write(&ack, out.data, LIBOSPF_MAX_PACKET_LEN, &written);
    ack.body.ls_ack.headers = NULL;
    ack.body.ls_ack.lsa_count = 0;
    libospf_packet_destroy(&ack);
    if (rc != LIBOSPF_OK) {
        libospf_free(out.data);
        return rc;
    }

    out.len = written;
    rc = enqueue_outgoing(impl, &out);
    if (rc != LIBOSPF_OK)
        libospf_outgoing_destroy(&out);
    return rc;
}

static libospf_err_t handle_ls_update(ospf_engine_impl_t *impl,
                                      const ospf_interface_t *iface,
                                      const libospf_rx_meta_t *meta,
                                      const libospf_packet_t *pkt)
{
    size_t i;
    libospf_err_t rc;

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

    for (i = 0; i < pkt->body.ls_update.lsa_count; i++) {
        const libospf_lsa_t *lsa = &pkt->body.ls_update.lsas[i];
        const libospf_lsa_t *existing;
        libospf_event_type_t event_type;

        existing = libospf_lsdb_lookup(&impl->lsdb, lsa->scope, lsa->type,
                                       lsa->id, lsa->adv_router);
        if (!lsa_newer_than_existing(lsa, existing)) {
            rc = enqueue_lsa_event(impl, LIBOSPF_EVENT_LSA_IGNORED,
                                   iface->id, lsa);
            if (rc != LIBOSPF_OK)
                return rc;
            continue;
        }

        event_type = existing == NULL ? LIBOSPF_EVENT_LSA_INSTALLED
                                      : LIBOSPF_EVENT_LSA_REPLACED;
        rc = libospf_lsdb_install(&impl->lsdb, lsa);
        if (rc != LIBOSPF_OK)
            return rc;

        rc = enqueue_lsa_event(impl, event_type, iface->id, lsa);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return queue_ls_ack(impl, iface, meta, pkt);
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

    if (libospf_lsdb_init(&impl->lsdb) != LIBOSPF_OK) {
        libospf_free(impl);
        return LIBOSPF_ERR_NOMEM;
    }

    impl->events = ospf_queue_new(free_event_item);
    impl->outgoing = ospf_queue_new(free_outgoing_item);
    if (impl->events == NULL || impl->outgoing == NULL ||
        ospf_lock_init(&impl->lock) != 0) {
        libospf_lsdb_destroy(&impl->lsdb);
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

    if (engine == NULL || engine->impl == NULL)
        return;

    impl = engine->impl;
    ospf_lock_destroy(&impl->lock);
    libospf_lsdb_destroy(&impl->lsdb);
    ospf_queue_free(impl->events);
    ospf_queue_free(impl->outgoing);
    libospf_free(impl->neighbors);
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

    impl = engine->impl;
    if (!engine_allows_version(impl, cfg->version))
        return LIBOSPF_ERR_INVALID;

    ospf_lock_lock(&impl->lock);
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
    iface->id = impl->next_if_id++;
    iface->config = *cfg;
    iface->hello_deadline_ms = cfg->hello_interval_ms;
    *if_id = iface->id;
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
    if (declared_len < header_len || declared_len != len) {
        ospf_lock_lock(&impl->lock);
        (void)enqueue_packet_event(impl, LIBOSPF_EVENT_PACKET_REJECTED, if_id,
                                   buf, len, NULL);
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_BAD_LEN;
    }

    consumed = 0;
    rc = libospf_packet_parse(&pkt, iface_snapshot.config.version, buf, len,
                              &consumed);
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

    ospf_lock_lock(&impl->lock);
    if (pkt.type == LIBOSPF_PACKET_HELLO) {
        rc = ospf_neighbor_on_hello(impl, &iface_snapshot, &pkt);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            libospf_packet_destroy(&pkt);
            return rc;
        }
    } else if (pkt.type == LIBOSPF_PACKET_LS_UPDATE) {
        rc = handle_ls_update(impl, &iface_snapshot, meta, &pkt);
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
    if (rc == LIBOSPF_OK) {
        for (i = 0; i < impl->neighbor_count; i++) {
            rc = ospf_neighbor_on_deadline(impl, &impl->neighbors[i], now_ms);
            if (rc != LIBOSPF_OK)
                break;
        }
    }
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
    }
    for (i = 0; i < impl->neighbor_count; i++) {
        uint64_t candidate = impl->neighbors[i].dead_deadline_ms;

        if (impl->neighbors[i].state == LIBOSPF_NEIGHBOR_DOWN)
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
#endif
