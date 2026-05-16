#include <libospf/engine.h>

#include "internal.h"

#include <stdint.h>
#include <string.h>

typedef struct ospf_interface {
    libospf_if_id_t id;
    libospf_interface_config_t config;
    uint64_t hello_deadline_ms;
} ospf_interface_t;

typedef struct ospf_engine_impl {
    libospf_engine_config_t config;
    ospf_interface_t *interfaces;
    size_t interface_count;
    size_t interface_capacity;
    libospf_if_id_t next_if_id;
    ospf_queue_t *events;
    ospf_queue_t *outgoing;
    uint64_t now_ms;
    ospf_lock_t lock;
} ospf_engine_impl_t;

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

    impl->events = ospf_queue_new(free_event_item);
    impl->outgoing = ospf_queue_new(free_outgoing_item);
    if (impl->events == NULL || impl->outgoing == NULL ||
        ospf_lock_init(&impl->lock) != 0) {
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
    ospf_queue_free(impl->events);
    ospf_queue_free(impl->outgoing);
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
    size_t header_len;
    uint16_t declared_len;
    libospf_err_t rc;

    if (engine == NULL || engine->impl == NULL || meta == NULL ||
        (buf == NULL && len != 0))
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    iface = find_interface(impl, if_id);
    if (iface == NULL) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    header_len = iface->config.version == LIBOSPF_VERSION_2 ?
                     LIBOSPF_OSPFV2_HEADER_LEN :
                     LIBOSPF_OSPFV3_HEADER_LEN;
    if (len < header_len || len > LIBOSPF_MAX_PACKET_LEN) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_BAD_LEN;
    }

    if (buf[0] != (uint8_t)iface->config.version) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_BAD_TYPE;
    }

    declared_len = ospf_get_u16(buf + 2);
    rc = declared_len < header_len || declared_len != len ? LIBOSPF_ERR_BAD_LEN :
                                                            LIBOSPF_OK;
    ospf_lock_unlock(&impl->lock);

    return rc;
}

libospf_err_t libospf_engine_tick(libospf_engine_t *engine, uint64_t now_ms)
{
    ospf_engine_impl_t *impl;

    if (engine == NULL || engine->impl == NULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    ospf_lock_lock(&impl->lock);
    impl->now_ms = now_ms;
    ospf_lock_unlock(&impl->lock);

    return LIBOSPF_OK;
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
