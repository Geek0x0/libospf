#include "internal.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

static int ospf_hello_contains_router(const libospf_packet_t *pkt,
                                      uint32_t router_id)
{
    size_t i;

    if (pkt == NULL || pkt->type != LIBOSPF_PACKET_HELLO)
        return 0;

    for (i = 0; i < pkt->body.hello.neighbor_count; i++) {
        if (pkt->body.hello.neighbors[i] == router_id)
            return 1;
    }

    return 0;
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

static libospf_err_t ensure_neighbor_capacity(ospf_engine_impl_t *impl)
{
    ospf_neighbor_t *grown;
    size_t new_capacity;

    if (impl->neighbor_count < impl->neighbor_capacity)
        return LIBOSPF_OK;

    if (impl->neighbor_capacity == 0) {
        new_capacity = 4;
    } else {
        if (impl->neighbor_capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        new_capacity = impl->neighbor_capacity * 2u;
    }
    if (new_capacity > SIZE_MAX / sizeof(*impl->neighbors))
        return LIBOSPF_ERR_NOMEM;

    grown = libospf_realloc(impl->neighbors,
                            new_capacity * sizeof(*impl->neighbors));
    if (grown == NULL)
        return LIBOSPF_ERR_NOMEM;

    impl->neighbors = grown;
    impl->neighbor_capacity = new_capacity;
    return LIBOSPF_OK;
}

static libospf_err_t enqueue_neighbor_event(ospf_engine_impl_t *impl,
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

static libospf_err_t transition_neighbor(ospf_engine_impl_t *impl,
                                         ospf_neighbor_t *neighbor,
                                         libospf_neighbor_state_t new_state)
{
    libospf_event_t event;
    libospf_neighbor_state_t old_state;
    libospf_err_t rc;

    if (neighbor->state == new_state)
        return LIBOSPF_OK;

    old_state = neighbor->state;
    libospf_event_init(&event);
    event.type = LIBOSPF_EVENT_NEIGHBOR_STATE;
    event.if_id = neighbor->if_id;
    event.data.neighbor_state.router_id = neighbor->router_id;
    event.data.neighbor_state.old_state = old_state;
    event.data.neighbor_state.new_state = new_state;

    rc = enqueue_neighbor_event(impl, &event);
    if (rc != LIBOSPF_OK)
        return rc;

    neighbor->state = new_state;
    return LIBOSPF_OK;
}

static uint64_t saturating_add_u64(uint64_t a, uint64_t b)
{
    if (UINT64_MAX - a < b)
        return UINT64_MAX;

    return a + b;
}

libospf_err_t ospf_neighbor_on_hello(ospf_engine_impl_t *impl,
                                     const ospf_interface_t *iface,
                                     const libospf_packet_t *pkt)
{
    ospf_neighbor_t *neighbor;
    libospf_err_t rc;

    neighbor = find_neighbor(impl, iface->id, pkt->header.router_id);
    if (neighbor == NULL) {
        rc = ensure_neighbor_capacity(impl);
        if (rc != LIBOSPF_OK)
            return rc;

        neighbor = &impl->neighbors[impl->neighbor_count++];
        memset(neighbor, 0, sizeof(*neighbor));
        neighbor->if_id = iface->id;
        neighbor->router_id = pkt->header.router_id;
        neighbor->state = LIBOSPF_NEIGHBOR_DOWN;
    }

    neighbor->dead_deadline_ms =
        saturating_add_u64(impl->now_ms, iface->config.dead_interval_ms);

    if (neighbor->state == LIBOSPF_NEIGHBOR_DOWN) {
        rc = transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_INIT);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    if (neighbor->state == LIBOSPF_NEIGHBOR_INIT &&
        ospf_hello_contains_router(pkt, impl->config.router_id))
        return transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_TWO_WAY);

    return LIBOSPF_OK;
}

libospf_err_t ospf_neighbor_on_deadline(ospf_engine_impl_t *impl,
                                        ospf_neighbor_t *neighbor,
                                        uint64_t now_ms)
{
    libospf_err_t rc;

    if (impl == NULL || neighbor == NULL)
        return LIBOSPF_ERR_INVALID;

    if (neighbor->state == LIBOSPF_NEIGHBOR_DOWN ||
        neighbor->dead_deadline_ms > now_ms)
        return LIBOSPF_OK;

    rc = transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_DOWN);
    if (rc != LIBOSPF_OK)
        return rc;

    neighbor->dead_deadline_ms = UINT64_MAX;
    return LIBOSPF_OK;
}

#ifdef LIBOSPF_ENABLE_TEST_API
static int interface_exists(const ospf_engine_impl_t *impl,
                            libospf_if_id_t if_id)
{
    size_t i;

    for (i = 0; i < impl->interface_count; i++) {
        if (impl->interfaces[i].id == if_id)
            return 1;
    }

    return 0;
}

libospf_err_t ospf_neighbor_test_advance(libospf_engine_t *engine,
                                         libospf_if_id_t if_id,
                                         uint32_t router_id,
                                         libospf_neighbor_state_t target)
{
    static const libospf_neighbor_state_t sequence[] = {
        LIBOSPF_NEIGHBOR_DOWN,     LIBOSPF_NEIGHBOR_INIT,
        LIBOSPF_NEIGHBOR_TWO_WAY,  LIBOSPF_NEIGHBOR_EXSTART,
        LIBOSPF_NEIGHBOR_EXCHANGE, LIBOSPF_NEIGHBOR_LOADING,
        LIBOSPF_NEIGHBOR_FULL,
    };
    ospf_engine_impl_t *impl;
    ospf_neighbor_t *neighbor;
    size_t current_idx;
    size_t target_idx;
    libospf_err_t rc;

    if (engine == NULL || engine->impl == NULL ||
        target == LIBOSPF_NEIGHBOR_ATTEMPT ||
        target > LIBOSPF_NEIGHBOR_FULL)
        return LIBOSPF_ERR_INVALID;

    impl = engine->impl;
    current_idx = 0;
    target_idx = 0;
    while (target_idx < sizeof(sequence) / sizeof(sequence[0]) &&
           sequence[target_idx] != target)
        target_idx++;
    if (target_idx == sizeof(sequence) / sizeof(sequence[0]))
        return LIBOSPF_ERR_INVALID;

    ospf_lock_lock(&impl->lock);
    if (!interface_exists(impl, if_id)) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_NOT_FOUND;
    }

    neighbor = find_neighbor(impl, if_id, router_id);
    if (neighbor == NULL) {
        rc = ensure_neighbor_capacity(impl);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            return rc;
        }

        neighbor = &impl->neighbors[impl->neighbor_count++];
        memset(neighbor, 0, sizeof(*neighbor));
        neighbor->if_id = if_id;
        neighbor->router_id = router_id;
        neighbor->state = LIBOSPF_NEIGHBOR_DOWN;
    }

    while (current_idx < sizeof(sequence) / sizeof(sequence[0]) &&
           sequence[current_idx] != neighbor->state)
        current_idx++;
    if (current_idx == sizeof(sequence) / sizeof(sequence[0]) ||
        current_idx > target_idx) {
        ospf_lock_unlock(&impl->lock);
        return LIBOSPF_ERR_INVALID;
    }

    while (current_idx < target_idx) {
        current_idx++;
        rc = transition_neighbor(impl, neighbor, sequence[current_idx]);
        if (rc != LIBOSPF_OK) {
            ospf_lock_unlock(&impl->lock);
            return rc;
        }
    }

    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}
#endif
