#include "internal.h"

typedef struct pending_interface_event {
    libospf_event_t *event;
    ospf_queue_node_t *node;
} pending_interface_event_t;

static void abort_pending_interface_event(pending_interface_event_t *pending)
{
    if (pending == NULL)
        return;

    ospf_queue_abort_reserved_push(&pending->node);
    libospf_free(pending->event);
    pending->event = NULL;
}

static libospf_err_t reserve_interface_state_event(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    libospf_interface_state_t old_state,
    libospf_interface_state_t new_state,
    pending_interface_event_t *pending)
{
    libospf_err_t rc;

    memset(pending, 0, sizeof(*pending));
    if (old_state == new_state)
        return LIBOSPF_OK;

    pending->event = libospf_malloc(sizeof(*pending->event));
    if (pending->event == NULL)
        return LIBOSPF_ERR_NOMEM;

    libospf_event_init(pending->event);
    pending->event->type = LIBOSPF_EVENT_INTERFACE_STATE;
    pending->event->if_id = iface->id;
    pending->event->data.interface_state.old_state = old_state;
    pending->event->data.interface_state.new_state = new_state;

    rc = ospf_queue_reserve_push(impl->events, pending->event,
                                 &pending->node);
    if (rc != LIBOSPF_OK)
        abort_pending_interface_event(pending);

    return rc;
}

static void commit_pending_interface_event(ospf_engine_impl_t *impl,
                                           pending_interface_event_t *pending)
{
    if (pending == NULL || pending->event == NULL)
        return;

    ospf_queue_commit_reserved_push(impl->events, &pending->node);
    pending->event = NULL;
}

static libospf_err_t emit_interface_state_event(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    libospf_interface_state_t old_state)
{
    libospf_event_t event;
    libospf_event_t *queued;
    libospf_err_t rc;

    if (old_state == iface->state)
        return LIBOSPF_OK;

    queued = libospf_malloc(sizeof(*queued));
    if (queued == NULL)
        return LIBOSPF_ERR_NOMEM;

    libospf_event_init(&event);
    event.type = LIBOSPF_EVENT_INTERFACE_STATE;
    event.if_id = iface->id;
    event.data.interface_state.old_state = old_state;
    event.data.interface_state.new_state = iface->state;
    *queued = event;
    rc = ospf_queue_push(impl->events, queued);
    if (rc != LIBOSPF_OK)
        libospf_free(queued);

    return rc;
}

libospf_err_t ospf_interface_enter_initial_state(ospf_engine_impl_t *impl,
                                                 ospf_interface_t *iface)
{
    libospf_interface_state_t old_state;

    old_state = iface->state;
    if (iface->config.type == LIBOSPF_IF_POINT_TO_POINT ||
        iface->config.type == LIBOSPF_IF_POINT_TO_MULTIPOINT ||
        iface->config.type == LIBOSPF_IF_VIRTUAL_LINK)
        iface->state = LIBOSPF_INTERFACE_POINT_TO_POINT;
    else if (iface->config.type == LIBOSPF_IF_BROADCAST ||
             iface->config.type == LIBOSPF_IF_NBMA)
        iface->state = LIBOSPF_INTERFACE_WAITING;
    else
        iface->state = LIBOSPF_INTERFACE_DOWN;

    return emit_interface_state_event(impl, iface, old_state);
}

typedef struct election_choice {
    uint8_t priority;
    uint32_t router_id;
} election_choice_t;

static int election_better(uint8_t priority, uint32_t router_id,
                           uint8_t best_priority, uint32_t best_router_id)
{
    if (priority != best_priority)
        return priority > best_priority;
    return router_id > best_router_id;
}

static void election_consider(election_choice_t *best, uint8_t priority,
                              uint32_t router_id)
{
    if (best == NULL || priority == 0)
        return;
    if (best->router_id == 0 ||
        election_better(priority, router_id, best->priority,
                        best->router_id)) {
        best->priority = priority;
        best->router_id = router_id;
    }
}

static int neighbor_declares_self_dr(const ospf_neighbor_t *neighbor)
{
    return neighbor->designated_router == neighbor->router_id ||
           (neighbor->ipv4_addr != 0u &&
            neighbor->designated_router == neighbor->ipv4_addr);
}

static int neighbor_declares_self_bdr(const ospf_neighbor_t *neighbor)
{
    return neighbor->backup_designated_router == neighbor->router_id ||
           (neighbor->ipv4_addr != 0u &&
            neighbor->backup_designated_router == neighbor->ipv4_addr);
}

static uint32_t adjacency_dd_sequence(const ospf_engine_impl_t *impl,
                                      const ospf_neighbor_t *neighbor)
{
    uint32_t sequence =
        (uint32_t)(impl->now_ms + impl->config.router_id +
                   neighbor->router_id);

    return sequence == 0u ? 1u : sequence;
}

static libospf_err_t recalculate_broadcast_adjacencies(ospf_engine_impl_t *impl,
                                                       ospf_interface_t *iface)
{
    size_t i;
    int full_neighbor_dropped = 0;

    if ((iface->config.version != LIBOSPF_VERSION_2 &&
         iface->config.version != LIBOSPF_VERSION_3) ||
        (iface->config.type != LIBOSPF_IF_BROADCAST &&
         iface->config.type != LIBOSPF_IF_NBMA))
        return LIBOSPF_OK;

    for (i = 0; i < impl->neighbor_count; i++) {
        ospf_neighbor_t *neighbor = &impl->neighbors[i];
        ospf_pending_outgoing_t pending;
        libospf_neighbor_state_t old_state;
        uint32_t sequence;
        int started = 0;
        libospf_err_t rc;

        if (neighbor->if_id != iface->id)
            continue;

        memset(&pending, 0, sizeof(pending));
        old_state = neighbor->state;
        sequence = adjacency_dd_sequence(impl, neighbor);
        if (neighbor->state == LIBOSPF_NEIGHBOR_TWO_WAY &&
            ospf_neighbor_should_be_adjacent(impl, iface, neighbor) &&
            iface->config.version == LIBOSPF_VERSION_2) {
            rc = neighbor_build_db_summary(impl, iface, neighbor);
            if (rc != LIBOSPF_OK)
                return rc;
            rc = ospf_engine_reserve_initial_db_desc_to_neighbor(
                impl, iface, neighbor, sequence, &pending);
            if (rc != LIBOSPF_OK)
                return rc;
        }
        rc = ospf_neighbor_recalculate_adjacency(impl, iface, neighbor,
                                                 sequence, &started);
        if (rc != LIBOSPF_OK) {
            ospf_engine_abort_pending_outgoing(&pending);
            return rc;
        }
        if (started) {
            ospf_engine_commit_pending_outgoing(impl, &pending);
        } else {
            ospf_engine_abort_pending_outgoing(&pending);
        }
        if (old_state >= LIBOSPF_NEIGHBOR_FULL &&
            neighbor->state < LIBOSPF_NEIGHBOR_FULL)
            full_neighbor_dropped = 1;
    }

    if (full_neighbor_dropped && iface->state == LIBOSPF_INTERFACE_DR) {
        libospf_err_t rc;

        if (iface->config.version == LIBOSPF_VERSION_2)
            rc = ospf_origin_refresh_v2_network_lsa_with_retry(impl, iface);
        else
            rc = ospf_origin_refresh_v3_network_lsa(impl, iface);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    return LIBOSPF_OK;
}

libospf_err_t ospf_interface_recalculate_dr(ospf_engine_impl_t *impl,
                                            ospf_interface_t *iface)
{
    election_choice_t best_eligible = {0, 0};
    election_choice_t declared_dr = {0, 0};
    election_choice_t declared_bdr = {0, 0};
    election_choice_t bdr = {0, 0};
    uint32_t dr = 0;
    uint32_t old_dr;
    uint32_t old_bdr;
    uint64_t old_waiting_deadline;
    libospf_interface_state_t old_state;
    libospf_err_t rc;
    size_t i;

    if (iface->config.type != LIBOSPF_IF_BROADCAST &&
        iface->config.type != LIBOSPF_IF_NBMA)
        return LIBOSPF_OK;

    old_state = iface->state;
    old_dr = iface->designated_router;
    old_bdr = iface->backup_designated_router;
    old_waiting_deadline = iface->waiting_deadline_ms;

    if (iface->designated_router == impl->config.router_id)
        election_consider(&declared_dr, iface->config.priority,
                          impl->config.router_id);
    if (iface->backup_designated_router == impl->config.router_id)
        election_consider(&declared_bdr, iface->config.priority,
                          impl->config.router_id);
    election_consider(&best_eligible, iface->config.priority,
                      impl->config.router_id);

    for (i = 0; i < impl->neighbor_count; i++) {
        const ospf_neighbor_t *neighbor = &impl->neighbors[i];
        int declares_self_dr;

        if (neighbor->if_id != iface->id ||
            neighbor->state < LIBOSPF_NEIGHBOR_TWO_WAY ||
            neighbor->priority == 0)
            continue;

        declares_self_dr = neighbor_declares_self_dr(neighbor);
        election_consider(&best_eligible, neighbor->priority,
                          neighbor->router_id);
        if (declares_self_dr)
            election_consider(&declared_dr, neighbor->priority,
                              neighbor->router_id);
        if (!declares_self_dr && neighbor_declares_self_bdr(neighbor))
            election_consider(&declared_bdr, neighbor->priority,
                              neighbor->router_id);
    }

    if (declared_dr.router_id != 0)
        dr = declared_dr.router_id;
    else if (declared_bdr.router_id != 0)
        dr = declared_bdr.router_id;
    else
        dr = best_eligible.router_id;

    if (declared_bdr.router_id != 0 && declared_bdr.router_id != dr)
        bdr = declared_bdr;

    if (bdr.router_id == 0) {
        for (i = 0; i < impl->neighbor_count; i++) {
            const ospf_neighbor_t *neighbor = &impl->neighbors[i];

            if (neighbor->if_id != iface->id ||
                neighbor->state < LIBOSPF_NEIGHBOR_TWO_WAY ||
                neighbor->priority == 0 || neighbor->router_id == dr ||
                neighbor_declares_self_dr(neighbor))
                continue;
            election_consider(&bdr, neighbor->priority, neighbor->router_id);
        }
        if (iface->config.priority != 0 && impl->config.router_id != dr &&
            iface->designated_router != impl->config.router_id) {
            election_consider(&bdr, iface->config.priority,
                              impl->config.router_id);
        }
    }

    iface->designated_router = dr;
    iface->backup_designated_router = bdr.router_id;
    if (dr == impl->config.router_id)
        iface->state = LIBOSPF_INTERFACE_DR;
    else if (bdr.router_id == impl->config.router_id)
        iface->state = LIBOSPF_INTERFACE_BACKUP;
    else
        iface->state = LIBOSPF_INTERFACE_DROTHER;
    if (old_state == LIBOSPF_INTERFACE_WAITING &&
        iface->state != LIBOSPF_INTERFACE_WAITING)
        iface->waiting_deadline_ms = 0;

    rc = emit_interface_state_event(impl, iface, old_state);
    if (rc != LIBOSPF_OK) {
        iface->designated_router = old_dr;
        iface->backup_designated_router = old_bdr;
        iface->waiting_deadline_ms = old_waiting_deadline;
        iface->state = old_state;
        return rc;
    }
    if (iface->config.version == LIBOSPF_VERSION_2 &&
        (iface->config.type == LIBOSPF_IF_BROADCAST ||
         iface->config.type == LIBOSPF_IF_NBMA)) {
        if (old_state == LIBOSPF_INTERFACE_DR &&
            iface->state != LIBOSPF_INTERFACE_DR) {
            iface->pending_v2_network_lsa_refresh = 0;
            rc = ospf_origin_flush_v2_network_lsa_with_retry(impl, iface);
            if (rc != LIBOSPF_OK)
                return rc;
        } else if (old_state != LIBOSPF_INTERFACE_DR &&
                   iface->state == LIBOSPF_INTERFACE_DR) {
            iface->pending_v2_network_lsa_flush = 0;
            rc = ospf_origin_refresh_v2_network_lsa_with_retry(impl, iface);
            if (rc != LIBOSPF_OK)
                return rc;
        }
    }
    if (iface->config.version == LIBOSPF_VERSION_3 &&
        (iface->config.type == LIBOSPF_IF_BROADCAST ||
         iface->config.type == LIBOSPF_IF_NBMA)) {
        if (old_state == LIBOSPF_INTERFACE_DR &&
            iface->state != LIBOSPF_INTERFACE_DR) {
            rc = ospf_origin_flush_v3_network_lsa(impl, iface);
            if (rc != LIBOSPF_OK)
                return rc;
        } else if (old_state != LIBOSPF_INTERFACE_DR &&
                   iface->state == LIBOSPF_INTERFACE_DR) {
            rc = ospf_origin_refresh_v3_network_lsa(impl, iface);
            if (rc != LIBOSPF_OK)
                return rc;
        }
    }

    return recalculate_broadcast_adjacencies(impl, iface);
}

libospf_err_t ospf_interface_on_wait_timer(ospf_engine_impl_t *impl,
                                           ospf_interface_t *iface)
{
    if (iface == NULL || iface->state != LIBOSPF_INTERFACE_WAITING)
        return LIBOSPF_OK;

    return ospf_interface_recalculate_dr(impl, iface);
}

libospf_err_t ospf_interface_on_backup_seen(ospf_engine_impl_t *impl,
                                            ospf_interface_t *iface)
{
    if (iface == NULL || iface->state != LIBOSPF_INTERFACE_WAITING)
        return LIBOSPF_OK;

    return ospf_interface_recalculate_dr(impl, iface);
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

libospf_err_t ospf_interface_add_virtual_link(
    ospf_engine_impl_t *impl, const libospf_virtual_link_config_t *cfg,
    libospf_if_id_t *if_id)
{
    libospf_interface_config_t if_cfg;
    ospf_interface_t *iface;
    libospf_err_t rc;

    if (impl == NULL || cfg == NULL || if_id == NULL)
        return LIBOSPF_ERR_INVALID;

    rc = ensure_interface_capacity(impl);
    if (rc != LIBOSPF_OK)
        return rc;
    if (impl->next_if_id == 0)
        return LIBOSPF_ERR_INVALID;

    memset(&if_cfg, 0, sizeof(if_cfg));
    if_cfg.version = LIBOSPF_VERSION_2;
    if_cfg.type = LIBOSPF_IF_VIRTUAL_LINK;
    if_cfg.area_id = 0u;
    if_cfg.hello_interval_ms = cfg->hello_interval_ms;
    if_cfg.dead_interval_ms = cfg->dead_interval_ms;
    if_cfg.rxmt_interval_ms = cfg->rxmt_interval_ms;
    if_cfg.auth_keyring = cfg->auth_keyring;

    iface = &impl->interfaces[impl->interface_count++];
    memset(iface, 0, sizeof(*iface));
    rc = libospf_lsdb_init(&iface->link_lsdb);
    if (rc != LIBOSPF_OK) {
        impl->interface_count--;
        return rc;
    }
    iface->link_lsdb_initialized = 1;
    iface->id = impl->next_if_id++;
    iface->config = if_cfg;
    if (!impl->area_registry_active &&
        ospf_area_ensure(impl, if_cfg.area_id, LIBOSPF_AREA_NORMAL) == NULL) {
        libospf_lsdb_destroy(&iface->link_lsdb);
        iface->link_lsdb_initialized = 0;
        impl->interface_count--;
        impl->next_if_id = iface->id;
        return LIBOSPF_ERR_NOMEM;
    }
    rc = ospf_interface_enter_initial_state(impl, iface);
    if (rc != LIBOSPF_OK) {
        libospf_lsdb_destroy(&iface->link_lsdb);
        iface->link_lsdb_initialized = 0;
        impl->interface_count--;
        impl->next_if_id = iface->id;
        return rc;
    }
    iface->hello_deadline_ms = if_cfg.hello_interval_ms;
    *if_id = iface->id;
    return LIBOSPF_OK;
}

libospf_err_t ospf_interface_remove(ospf_engine_impl_t *impl,
                                    libospf_if_id_t if_id)
{
    size_t i;

    if (impl == NULL || if_id == 0)
        return LIBOSPF_ERR_INVALID;

    for (i = 0; i < impl->interface_count; i++) {
        if (impl->interfaces[i].id == if_id) {
            libospf_interface_state_t old_state = impl->interfaces[i].state;
            pending_interface_event_t pending;
            libospf_err_t rc;
            int was_v3 = impl->interfaces[i].config.version ==
                         LIBOSPF_VERSION_3;

            if (impl->interfaces[i].config.version == LIBOSPF_VERSION_3 &&
                (impl->interfaces[i].config.type == LIBOSPF_IF_BROADCAST ||
                 impl->interfaces[i].config.type == LIBOSPF_IF_NBMA)) {
                rc = ospf_origin_flush_v3_network_lsa(impl,
                                                      &impl->interfaces[i]);
                if (rc != LIBOSPF_OK)
                    return rc;
            }
            if (impl->interfaces[i].config.version == LIBOSPF_VERSION_3) {
                rc = ospf_origin_flush_v3_intra_area_prefix_lsa(
                    impl, &impl->interfaces[i]);
                if (rc != LIBOSPF_OK)
                    return rc;
            }
            rc = reserve_interface_state_event(impl, &impl->interfaces[i],
                                               old_state,
                                               LIBOSPF_INTERFACE_DOWN,
                                               &pending);
            if (rc != LIBOSPF_OK)
                return rc;

            rc = ospf_neighbor_remove_for_interface(impl, if_id);
            if (rc != LIBOSPF_OK) {
                abort_pending_interface_event(&pending);
                return rc;
            }

            impl->interfaces[i].state = LIBOSPF_INTERFACE_DOWN;
            commit_pending_interface_event(impl, &pending);
            if (impl->interfaces[i].link_lsdb_initialized) {
                libospf_lsdb_destroy(&impl->interfaces[i].link_lsdb);
                impl->interfaces[i].link_lsdb_initialized = 0;
            }
            if (i + 1u < impl->interface_count) {
                memmove(&impl->interfaces[i], &impl->interfaces[i + 1u],
                        (impl->interface_count - i - 1u) *
                            sizeof(*impl->interfaces));
            }
            impl->interface_count--;
            if (was_v3)
                return ospf_origin_refresh_v3_router_lsa(impl);
            return LIBOSPF_OK;
        }
    }

    return LIBOSPF_ERR_NOT_FOUND;
}

#ifdef LIBOSPF_ENABLE_TEST_API
unsigned int ospf_interface_test_static_branch_coverage(void)
/* GCOVR_EXCL_START */
{
    unsigned int hits = 0u;
    ospf_engine_impl_t impl;
    ospf_interface_t iface;
    ospf_neighbor_t neighbors[2];
    election_choice_t best;
    pending_interface_event_t pending;

    memset(&impl, 0, sizeof(impl));
    memset(&iface, 0, sizeof(iface));
    memset(neighbors, 0, sizeof(neighbors));
    memset(&best, 0, sizeof(best));
    memset(&pending, 0, sizeof(pending));

    abort_pending_interface_event(NULL);
    pending.event = libospf_malloc(sizeof(*pending.event));
    abort_pending_interface_event(&pending);
    hits += pending.event == NULL ? 1u : 0u;
    commit_pending_interface_event(&impl, NULL);
    commit_pending_interface_event(&impl, &pending);

    hits += election_better(2u, 1u, 1u, 99u) ? 1u : 0u;
    hits += !election_better(1u, 99u, 2u, 1u) ? 1u : 0u;
    hits += election_better(1u, 99u, 1u, 1u) ? 1u : 0u;
    hits += !election_better(1u, 1u, 1u, 99u) ? 1u : 0u;
    election_consider(NULL, 1u, 1u);
    election_consider(&best, 0u, 1u);
    election_consider(&best, 1u, 1u);
    election_consider(&best, 1u, 2u);
    hits += best.priority == 1u && best.router_id == 2u ? 1u : 0u;

    neighbors[0].router_id = 0x01010101u;
    neighbors[0].ipv4_addr = 0x0a000001u;
    neighbors[0].designated_router = neighbors[0].router_id;
    neighbors[0].backup_designated_router = neighbors[0].ipv4_addr;
    hits += neighbor_declares_self_dr(&neighbors[0]) ? 1u : 0u;
    hits += neighbor_declares_self_bdr(&neighbors[0]) ? 1u : 0u;
    neighbors[0].designated_router = neighbors[0].ipv4_addr;
    neighbors[0].backup_designated_router = neighbors[0].router_id;
    hits += neighbor_declares_self_dr(&neighbors[0]) ? 1u : 0u;
    hits += neighbor_declares_self_bdr(&neighbors[0]) ? 1u : 0u;
    neighbors[0].ipv4_addr = 0u;
    neighbors[0].designated_router = 0x0a000001u;
    neighbors[0].backup_designated_router = 0x0a000001u;
    hits += !neighbor_declares_self_dr(&neighbors[0]) ? 1u : 0u;
    hits += !neighbor_declares_self_bdr(&neighbors[0]) ? 1u : 0u;

    impl.now_ms = UINT32_MAX;
    impl.config.router_id = 1u;
    neighbors[0].router_id = 0u;
    hits += adjacency_dd_sequence(&impl, &neighbors[0]) == 1u ? 1u : 0u;
    impl.now_ms = 10u;
    impl.config.router_id = 20u;
    neighbors[0].router_id = 30u;
    hits += adjacency_dd_sequence(&impl, &neighbors[0]) == 60u ? 1u : 0u;

    iface.config.type = LIBOSPF_IF_POINT_TO_POINT;
    iface.state = LIBOSPF_INTERFACE_DOWN;
    hits += ospf_interface_enter_initial_state(&impl, &iface) == LIBOSPF_OK &&
                    iface.state == LIBOSPF_INTERFACE_POINT_TO_POINT
                ? 1u
                : 0u;
    iface.config.type = LIBOSPF_IF_POINT_TO_MULTIPOINT;
    iface.state = LIBOSPF_INTERFACE_DOWN;
    hits += ospf_interface_enter_initial_state(&impl, &iface) == LIBOSPF_OK &&
                    iface.state == LIBOSPF_INTERFACE_POINT_TO_POINT
                ? 1u
                : 0u;
    iface.config.type = LIBOSPF_IF_VIRTUAL_LINK;
    iface.state = LIBOSPF_INTERFACE_DOWN;
    hits += ospf_interface_enter_initial_state(&impl, &iface) == LIBOSPF_OK &&
                    iface.state == LIBOSPF_INTERFACE_POINT_TO_POINT
                ? 1u
                : 0u;
    iface.config.type = LIBOSPF_IF_BROADCAST;
    iface.state = LIBOSPF_INTERFACE_DOWN;
    hits += ospf_interface_enter_initial_state(&impl, &iface) == LIBOSPF_OK &&
                    iface.state == LIBOSPF_INTERFACE_WAITING
                ? 1u
                : 0u;
    iface.config.type = LIBOSPF_IF_NBMA;
    iface.state = LIBOSPF_INTERFACE_DOWN;
    hits += ospf_interface_enter_initial_state(&impl, &iface) == LIBOSPF_OK &&
                    iface.state == LIBOSPF_INTERFACE_WAITING
                ? 1u
                : 0u;
    iface.config.type = (libospf_interface_type_t)99;
    iface.state = LIBOSPF_INTERFACE_POINT_TO_POINT;
    hits += ospf_interface_enter_initial_state(&impl, &iface) == LIBOSPF_OK &&
                    iface.state == LIBOSPF_INTERFACE_DOWN
                ? 1u
                : 0u;
    hits += ospf_interface_on_wait_timer(&impl, NULL) == LIBOSPF_OK ? 1u : 0u;
    iface.state = LIBOSPF_INTERFACE_DOWN;
    hits += ospf_interface_on_wait_timer(&impl, &iface) == LIBOSPF_OK ? 1u : 0u;
    hits += ospf_interface_on_backup_seen(&impl, NULL) == LIBOSPF_OK ? 1u : 0u;
    hits += ospf_interface_on_backup_seen(&impl, &iface) == LIBOSPF_OK ? 1u : 0u;

    hits += ensure_interface_capacity(&impl) == LIBOSPF_OK &&
                    impl.interface_capacity == 4u
                ? 1u
                : 0u;
    impl.interface_count = impl.interface_capacity;
    hits += ensure_interface_capacity(&impl) == LIBOSPF_OK &&
                    impl.interface_capacity == 8u
                ? 1u
                : 0u;
    libospf_free(impl.interfaces);

    return hits;
}
/* GCOVR_EXCL_STOP */
#endif
