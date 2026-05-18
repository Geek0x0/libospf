#include "internal.h"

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
        iface->config.type == LIBOSPF_IF_BROADCAST) {
        if (old_state == LIBOSPF_INTERFACE_DR &&
            iface->state != LIBOSPF_INTERFACE_DR) {
            rc = ospf_origin_flush_v2_network_lsa(impl, iface);
            if (rc != LIBOSPF_OK) {
                iface->pending_v2_network_lsa_flush = 1;
                return rc;
            }
            iface->pending_v2_network_lsa_flush = 0;
        } else if (old_state != LIBOSPF_INTERFACE_DR &&
                   iface->state == LIBOSPF_INTERFACE_DR) {
            rc = ospf_origin_refresh_v2_network_lsa(impl, iface);
            if (rc != LIBOSPF_OK) {
                iface->pending_v2_network_lsa_refresh = 1;
                return rc;
            }
            iface->pending_v2_network_lsa_refresh = 0;
        }
    }

    return LIBOSPF_OK;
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
