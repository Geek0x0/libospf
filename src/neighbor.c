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

static int virtual_link_neighbor_allowed(const ospf_engine_impl_t *impl,
                                         libospf_if_id_t if_id,
                                         uint32_t router_id)
{
    uint32_t endpoint_router_id =
        ospf_virtual_link_endpoint_for_interface(impl, if_id);

    return endpoint_router_id == 0u || endpoint_router_id == router_id;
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

typedef struct pending_neighbor_event {
    libospf_event_t *event;
    ospf_queue_node_t *node;
} pending_neighbor_event_t;

static void abort_pending_neighbor_events(pending_neighbor_event_t *events,
                                          size_t count)
{
    size_t i;

    if (events == NULL)
        return;

    for (i = 0; i < count; i++) {
        ospf_queue_abort_reserved_push(&events[i].node);
        libospf_free(events[i].event);
    }
    libospf_free(events);
}

static libospf_err_t reserve_neighbor_state_event(
    ospf_engine_impl_t *impl, const ospf_neighbor_t *neighbor,
    libospf_neighbor_state_t new_state, pending_neighbor_event_t *pending)
{
    if (neighbor->state == new_state)
        return LIBOSPF_OK;

    pending->event = libospf_malloc(sizeof(*pending->event));
    if (pending->event == NULL)
        return LIBOSPF_ERR_NOMEM;

    libospf_event_init(pending->event);
    pending->event->type = LIBOSPF_EVENT_NEIGHBOR_STATE;
    pending->event->if_id = neighbor->if_id;
    pending->event->data.neighbor_state.router_id = neighbor->router_id;
    pending->event->data.neighbor_state.old_state = neighbor->state;
    pending->event->data.neighbor_state.new_state = new_state;

    return ospf_queue_reserve_push(impl->events, pending->event,
                                   &pending->node);
}

static libospf_err_t prepare_neighbor_remove_events(
    ospf_engine_impl_t *impl, libospf_if_id_t if_id,
    pending_neighbor_event_t **events_out, size_t *event_count_out)
{
    pending_neighbor_event_t *events = NULL;
    size_t event_count = 0;
    size_t event_idx = 0;
    size_t i;

    *events_out = NULL;
    *event_count_out = 0;

    for (i = 0; i < impl->neighbor_count; i++) {
        if (impl->neighbors[i].if_id == if_id &&
            impl->neighbors[i].state != LIBOSPF_NEIGHBOR_DOWN)
            event_count++;
    }
    if (event_count == 0)
        return LIBOSPF_OK;

    events = libospf_calloc(event_count, sizeof(*events));
    if (events == NULL)
        return LIBOSPF_ERR_NOMEM;

    for (i = 0; i < impl->neighbor_count; i++) {
        libospf_err_t rc;

        if (impl->neighbors[i].if_id != if_id ||
            impl->neighbors[i].state == LIBOSPF_NEIGHBOR_DOWN)
            continue;

        rc = reserve_neighbor_state_event(impl, &impl->neighbors[i],
                                          LIBOSPF_NEIGHBOR_DOWN,
                                          &events[event_idx]);
        if (rc != LIBOSPF_OK) {
            abort_pending_neighbor_events(events, event_count);
            return rc;
        }
        event_idx++;
    }

    *events_out = events;
    *event_count_out = event_count;
    return LIBOSPF_OK;
}

static void clear_request_list(ospf_neighbor_t *neighbor)
{
    if (neighbor == NULL)
        return;

    neighbor->request_pending = 0;
    neighbor->request_raw_type = 0;
    neighbor->request_id = 0;
    neighbor->request_adv_router = 0;
    neighbor->request_count = 0;
}

static void clear_db_summary_list(ospf_neighbor_t *neighbor)
{
    if (neighbor == NULL)
        return;

    neighbor->db_summary_count = 0;
    neighbor->db_summary_index = 0;
}

static int request_key_matches(const ospf_lsa_key_t *key, uint32_t raw_type,
                               uint32_t id, uint32_t adv_router)
{
    return key->raw_type == raw_type && key->id == id &&
           key->adv_router == adv_router;
}

libospf_err_t ospf_neighbor_dd_master(const ospf_engine_impl_t *impl,
                                      libospf_if_id_t if_id,
                                      uint32_t router_id,
                                      int *is_master)
{
    size_t i;

    if (impl == NULL || is_master == NULL)
        return LIBOSPF_ERR_INVALID;

    for (i = 0; i < impl->neighbor_count; i++) {
        if (impl->neighbors[i].if_id == if_id &&
            impl->neighbors[i].router_id == router_id) {
            *is_master = impl->neighbors[i].dd_master != 0;
            return LIBOSPF_OK;
        }
    }

    return LIBOSPF_ERR_NOT_FOUND;
}

libospf_err_t ospf_neighbor_next_master_db_desc(ospf_engine_impl_t *impl,
                                                libospf_if_id_t if_id,
                                                uint32_t router_id,
                                                uint32_t *sequence)
{
    ospf_neighbor_t *neighbor;

    if (impl == NULL || sequence == NULL)
        return LIBOSPF_ERR_INVALID;

    neighbor = find_neighbor(impl, if_id, router_id);
    if (neighbor == NULL)
        return LIBOSPF_ERR_NOT_FOUND;
    if (neighbor->state != LIBOSPF_NEIGHBOR_EXCHANGE ||
        neighbor->dd_master == 0)
        return LIBOSPF_ERR_INVALID;

    neighbor->dd_sequence++;
    neighbor->dd_flags = 0;
    *sequence = neighbor->dd_sequence;
    return LIBOSPF_OK;
}

static libospf_err_t ensure_request_capacity(ospf_neighbor_t *neighbor)
{
    ospf_lsa_key_t *grown;
    size_t new_capacity;

    if (neighbor->request_count < neighbor->request_capacity)
        return LIBOSPF_OK;

    if (neighbor->request_capacity == 0) {
        new_capacity = 4;
    } else {
        if (neighbor->request_capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        new_capacity = neighbor->request_capacity * 2u;
    }
    if (new_capacity > SIZE_MAX / sizeof(*neighbor->requests))
        return LIBOSPF_ERR_NOMEM;

    grown = libospf_realloc(neighbor->requests,
                            new_capacity * sizeof(*neighbor->requests));
    if (grown == NULL)
        return LIBOSPF_ERR_NOMEM;

    neighbor->requests = grown;
    neighbor->request_capacity = new_capacity;
    return LIBOSPF_OK;
}

static libospf_err_t ensure_db_summary_capacity(ospf_neighbor_t *neighbor)
{
    ospf_lsa_key_t *grown;
    size_t new_capacity;

    if (neighbor->db_summary_count < neighbor->db_summary_capacity)
        return LIBOSPF_OK;

    if (neighbor->db_summary_capacity == 0) {
        new_capacity = 16;
    } else {
        if (neighbor->db_summary_capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        new_capacity = neighbor->db_summary_capacity * 2u;
    }
    if (new_capacity > SIZE_MAX / sizeof(*neighbor->db_summary))
        return LIBOSPF_ERR_NOMEM;

    grown = libospf_realloc(neighbor->db_summary,
                            new_capacity * sizeof(*neighbor->db_summary));
    if (grown == NULL)
        return LIBOSPF_ERR_NOMEM;

    neighbor->db_summary = grown;
    neighbor->db_summary_capacity = new_capacity;
    return LIBOSPF_OK;
}

libospf_err_t ospf_neighbor_db_summary_append(ospf_neighbor_t *neighbor,
                                              const libospf_lsa_t *lsa)
{
    uint32_t raw_type;

    if (neighbor == NULL || lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    if (ensure_db_summary_capacity(neighbor) != LIBOSPF_OK)
        return LIBOSPF_ERR_NOMEM;

    raw_type = lsa->raw_type != 0u ? lsa->raw_type : (uint32_t)lsa->type;
    neighbor->db_summary[neighbor->db_summary_count].raw_type = raw_type;
    neighbor->db_summary[neighbor->db_summary_count].id = lsa->id;
    neighbor->db_summary[neighbor->db_summary_count].adv_router =
        lsa->adv_router;
    neighbor->db_summary_count++;
    return LIBOSPF_OK;
}

static libospf_err_t ensure_retrans_capacity(ospf_neighbor_t *neighbor)
{
    ospf_retrans_entry_t *grown;
    size_t new_capacity;

    if (neighbor->retrans_count < neighbor->retrans_capacity)
        return LIBOSPF_OK;

    if (neighbor->retrans_capacity == 0) {
        new_capacity = 4;
    } else {
        if (neighbor->retrans_capacity > SIZE_MAX / 2u)
            return LIBOSPF_ERR_NOMEM;
        new_capacity = neighbor->retrans_capacity * 2u;
    }
    if (new_capacity > SIZE_MAX / sizeof(*neighbor->retransmissions))
        return LIBOSPF_ERR_NOMEM;

    grown = libospf_realloc(
        neighbor->retransmissions,
        new_capacity * sizeof(*neighbor->retransmissions));
    if (grown == NULL)
        return LIBOSPF_ERR_NOMEM;

    neighbor->retransmissions = grown;
    neighbor->retrans_capacity = new_capacity;
    return LIBOSPF_OK;
}

static void remove_request_at(ospf_neighbor_t *neighbor, size_t index)
{
    if (index + 1u < neighbor->request_count) {
        memmove(&neighbor->requests[index], &neighbor->requests[index + 1u],
                (neighbor->request_count - index - 1u) *
                    sizeof(*neighbor->requests));
    }
    neighbor->request_count--;
    if (neighbor->request_count == 0) {
        clear_request_list(neighbor);
    } else {
        neighbor->request_pending = 1;
        neighbor->request_raw_type = neighbor->requests[0].raw_type;
        neighbor->request_id = neighbor->requests[0].id;
        neighbor->request_adv_router = neighbor->requests[0].adv_router;
    }
}

static void remove_retrans_at(ospf_neighbor_t *neighbor, size_t index)
{
    if (index + 1u < neighbor->retrans_count) {
        memmove(&neighbor->retransmissions[index],
                &neighbor->retransmissions[index + 1u],
                (neighbor->retrans_count - index - 1u) *
                    sizeof(*neighbor->retransmissions));
    }
    neighbor->retrans_count--;
}

static int retrans_instance_matches(const ospf_retrans_entry_t *entry,
                                    const libospf_lsa_t *header)
{
    uint16_t age_diff;

    if (entry->sequence != header->sequence ||
        entry->checksum != header->checksum)
        return 0;

    if ((entry->age == 3600u) != (header->age == 3600u))
        return 0;

    age_diff = entry->age > header->age ? (uint16_t)(entry->age - header->age)
                                        : (uint16_t)(header->age - entry->age);
    return age_diff <= 900u;
}

static uint64_t saturating_add_u64(uint64_t a, uint64_t b)
{
    if (UINT64_MAX - a < b)
        return UINT64_MAX;

    return a + b;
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

libospf_err_t ospf_neighbor_on_hello(ospf_engine_impl_t *impl,
                                     const ospf_interface_t *iface,
                                     const libospf_rx_meta_t *meta,
                                     const libospf_packet_t *pkt)
{
    ospf_neighbor_t *neighbor;
    libospf_err_t rc;

    if (!virtual_link_neighbor_allowed(impl, iface->id,
                                       pkt->header.router_id))
        return LIBOSPF_ERR_NOT_FOUND;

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
    if (meta != NULL && meta->src.family == LIBOSPF_ADDR_FAMILY_IPV4)
        neighbor->ipv4_addr = ((uint32_t)meta->src.bytes.ipv4[0] << 24) |
                              ((uint32_t)meta->src.bytes.ipv4[1] << 16) |
                              ((uint32_t)meta->src.bytes.ipv4[2] << 8) |
                              (uint32_t)meta->src.bytes.ipv4[3];
    neighbor->priority = pkt->body.hello.priority;
    neighbor->interface_id = pkt->body.hello.interface_id;
    neighbor->designated_router = pkt->body.hello.designated_router;
    neighbor->backup_designated_router =
        pkt->body.hello.backup_designated_router;

    if (neighbor->state == LIBOSPF_NEIGHBOR_DOWN) {
        rc = transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_INIT);
        if (rc != LIBOSPF_OK)
            return rc;
    }

    if (ospf_hello_contains_router(pkt, impl->config.router_id)) {
        if (neighbor->state == LIBOSPF_NEIGHBOR_INIT)
            return transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_TWO_WAY);
    } else if (neighbor->state >= LIBOSPF_NEIGHBOR_TWO_WAY) {
        return transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_INIT);
    }

    return LIBOSPF_OK;
}

int ospf_neighbor_should_be_adjacent(const ospf_engine_impl_t *impl,
                                     const ospf_interface_t *iface,
                                     const ospf_neighbor_t *neighbor)
{
    if (iface->config.type == LIBOSPF_IF_POINT_TO_POINT ||
        iface->config.type == LIBOSPF_IF_VIRTUAL_LINK)
        return 1;

    if (iface->config.type == LIBOSPF_IF_BROADCAST ||
        iface->config.type == LIBOSPF_IF_NBMA) {
        if (iface->state == LIBOSPF_INTERFACE_DR ||
            iface->state == LIBOSPF_INTERFACE_BACKUP)
            return 1;
        if (neighbor->priority == 0 ||
            neighbor->state < LIBOSPF_NEIGHBOR_TWO_WAY)
            return 0;
        if (neighbor->router_id == iface->designated_router &&
            (neighbor_declares_self_dr(neighbor) ||
             neighbor_declares_self_bdr(neighbor)))
            return 1;
        if (neighbor->router_id == iface->backup_designated_router &&
            neighbor_declares_self_bdr(neighbor))
            return 1;
    }

    (void)impl;
    return 0;
}

libospf_err_t ospf_neighbor_maybe_start_adjacency(ospf_engine_impl_t *impl,
                                                  const ospf_interface_t *iface,
                                                  uint32_t router_id,
                                                  uint32_t dd_sequence,
                                                  int *started)
{
    ospf_neighbor_t *neighbor;

    if (impl == NULL || iface == NULL || started == NULL)
        return LIBOSPF_ERR_INVALID;

    *started = 0;
    if (!virtual_link_neighbor_allowed(impl, iface->id, router_id))
        return LIBOSPF_OK;

    neighbor = find_neighbor(impl, iface->id, router_id);
    if (neighbor == NULL)
        return LIBOSPF_ERR_NOT_FOUND;

    if (neighbor->state != LIBOSPF_NEIGHBOR_TWO_WAY)
        return LIBOSPF_OK;

    if (!ospf_neighbor_should_be_adjacent(impl, iface, neighbor))
        return LIBOSPF_OK;

    clear_request_list(neighbor);
    clear_db_summary_list(neighbor);
    neighbor->dd_master = 1;
    neighbor->dd_options = 0x02u;
    neighbor->dd_flags = 0x07u;
    neighbor->dd_sequence = dd_sequence;
    *started = 1;
    return transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_EXSTART);
}

libospf_err_t ospf_neighbor_recalculate_adjacency(
    ospf_engine_impl_t *impl, const ospf_interface_t *iface,
    ospf_neighbor_t *neighbor, uint32_t dd_sequence, int *started)
{
    if (impl == NULL || iface == NULL || neighbor == NULL || started == NULL)
        return LIBOSPF_ERR_INVALID;

    *started = 0;
    if (!virtual_link_neighbor_allowed(impl, iface->id, neighbor->router_id))
        return LIBOSPF_OK;

    if (neighbor->state == LIBOSPF_NEIGHBOR_TWO_WAY &&
        ospf_neighbor_should_be_adjacent(impl, iface, neighbor)) {
        int old_request_pending = neighbor->request_pending;
        uint32_t old_request_raw_type = neighbor->request_raw_type;
        uint32_t old_request_id = neighbor->request_id;
        uint32_t old_request_adv_router = neighbor->request_adv_router;
        size_t old_request_count = neighbor->request_count;
        int old_dd_master = neighbor->dd_master;
        uint32_t old_dd_options = neighbor->dd_options;
        uint8_t old_dd_flags = neighbor->dd_flags;
        uint32_t old_dd_sequence = neighbor->dd_sequence;
        libospf_err_t rc;

        clear_request_list(neighbor);
        clear_db_summary_list(neighbor);
        neighbor->dd_master = 1;
        neighbor->dd_options = 0x02u;
        neighbor->dd_flags = 0x07u;
        neighbor->dd_sequence = dd_sequence;
        rc = transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_EXSTART);
        if (rc != LIBOSPF_OK) {
            neighbor->request_pending = old_request_pending;
            neighbor->request_raw_type = old_request_raw_type;
            neighbor->request_id = old_request_id;
            neighbor->request_adv_router = old_request_adv_router;
            neighbor->request_count = old_request_count;
            neighbor->dd_master = old_dd_master;
            neighbor->dd_options = old_dd_options;
            neighbor->dd_flags = old_dd_flags;
            neighbor->dd_sequence = old_dd_sequence;
            return rc;
        }
        *started = 1;
        return LIBOSPF_OK;
    }

    if (neighbor->state >= LIBOSPF_NEIGHBOR_EXSTART &&
        !ospf_neighbor_should_be_adjacent(impl, iface, neighbor)) {
        int old_request_pending = neighbor->request_pending;
        uint32_t old_request_raw_type = neighbor->request_raw_type;
        uint32_t old_request_id = neighbor->request_id;
        uint32_t old_request_adv_router = neighbor->request_adv_router;
        size_t old_request_count = neighbor->request_count;
        size_t old_retrans_count = neighbor->retrans_count;
        int old_dd_master = neighbor->dd_master;
        uint32_t old_dd_options = neighbor->dd_options;
        uint8_t old_dd_flags = neighbor->dd_flags;
        uint32_t old_dd_sequence = neighbor->dd_sequence;
        libospf_err_t rc;

        clear_request_list(neighbor);
        neighbor->retrans_count = 0;
        clear_db_summary_list(neighbor);
        neighbor->dd_master = 0;
        neighbor->dd_options = 0;
        neighbor->dd_flags = 0;
        neighbor->dd_sequence = 0;
        rc = transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_TWO_WAY);
        if (rc != LIBOSPF_OK) {
            neighbor->request_pending = old_request_pending;
            neighbor->request_raw_type = old_request_raw_type;
            neighbor->request_id = old_request_id;
            neighbor->request_adv_router = old_request_adv_router;
            neighbor->request_count = old_request_count;
            neighbor->retrans_count = old_retrans_count;
            neighbor->dd_master = old_dd_master;
            neighbor->dd_options = old_dd_options;
            neighbor->dd_flags = old_dd_flags;
            neighbor->dd_sequence = old_dd_sequence;
            return rc;
        }
        return LIBOSPF_OK;
    }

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

libospf_err_t ospf_neighbor_restart_exchange(ospf_engine_impl_t *impl,
                                             libospf_if_id_t if_id,
                                             uint32_t router_id)
{
    ospf_neighbor_t *neighbor;

    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

    neighbor = find_neighbor(impl, if_id, router_id);
    if (neighbor == NULL)
        return LIBOSPF_ERR_NOT_FOUND;

    if (neighbor->state < LIBOSPF_NEIGHBOR_EXSTART)
        return LIBOSPF_OK;

    clear_request_list(neighbor);
    clear_db_summary_list(neighbor);
    return transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_EXSTART);
}

static libospf_err_t neighbor_seq_mismatch(ospf_engine_impl_t *impl,
                                           ospf_neighbor_t *neighbor)
{
    clear_request_list(neighbor);
    clear_db_summary_list(neighbor);
    neighbor->retrans_count = 0;
    neighbor->request_pending = 0;
    neighbor->dd_master = 0;
    neighbor->dd_options = 0;
    neighbor->dd_flags = 0;
    neighbor->dd_sequence = 0;
    return transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_EXSTART);
}

libospf_err_t ospf_neighbor_on_db_desc(ospf_engine_impl_t *impl,
                                       libospf_if_id_t if_id,
                                       uint32_t router_id,
                                       uint32_t local_router_id,
                                       uint32_t options, uint8_t flags,
                                       uint32_t sequence, int *was_exstart,
                                       int *accepted_new)
{
    ospf_neighbor_t *neighbor;
    libospf_err_t rc;

    if (impl == NULL || was_exstart == NULL || accepted_new == NULL)
        return LIBOSPF_ERR_INVALID;
    *was_exstart = 0;
    *accepted_new = 0;

    if (!virtual_link_neighbor_allowed(impl, if_id, router_id))
        return LIBOSPF_ERR_NOT_FOUND;

    neighbor = find_neighbor(impl, if_id, router_id);
    if (neighbor == NULL)
        return LIBOSPF_ERR_NOT_FOUND;

    if (neighbor->state == LIBOSPF_NEIGHBOR_EXCHANGE) {
        if (neighbor->dd_master != 0) {
            if ((flags & 0x05u) != 0)
                return LIBOSPF_ERR_INVALID;
            if (sequence == neighbor->dd_sequence) {
                neighbor->dd_options = options;
                neighbor->dd_flags = flags;
                *accepted_new = 1;
                return LIBOSPF_OK;
            }
            if (sequence + 1u == neighbor->dd_sequence) {
                neighbor->dd_options = options;
                return LIBOSPF_OK;
            }
            (void)neighbor_seq_mismatch(impl, neighbor);
            return LIBOSPF_ERR_INVALID;
        }

        if (sequence == neighbor->dd_sequence) {
            if (flags != neighbor->dd_flags) {
                (void)neighbor_seq_mismatch(impl, neighbor);
                return LIBOSPF_ERR_INVALID;
            }
            neighbor->dd_options = options;
            return LIBOSPF_OK;
        }
        if ((flags & 0x05u) != 0) {
            (void)neighbor_seq_mismatch(impl, neighbor);
            return LIBOSPF_ERR_INVALID;
        }
        if (neighbor->dd_master == 0 &&
            sequence != neighbor->dd_sequence + 1u) {
            (void)neighbor_seq_mismatch(impl, neighbor);
            return LIBOSPF_ERR_INVALID;
        }

        neighbor->dd_options = options;
        neighbor->dd_sequence = sequence;
        neighbor->dd_flags = flags;
        *accepted_new = 1;
        return LIBOSPF_OK;
    }

    if (neighbor->state != LIBOSPF_NEIGHBOR_EXSTART)
        return LIBOSPF_ERR_INVALID;
    *was_exstart = 1;
    *accepted_new = 1;

    if (router_id > local_router_id) {
        if ((flags & 0x05u) != 0x05u)
            return LIBOSPF_ERR_INVALID;

        neighbor->dd_master = 0;
        neighbor->dd_options = options;
        neighbor->dd_sequence = sequence;
        neighbor->dd_flags = flags;
    } else {
        if ((flags & 0x05u) != 0)
            return LIBOSPF_ERR_INVALID;

        neighbor->dd_master = 1;
        neighbor->dd_options = options;
        if (neighbor->dd_sequence != 0 && sequence != neighbor->dd_sequence)
            return LIBOSPF_ERR_INVALID;
        if (neighbor->dd_sequence == 0)
            neighbor->dd_sequence = sequence;
        neighbor->dd_flags = flags;
    }

    if ((flags & 0x04u) != 0 && router_id <= local_router_id)
        return LIBOSPF_ERR_INVALID;

    rc = transition_neighbor(impl, neighbor, LIBOSPF_NEIGHBOR_EXCHANGE);
    if (rc != LIBOSPF_OK)
        return rc;

    return LIBOSPF_OK;
}

libospf_err_t ospf_neighbor_on_exchange_done(ospf_engine_impl_t *impl,
                                             libospf_if_id_t if_id,
                                             uint32_t router_id,
                                             int has_requests)
{
    ospf_neighbor_t *neighbor;

    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

    neighbor = find_neighbor(impl, if_id, router_id);
    if (neighbor == NULL)
        return LIBOSPF_ERR_NOT_FOUND;
    if (neighbor->state != LIBOSPF_NEIGHBOR_EXCHANGE)
        return LIBOSPF_ERR_INVALID;

    return transition_neighbor(impl, neighbor,
                               (has_requests || neighbor->request_count != 0)
                                   ? LIBOSPF_NEIGHBOR_LOADING
                                   : LIBOSPF_NEIGHBOR_FULL);
}

libospf_err_t ospf_neighbor_record_request(ospf_engine_impl_t *impl,
                                           libospf_if_id_t if_id,
                                           uint32_t router_id,
                                           uint32_t raw_type,
                                           uint32_t id,
                                           uint32_t adv_router,
                                           int *added)
{
    ospf_neighbor_t *neighbor;

    if (impl == NULL || added == NULL)
        return LIBOSPF_ERR_INVALID;
    *added = 0;

    neighbor = find_neighbor(impl, if_id, router_id);
    if (neighbor == NULL)
        return LIBOSPF_ERR_NOT_FOUND;

    for (size_t i = 0; i < neighbor->request_count; i++) {
        if (request_key_matches(&neighbor->requests[i], raw_type, id,
                                adv_router))
            return LIBOSPF_OK;
    }

    if (ensure_request_capacity(neighbor) != LIBOSPF_OK)
        return LIBOSPF_ERR_NOMEM;

    neighbor->requests[neighbor->request_count].raw_type = raw_type;
    neighbor->requests[neighbor->request_count].id = id;
    neighbor->requests[neighbor->request_count].adv_router = adv_router;
    neighbor->request_count++;
    neighbor->request_pending = 1;
    neighbor->request_raw_type = raw_type;
    neighbor->request_id = id;
    neighbor->request_adv_router = adv_router;
    *added = 1;
    return LIBOSPF_OK;
}

libospf_err_t ospf_neighbor_on_lsa_received(ospf_engine_impl_t *impl,
                                            libospf_if_id_t if_id,
                                            uint32_t router_id,
                                            const libospf_lsa_t *lsa)
{
    ospf_neighbor_t *neighbor;
    uint32_t raw_type;

    if (impl == NULL || lsa == NULL)
        return LIBOSPF_ERR_INVALID;

    neighbor = find_neighbor(impl, if_id, router_id);
    if (neighbor == NULL)
        return LIBOSPF_ERR_NOT_FOUND;
    if (!neighbor->request_pending)
        return LIBOSPF_OK;

    raw_type = lsa->raw_type != 0 ? lsa->raw_type : (uint32_t)lsa->type;
    for (size_t i = 0; i < neighbor->request_count; i++) {
        if (!request_key_matches(&neighbor->requests[i], raw_type, lsa->id,
                                 lsa->adv_router))
            continue;

        remove_request_at(neighbor, i);
        if (neighbor->request_count == 0 &&
            neighbor->state == LIBOSPF_NEIGHBOR_LOADING)
            return transition_neighbor(impl, neighbor,
                                       LIBOSPF_NEIGHBOR_FULL);

        return LIBOSPF_OK;
    }

    return LIBOSPF_OK;
}

libospf_err_t ospf_neighbor_record_retransmission(ospf_engine_impl_t *impl,
                                                  libospf_if_id_t if_id,
                                                  uint32_t router_id,
                                                  const libospf_lsa_t *lsa,
                                                  const libospf_addr_t *dst,
                                                  uint64_t next_rxmt_ms)
{
    ospf_neighbor_t *neighbor;
    uint32_t raw_type;

    if (impl == NULL || lsa == NULL || dst == NULL)
        return LIBOSPF_ERR_INVALID;

    neighbor = find_neighbor(impl, if_id, router_id);
    if (neighbor == NULL)
        return LIBOSPF_ERR_NOT_FOUND;

    raw_type = lsa->raw_type != 0 ? lsa->raw_type : (uint32_t)lsa->type;
    for (size_t i = 0; i < neighbor->retrans_count; i++) {
        if (!request_key_matches(&neighbor->retransmissions[i].key, raw_type,
                                 lsa->id, lsa->adv_router))
            continue;

        neighbor->retransmissions[i].age = lsa->age;
        neighbor->retransmissions[i].sequence = lsa->sequence;
        neighbor->retransmissions[i].checksum = lsa->checksum;
        neighbor->retransmissions[i].dst = *dst;
        neighbor->retransmissions[i].next_rxmt_ms = next_rxmt_ms;
        return LIBOSPF_OK;
    }

    if (ensure_retrans_capacity(neighbor) != LIBOSPF_OK)
        return LIBOSPF_ERR_NOMEM;

    neighbor->retransmissions[neighbor->retrans_count].key.raw_type = raw_type;
    neighbor->retransmissions[neighbor->retrans_count].key.id = lsa->id;
    neighbor->retransmissions[neighbor->retrans_count].key.adv_router =
        lsa->adv_router;
    neighbor->retransmissions[neighbor->retrans_count].age = lsa->age;
    neighbor->retransmissions[neighbor->retrans_count].sequence =
        lsa->sequence;
    neighbor->retransmissions[neighbor->retrans_count].checksum =
        lsa->checksum;
    neighbor->retransmissions[neighbor->retrans_count].dst = *dst;
    neighbor->retransmissions[neighbor->retrans_count].next_rxmt_ms =
        next_rxmt_ms;
    neighbor->retrans_count++;
    return LIBOSPF_OK;
}

int ospf_neighbor_has_retransmission(const ospf_engine_impl_t *impl,
                                     libospf_if_id_t if_id,
                                     uint32_t router_id,
                                     const libospf_lsa_t *header)
{
    const ospf_neighbor_t *neighbor;
    uint32_t raw_type;

    if (impl == NULL || header == NULL)
        return 0;

    neighbor = NULL;
    for (size_t i = 0; i < impl->neighbor_count; i++) {
        if (impl->neighbors[i].if_id == if_id &&
            impl->neighbors[i].router_id == router_id) {
            neighbor = &impl->neighbors[i];
            break;
        }
    }
    if (neighbor == NULL || neighbor->retrans_count == 0)
        return 0;

    raw_type = header->raw_type != 0 ? header->raw_type : (uint32_t)header->type;
    for (size_t i = 0; i < neighbor->retrans_count; i++) {
        if (!request_key_matches(&neighbor->retransmissions[i].key, raw_type,
                                 header->id, header->adv_router))
            continue;
        if (retrans_instance_matches(&neighbor->retransmissions[i], header))
            return 1;
    }

    return 0;
}

libospf_err_t ospf_neighbor_on_lsa_ack(ospf_engine_impl_t *impl,
                                       libospf_if_id_t if_id,
                                       uint32_t router_id,
                                       const libospf_lsa_t *header)
{
    ospf_neighbor_t *neighbor;
    uint32_t raw_type;

    if (impl == NULL || header == NULL)
        return LIBOSPF_ERR_INVALID;

    neighbor = find_neighbor(impl, if_id, router_id);
    if (neighbor == NULL)
        return LIBOSPF_ERR_NOT_FOUND;
    if (neighbor->retrans_count == 0)
        return LIBOSPF_OK;

    raw_type = header->raw_type != 0 ? header->raw_type : (uint32_t)header->type;
    for (size_t i = 0; i < neighbor->retrans_count; i++) {
        if (!request_key_matches(&neighbor->retransmissions[i].key, raw_type,
                                 header->id, header->adv_router))
            continue;
        if (!retrans_instance_matches(&neighbor->retransmissions[i], header))
            continue;

        remove_retrans_at(neighbor, i);
        return LIBOSPF_OK;
    }

    return LIBOSPF_OK;
}

libospf_err_t ospf_neighbor_remove_for_interface(ospf_engine_impl_t *impl,
                                                 libospf_if_id_t if_id)
{
    pending_neighbor_event_t *events = NULL;
    size_t event_count = 0;
    size_t event_idx = 0;
    size_t i = 0;
    libospf_err_t rc;

    if (impl == NULL)
        return LIBOSPF_ERR_INVALID;

    rc = prepare_neighbor_remove_events(impl, if_id, &events, &event_count);
    if (rc != LIBOSPF_OK)
        return rc;

    while (i < impl->neighbor_count) {
        if (impl->neighbors[i].if_id == if_id) {
            if (impl->neighbors[i].state != LIBOSPF_NEIGHBOR_DOWN) {
                ospf_queue_commit_reserved_push(impl->events,
                                                &events[event_idx].node);
                impl->neighbors[i].state = LIBOSPF_NEIGHBOR_DOWN;
                event_idx++;
            }
            libospf_free(impl->neighbors[i].requests);
            libospf_free(impl->neighbors[i].db_summary);
            libospf_free(impl->neighbors[i].retransmissions);
            if (i + 1u < impl->neighbor_count) {
                memmove(&impl->neighbors[i], &impl->neighbors[i + 1u],
                        (impl->neighbor_count - i - 1u) *
                            sizeof(*impl->neighbors));
            }
            impl->neighbor_count--;
            continue;
        }
        i++;
    }

    libospf_free(events);
    (void)event_count;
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

unsigned int ospf_neighbor_test_static_branch_coverage(void)
/* GCOVR_EXCL_START */
{
    unsigned int hits = 0u;
    ospf_engine_impl_t impl;
    ospf_neighbor_t neighbors[2];
    ospf_neighbor_t neighbor;
    ospf_lsa_key_t key;
    ospf_retrans_entry_t retrans;
    libospf_lsa_t lsa;
    libospf_packet_t pkt;
    uint32_t hello_neighbors[2] = {0x01010101u, 0x02020202u};

    memset(&impl, 0, sizeof(impl));
    memset(neighbors, 0, sizeof(neighbors));
    memset(&neighbor, 0, sizeof(neighbor));
    memset(&key, 0, sizeof(key));
    memset(&retrans, 0, sizeof(retrans));
    memset(&pkt, 0, sizeof(pkt));
    libospf_lsa_init(&lsa);

    hits += !ospf_hello_contains_router(NULL, 1u) ? 1u : 0u;
    pkt.type = LIBOSPF_PACKET_DB_DESC;
    hits += !ospf_hello_contains_router(&pkt, 1u) ? 1u : 0u;
    pkt.type = LIBOSPF_PACKET_HELLO;
    pkt.body.hello.neighbors = hello_neighbors;
    pkt.body.hello.neighbor_count = 2u;
    hits += ospf_hello_contains_router(&pkt, 0x02020202u) ? 1u : 0u;
    hits += !ospf_hello_contains_router(&pkt, 0x03030303u) ? 1u : 0u;

    impl.neighbors = neighbors;
    impl.neighbor_count = 2u;
    neighbors[0].if_id = 1u;
    neighbors[0].router_id = 10u;
    neighbors[1].if_id = 2u;
    neighbors[1].router_id = 20u;
    hits += find_neighbor(&impl, 2u, 20u) == &neighbors[1] ? 1u : 0u;
    hits += find_neighbor(&impl, 3u, 30u) == NULL ? 1u : 0u;
    hits += virtual_link_neighbor_allowed(&impl, 0u, 10u) ? 1u : 0u;

    impl.neighbors = NULL;
    impl.neighbor_count = 0u;
    impl.neighbor_capacity = 0u;
    hits += ensure_neighbor_capacity(&impl) == LIBOSPF_OK &&
                    impl.neighbor_capacity == 4u
                ? 1u
                : 0u;
    impl.neighbor_count = impl.neighbor_capacity;
    hits += ensure_neighbor_capacity(&impl) == LIBOSPF_OK &&
                    impl.neighbor_capacity == 8u
                ? 1u
                : 0u;
    libospf_free(impl.neighbors);

    abort_pending_neighbor_events(NULL, 1u);
    clear_request_list(NULL);
    clear_db_summary_list(NULL);
    neighbor.request_pending = 1;
    neighbor.request_raw_type = 1u;
    neighbor.request_id = 2u;
    neighbor.request_adv_router = 3u;
    clear_request_list(&neighbor);
    hits += !neighbor.request_pending && neighbor.request_raw_type == 0u ? 1u : 0u;
    neighbor.db_summary_count = 2u;
    neighbor.db_summary_index = 1u;
    clear_db_summary_list(&neighbor);
    hits += neighbor.db_summary_count == 0u && neighbor.db_summary_index == 0u ? 1u : 0u;

    key.raw_type = 1u;
    key.id = 2u;
    key.adv_router = 3u;
    hits += request_key_matches(&key, 1u, 2u, 3u) ? 1u : 0u;
    hits += !request_key_matches(&key, 1u, 2u, 4u) ? 1u : 0u;

    hits += ensure_request_capacity(&neighbor) == LIBOSPF_OK &&
                    neighbor.request_capacity == 4u
                ? 1u
                : 0u;
    neighbor.request_count = neighbor.request_capacity;
    hits += ensure_request_capacity(&neighbor) == LIBOSPF_OK &&
                    neighbor.request_capacity == 8u
                ? 1u
                : 0u;
    hits += ensure_db_summary_capacity(&neighbor) == LIBOSPF_OK &&
                    neighbor.db_summary_capacity == 16u
                ? 1u
                : 0u;
    neighbor.db_summary_count = neighbor.db_summary_capacity;
    hits += ensure_db_summary_capacity(&neighbor) == LIBOSPF_OK &&
                    neighbor.db_summary_capacity == 32u
                ? 1u
                : 0u;
    hits += ensure_retrans_capacity(&neighbor) == LIBOSPF_OK &&
                    neighbor.retrans_capacity == 4u
                ? 1u
                : 0u;
    neighbor.retrans_count = neighbor.retrans_capacity;
    hits += ensure_retrans_capacity(&neighbor) == LIBOSPF_OK &&
                    neighbor.retrans_capacity == 8u
                ? 1u
                : 0u;

    neighbor.request_count = 3u;
    neighbor.requests[0] = (ospf_lsa_key_t){1u, 1u, 1u};
    neighbor.requests[1] = (ospf_lsa_key_t){2u, 2u, 2u};
    neighbor.requests[2] = (ospf_lsa_key_t){3u, 3u, 3u};
    remove_request_at(&neighbor, 1u);
    hits += neighbor.request_count == 2u && neighbor.request_pending &&
                    neighbor.request_raw_type == 1u
                ? 1u
                : 0u;
    remove_request_at(&neighbor, 0u);
    remove_request_at(&neighbor, 0u);
    hits += neighbor.request_count == 0u && !neighbor.request_pending ? 1u : 0u;

    neighbor.retrans_count = 3u;
    neighbor.retransmissions[0].key.raw_type = 1u;
    neighbor.retransmissions[1].key.raw_type = 2u;
    neighbor.retransmissions[2].key.raw_type = 3u;
    remove_retrans_at(&neighbor, 1u);
    hits += neighbor.retrans_count == 2u &&
                    neighbor.retransmissions[1].key.raw_type == 3u
                ? 1u
                : 0u;

    retrans.sequence = 10u;
    retrans.checksum = 20u;
    retrans.age = 100u;
    lsa.sequence = 10u;
    lsa.checksum = 20u;
    lsa.age = 999u;
    hits += retrans_instance_matches(&retrans, &lsa) ? 1u : 0u;
    lsa.age = 1001u;
    hits += !retrans_instance_matches(&retrans, &lsa) ? 1u : 0u;
    lsa.age = 3600u;
    hits += !retrans_instance_matches(&retrans, &lsa) ? 1u : 0u;
    retrans.age = 3600u;
    hits += retrans_instance_matches(&retrans, &lsa) ? 1u : 0u;
    lsa.sequence = 11u;
    hits += !retrans_instance_matches(&retrans, &lsa) ? 1u : 0u;

    hits += saturating_add_u64(1u, 2u) == 3u ? 1u : 0u;
    hits += saturating_add_u64(UINT64_MAX - 1u, 2u) == UINT64_MAX ? 1u : 0u;
    neighbor.router_id = 1u;
    neighbor.ipv4_addr = 2u;
    neighbor.designated_router = 1u;
    neighbor.backup_designated_router = 2u;
    hits += neighbor_declares_self_dr(&neighbor) ? 1u : 0u;
    hits += neighbor_declares_self_bdr(&neighbor) ? 1u : 0u;
    neighbor.designated_router = 3u;
    neighbor.backup_designated_router = 3u;
    hits += !neighbor_declares_self_dr(&neighbor) ? 1u : 0u;
    hits += !neighbor_declares_self_bdr(&neighbor) ? 1u : 0u;
    hits += !interface_exists(&impl, 1u) ? 1u : 0u;

    libospf_free(neighbor.requests);
    libospf_free(neighbor.db_summary);
    libospf_free(neighbor.retransmissions);
    return hits;
}
/* GCOVR_EXCL_STOP */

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
    if (!virtual_link_neighbor_allowed(impl, if_id, router_id)) {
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
        neighbor->dead_deadline_ms = UINT64_MAX;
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
    if (target != LIBOSPF_NEIGHBOR_DOWN &&
        neighbor->dead_deadline_ms == 0)
        neighbor->dead_deadline_ms = UINT64_MAX;

    ospf_lock_unlock(&impl->lock);
    return LIBOSPF_OK;
}

#endif
