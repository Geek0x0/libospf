#include "internal.h"

#include <string.h>

#define OSPF_MAX_SEQUENCE_NUMBER 0x7fffffffu
#define OSPF_MAX_AGE 3600u

static void flood_decision_init(ospf_flood_decision_t *decision)
{
    memset(decision, 0, sizeof(*decision));
    decision->ack_action = OSPF_LSA_ACK_NONE;
    decision->event_type = LIBOSPF_EVENT_LSA_IGNORED;
}

static void flood_decision_set_ack(ospf_flood_decision_t *decision,
                                   ospf_lsa_ack_action_t action)
{
    decision->ack_action = action;
    decision->ack_direct = action != OSPF_LSA_ACK_NONE;
}

libospf_err_t
ospf_flood_decide_received_lsa(const libospf_lsa_t *existing,
                               const libospf_lsa_t *received,
                               ospf_flood_decision_t *decision)
{
    libospf_lsa_freshness_t freshness;
    libospf_err_t rc;

    if (received == NULL || decision == NULL)
        return LIBOSPF_ERR_INVALID;

    flood_decision_init(decision);
    flood_decision_set_ack(decision, OSPF_LSA_ACK_DIRECT);

    if (existing != NULL) {
        rc = libospf_lsa_compare_freshness(received, existing, &freshness);
        if (rc != LIBOSPF_OK)
            return rc;
        if (freshness == LIBOSPF_LSA_SAME)
            flood_decision_set_ack(decision, OSPF_LSA_ACK_DELAYED);
        if (freshness != LIBOSPF_LSA_NEWER)
            return LIBOSPF_OK;
    }

    decision->install = 1;
    decision->flood_same_area = 1;
    decision->event_type = existing == NULL ? LIBOSPF_EVENT_LSA_INSTALLED
                                            : LIBOSPF_EVENT_LSA_REPLACED;
    return LIBOSPF_OK;
}

libospf_err_t ospf_flood_decide_received_lsa_with_arrival(
    const libospf_lsa_t *existing, const libospf_lsa_t *received,
    const ospf_lsa_arrival_t *arrival, ospf_flood_decision_t *decision)
{
    if (received == NULL || decision == NULL)
        return LIBOSPF_ERR_INVALID;

    if (arrival != NULL && arrival->valid &&
        arrival->now_ms >= arrival->last_arrival_ms &&
        arrival->now_ms - arrival->last_arrival_ms <
            arrival->min_ls_arrival_ms) {
        flood_decision_init(decision);
        flood_decision_set_ack(decision, OSPF_LSA_ACK_DIRECT);
        decision->event_type = LIBOSPF_EVENT_LSA_IGNORED;
        return LIBOSPF_OK;
    }

    return ospf_flood_decide_received_lsa(existing, received, decision);
}

libospf_err_t
ospf_flood_decide_retransmitted_lsa(const libospf_lsa_t *existing,
                                    const libospf_lsa_t *received,
                                    ospf_flood_decision_t *decision)
{
    libospf_lsa_freshness_t freshness;

    if (existing == NULL || received == NULL || decision == NULL)
        return LIBOSPF_ERR_INVALID;

    flood_decision_init(decision);
    if (libospf_lsa_compare_freshness(received, existing, &freshness) !=
        LIBOSPF_OK)
        return LIBOSPF_ERR_INVALID;
    if (freshness == LIBOSPF_LSA_SAME) {
        decision->implicit_ack = 1;
        decision->ack_action = OSPF_LSA_ACK_NONE;
        return LIBOSPF_OK;
    }

    return ospf_flood_decide_received_lsa(existing, received, decision);
}

libospf_err_t
ospf_flood_decide_self_originated(uint32_t local_router_id,
                                  const libospf_lsa_t *received,
                                  ospf_flood_decision_t *decision)
{
    if (received == NULL || decision == NULL)
        return LIBOSPF_ERR_INVALID;

    (void)local_router_id;
    flood_decision_init(decision);
    flood_decision_set_ack(decision, OSPF_LSA_ACK_DIRECT);
    if (received->age == OSPF_MAX_AGE)
        return LIBOSPF_OK;
    if (received->sequence == OSPF_MAX_SEQUENCE_NUMBER) {
        decision->flush_self = 1;
    } else {
        decision->fight_back = 1;
    }
    return LIBOSPF_OK;
}
