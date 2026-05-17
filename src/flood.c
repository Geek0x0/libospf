#include "internal.h"

#include <string.h>

static void flood_decision_init(ospf_flood_decision_t *decision)
{
    memset(decision, 0, sizeof(*decision));
    decision->event_type = LIBOSPF_EVENT_LSA_IGNORED;
}

libospf_err_t
ospf_flood_decide_received_lsa(const libospf_lsa_t *existing,
                               const libospf_lsa_t *received,
                               ospf_flood_decision_t *decision)
{
    if (received == NULL || decision == NULL)
        return LIBOSPF_ERR_INVALID;

    flood_decision_init(decision);
    decision->ack_direct = 1;

    if (!ospf_lsa_newer_than_existing(received, existing))
        return LIBOSPF_OK;

    decision->install = 1;
    decision->flood_same_area = 1;
    decision->event_type = existing == NULL ? LIBOSPF_EVENT_LSA_INSTALLED
                                            : LIBOSPF_EVENT_LSA_REPLACED;
    return LIBOSPF_OK;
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
    decision->ack_direct = 1;
    return LIBOSPF_OK;
}
