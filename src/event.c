#include <libospf/event.h>

#include <string.h>

void libospf_event_init(libospf_event_t *event)
{
    if (event == NULL)
        return;

    memset(event, 0, sizeof(*event));
}

void libospf_event_destroy(libospf_event_t *event)
{
    libospf_event_init(event);
}

const char *libospf_event_name(libospf_event_type_t type)
{
    switch (type) {
    case LIBOSPF_EVENT_INTERFACE_STATE:
        return "interface-state";
    case LIBOSPF_EVENT_NEIGHBOR_STATE:
        return "neighbor-state";
    case LIBOSPF_EVENT_PACKET_ACCEPTED:
        return "packet-accepted";
    case LIBOSPF_EVENT_PACKET_REJECTED:
        return "packet-rejected";
    case LIBOSPF_EVENT_AUTH_FAILURE:
        return "auth-failure";
    case LIBOSPF_EVENT_LSA_INSTALLED:
        return "lsa-installed";
    case LIBOSPF_EVENT_LSA_REPLACED:
        return "lsa-replaced";
    case LIBOSPF_EVENT_LSA_FLUSHED:
        return "lsa-flushed";
    case LIBOSPF_EVENT_LSDB_SYNC_COMPLETE:
        return "lsdb-sync-complete";
    case LIBOSPF_EVENT_OUTGOING_QUEUED:
        return "outgoing-queued";
    case LIBOSPF_EVENT_FEATURE_HOOK:
        return "feature-hook";
    case LIBOSPF_EVENT_LSA_IGNORED:
        return "lsa-ignored";
    default:
        return "unknown";
    }
}
