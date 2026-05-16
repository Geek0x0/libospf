#include <libospf/packet.h>

#include <stddef.h>

int ospf_hello_contains_router(const libospf_packet_t *pkt, uint32_t router_id)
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
