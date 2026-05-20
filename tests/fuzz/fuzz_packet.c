#include <libospf/packet.h>

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    libospf_packet_t pkt;
    size_t consumed = 0;

    libospf_packet_init(&pkt);
    (void)libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, data, size,
                               &consumed);
    libospf_packet_destroy(&pkt);

    libospf_packet_init(&pkt);
    (void)libospf_packet_parse(&pkt, LIBOSPF_VERSION_3, data, size,
                               &consumed);
    libospf_packet_destroy(&pkt);

    return 0;
}
