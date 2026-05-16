#include <libospf/libospf.h>

#include <stdio.h>
#include <string.h>

static const uint8_t hello[44] = {
    0x02, 0x01, 0x00, 0x2c, 0x01, 0x01, 0x01, 0x01,
    0x00, 0x00, 0x00, 0x00, 0xfa, 0x9c, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x00, 0x00, 0x0a, 0x02, 0x01,
    0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00
};

int main(void)
{
    libospf_packet_t pkt;
    uint8_t out[64];
    size_t consumed = 0;
    size_t written = 0;

    libospf_packet_init(&pkt);
    if (libospf_packet_parse(&pkt, LIBOSPF_VERSION_2, hello, sizeof(hello),
                             &consumed) != LIBOSPF_OK) {
        return 1;
    }
    if (libospf_packet_write(&pkt, out, sizeof(out), &written) !=
        LIBOSPF_OK) {
        libospf_packet_destroy(&pkt);
        return 1;
    }
    printf("roundtrip=%s consumed=%zu written=%zu\n",
           memcmp(hello, out, written) == 0 ? "match" : "different",
           consumed, written);
    libospf_packet_destroy(&pkt);
    return 0;
}
