#include "internal.h"

static int checksum_offset_valid(size_t len, size_t checksum_offset)
{
    return checksum_offset < len && len - checksum_offset >= 2;
}

uint16_t ospf_inet_checksum(const uint8_t *buf, size_t len,
                            size_t checksum_offset)
{
    uint32_t sum;
    size_t i;

    if (buf == NULL || !checksum_offset_valid(len, checksum_offset))
        return 0;

    sum = 0;
    for (i = 0; i < len; i += 2) {
        uint16_t word;
        uint8_t high;
        uint8_t low;

        high = (i == checksum_offset || i == checksum_offset + 1) ? 0 : buf[i];
        low = 0;
        if (i + 1 < len) {
            low = (i + 1 == checksum_offset || i + 1 == checksum_offset + 1)
                      ? 0
                      : buf[i + 1];
        }

        word = (uint16_t)(((uint16_t)high << 8) | low);
        sum += word;
        while ((sum >> 16) != 0)
            sum = (sum & 0xffffU) + (sum >> 16);
    }

    return (uint16_t)(~sum & 0xffffU);
}

int ospf_checksum_valid(const uint8_t *buf, size_t len, size_t checksum_offset)
{
    if (buf == NULL || !checksum_offset_valid(len, checksum_offset))
        return 0;

    return ospf_get_u16(buf + checksum_offset) ==
           ospf_inet_checksum(buf, len, checksum_offset);
}

uint16_t ospf_fletcher16(const uint8_t *buf, size_t len,
                         size_t checksum_offset)
{
    uint16_t c0;
    uint16_t c1;
    size_t i;

    if (buf == NULL || !checksum_offset_valid(len, checksum_offset))
        return 0;

    c0 = 0;
    c1 = 0;
    for (i = 2; i < len; i++) {
        uint8_t value;

        value = (i == checksum_offset || i == checksum_offset + 1) ? 0 : buf[i];
        c0 = (uint16_t)((c0 + value) % 255U);
        c1 = (uint16_t)((c1 + c0) % 255U);
    }

    return (uint16_t)((c1 << 8) | c0);
}
