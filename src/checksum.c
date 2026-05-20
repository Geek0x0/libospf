#include "internal.h"

static int checksum_offset_valid(size_t len, size_t checksum_offset)
{
    return checksum_offset < len && len - checksum_offset >= 2;
}

static uint32_t checksum_fold64(uint64_t sum)
{
    while ((sum >> 16) != 0)
        sum = (sum & 0xffffu) + (sum >> 16);
    return (uint32_t)sum;
}

static uint64_t checksum_sum_be16(const uint8_t *buf, size_t start, size_t end)
{
    uint64_t sum = 0;
    size_t i;

    for (i = start; i + 1u < end; i += 2)
        sum += (uint16_t)(((uint16_t)buf[i] << 8) | buf[i + 1u]);
    if (i < end)
        sum += (uint16_t)((uint16_t)buf[i] << 8);
    return sum;
}

static uint16_t inet_checksum_slow(const uint8_t *buf, size_t len,
                                   size_t checksum_offset)
{
    uint64_t sum = 0;

    for (size_t i = 0; i < len; i += 2) {
        uint8_t high;
        uint8_t low;

        high = (i == checksum_offset || i == checksum_offset + 1u) ? 0 : buf[i];
        low = 0;
        if (i + 1u < len) {
            low = (i + 1u == checksum_offset ||
                   i + 1u == checksum_offset + 1u)
                      ? 0
                      : buf[i + 1u];
        }
        sum += (uint16_t)(((uint16_t)high << 8) | low);
    }
    return (uint16_t)(~checksum_fold64(sum) & 0xffffu);
}

uint16_t ospf_inet_checksum(const uint8_t *buf, size_t len,
                            size_t checksum_offset)
{
    uint64_t sum;

    if (buf == NULL || !checksum_offset_valid(len, checksum_offset))
        return 0;

    if ((checksum_offset & 1u) != 0u)
        return inet_checksum_slow(buf, len, checksum_offset);

    sum = checksum_sum_be16(buf, 0, checksum_offset) +
          checksum_sum_be16(buf, checksum_offset + 2u, len);
    return (uint16_t)(~checksum_fold64(sum) & 0xffffu);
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
    uint32_t c0;
    uint32_t c1;
    size_t i;

    if (buf == NULL || !checksum_offset_valid(len, checksum_offset))
        return 0;

    c0 = 0;
    c1 = 0;
    for (i = 2; i < len; i++) {
        uint8_t value;

        value = (i == checksum_offset || i == checksum_offset + 1) ? 0 : buf[i];
        c0 += value;
        c1 += c0;
        if (((i - 1u) % 360u) == 0u) {
            c0 %= 255u;
            c1 %= 255u;
        }
    }

    c0 %= 255u;
    c1 %= 255u;
    return (uint16_t)((c1 << 8) | c0);
}
