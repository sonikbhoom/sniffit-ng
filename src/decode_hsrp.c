#include "protocol_decode_internal.h"

#include <stdio.h>

bool sn_decode_hsrp(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    uint32_t virtual_ip;

    if (output == NULL || output_capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    if (bytes == NULL || length < 20U || bytes[0] != 0U ||
        bytes[1] > 2U || bytes[2] > 6U) {
        return false;
    }
    virtual_ip = ((uint32_t)bytes[16] << 24) | ((uint32_t)bytes[17] << 16) |
                 ((uint32_t)bytes[18] << 8) | bytes[19];

    return sn_decode_result_fits(snprintf(output, output_capacity,
        "HSRPv1 opcode=%u state=%u priority=%u group=%u virtual-ip=%u.%u.%u.%u",
        bytes[1], bytes[2], bytes[5], bytes[6],
        (unsigned)(virtual_ip >> 24), (unsigned)((virtual_ip >> 16) & 0xffU),
        (unsigned)((virtual_ip >> 8) & 0xffU), (unsigned)(virtual_ip & 0xffU)),
        output_capacity);
}
