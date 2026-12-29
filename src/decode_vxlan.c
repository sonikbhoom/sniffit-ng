#include "protocol_decode_internal.h"

#include <stdio.h>

bool sn_decode_vxlan(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    if (output == NULL || output_capacity == 0U) return false;
    output[0] = '\0';
    if (bytes == NULL || length < 8U || (bytes[0] & 0xf8U) != 0x08U) return false;
    uint32_t vni = ((uint32_t)bytes[5] << 16) |
                   ((uint32_t)bytes[6] << 8) | bytes[7];
    return sn_decode_result_fits(snprintf(output, output_capacity,
        "VXLAN VNI=%u payload=%zu", vni, length - 8U), output_capacity);
}
