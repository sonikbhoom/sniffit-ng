#include "protocol_decode_internal.h"

#include <stdio.h>

bool sn_decode_geneve(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    if (output == NULL || output_capacity == 0U) return false;
    output[0] = '\0';
    if (bytes == NULL || length < 8U) return false;
    uint8_t version = bytes[0] >> 6;
    uint8_t option_length = bytes[0] & 0x3fU;
    size_t header_length = 8U + (size_t)option_length * 4U;
    if (version != 0U || header_length > length) return false;
    uint32_t vni = ((uint32_t)bytes[5] << 16) |
                   ((uint32_t)bytes[6] << 8) | bytes[7];
    return sn_decode_result_fits(snprintf(output, output_capacity,
        "Geneve VNI=%u header=%zu options=%u payload=%zu",
        vni, header_length, option_length, length - header_length), output_capacity);
}
