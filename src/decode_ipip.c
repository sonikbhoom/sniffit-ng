#include "protocol_decode_internal.h"

#include <stdio.h>

bool sn_decode_ipip(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    if (output == NULL || output_capacity == 0U) return false;
    output[0] = '\0';
    if (bytes == NULL || length < 20U || (bytes[0] >> 4) != 4U || bytes[9] != 4U) return false;
    size_t inner_offset = (size_t)(bytes[0] & 0x0fU) * 4U;
    if (inner_offset < 20U || inner_offset > length) return false;
    return sn_decode_result_fits(snprintf(output, output_capacity,
        "IP-in-IP outer-header=%zu protocol=4 inner-offset=%zu payload=%zu",
        inner_offset, inner_offset, length - inner_offset), output_capacity);
}
