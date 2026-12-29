#include "protocol_decode_internal.h"

#include <stdio.h>

bool sn_decode_glbp(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    if (output == NULL || output_capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    if (bytes == NULL || length < 20U || bytes[0] != 1U ||
        bytes[1] > 2U) {
        return false;
    }

    return sn_decode_result_fits(snprintf(output, output_capacity,
        "GLBP version=%u type=%u group=%u priority=%u state=%u",
        bytes[0], bytes[1], bytes[2], bytes[4], bytes[5]), output_capacity);
}
