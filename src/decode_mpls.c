#include "protocol_decode_internal.h"

#include <stdio.h>

bool sn_decode_mpls(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    size_t cursor = 0U;
    size_t labels = 0U;
    uint32_t top_label = 0U;
    uint8_t top_exp = 0U;
    uint8_t top_ttl = 0U;
    bool bottom = false;

    if (output == NULL || output_capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    if (bytes == NULL || length < 4U) {
        return false;
    }

    while (cursor + 4U <= length && labels < 16U) {
        uint32_t entry = ((uint32_t)bytes[cursor] << 24) |
                         ((uint32_t)bytes[cursor + 1U] << 16) |
                         ((uint32_t)bytes[cursor + 2U] << 8) |
                         bytes[cursor + 3U];
        uint32_t label = entry >> 12;
        uint8_t exp = (uint8_t)((entry >> 9) & 0x7U);
        bool current_bottom = (entry & 0x100U) != 0U;
        uint8_t ttl = bytes[cursor + 3U];

        if (labels == 0U) {
            top_label = label;
            top_exp = exp;
            top_ttl = ttl;
        }
        ++labels;
        bottom = current_bottom;
        cursor += 4U;
        if (bottom) {
            break;
        }
    }

    if (!bottom || cursor > length) {
        return false;
    }

    return sn_decode_result_fits(snprintf(output, output_capacity,
        "MPLS labels=%zu top-label=%u exp=%u top-ttl=%u payload=%zu",
        labels, top_label, top_exp, top_ttl, length - cursor), output_capacity);
}
