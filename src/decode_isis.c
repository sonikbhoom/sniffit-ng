#include "protocol_decode_internal.h"

#include <stdio.h>

bool sn_decode_isis(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    uint8_t fixed_length;
    uint8_t pdu_type;

    if (output == NULL || output_capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    if (bytes == NULL || length < 8U || bytes[0] != 0x83U ||
        bytes[2] != 1U || bytes[5] != 1U) {
        return false;
    }
    fixed_length = bytes[1];
    pdu_type = bytes[4] & 0x1fU;
    if (fixed_length < 8U || (size_t)fixed_length > length ||
        pdu_type < 15U || pdu_type > 24U) {
        return false;
    }

    return sn_decode_result_fits(snprintf(output, output_capacity,
        "IS-IS fixed-header=%u PDU-type=%u id-length=%u",
        fixed_length, pdu_type, bytes[3]), output_capacity);
}
