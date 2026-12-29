#include "protocol_decode_internal.h"

#include <stdio.h>

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

bool sn_decode_bgp(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    static const char *const types[] = {"OPEN", "UPDATE", "NOTIFICATION", "KEEPALIVE", "ROUTE-REFRESH"};
    static const unsigned int minimum[] = {29U, 23U, 21U, 19U, 23U};

    if (bytes == NULL || length < 19U || output == NULL || output_capacity == 0U ||
        bytes[18] == 0U || bytes[18] > 5U) {
        return false;
    }
    for (size_t index = 0U; index < 16U; ++index) {
        if (bytes[index] != 0xffU) {
            return false;
        }
    }
    unsigned int declared = ((unsigned int)bytes[16] << 8) | bytes[17];
    size_t type = bytes[18] - 1U;

    if (declared < minimum[type] || declared > length || (type == 3U && declared != 19U)) {
        return false;
    }
    if (bytes[18] == 2U) {
        if (declared < 23U) {
            return false;
        }
        size_t cursor = 19U;
        uint16_t withdrawn_length = read_be16(bytes + cursor);
        cursor += 2U;
        if ((size_t)withdrawn_length > declared - cursor) {
            return false;
        }
        cursor += withdrawn_length;
        if (declared - cursor < 2U) {
            return false;
        }
        uint16_t attributes_length = read_be16(bytes + cursor);
        cursor += 2U;
        if ((size_t)attributes_length > declared - cursor) {
            return false;
        }
        cursor += attributes_length;
        size_t nlri_length = declared - cursor;
        size_t nlri_count = nlri_length / 5U;
        size_t withdrawn_count = withdrawn_length / 5U;
        return sn_decode_result_fits(snprintf(output, output_capacity,
                    "BGP UPDATE length=%u withdrawn=%zu attr=%u nlri=%zu",
                    declared, withdrawn_count, attributes_length, nlri_count), output_capacity);
    }
    return sn_decode_result_fits(snprintf(output, output_capacity,
                "BGP %s length=%u", types[type], declared), output_capacity);
}
