#include "protocol_decode_internal.h"

#include <stdio.h>

static const char *rip_command_name(uint8_t command)
{
    switch (command) {
    case 1U: return "Request";
    case 2U: return "Response";
    case 3U: return "Trace-on";
    case 4U: return "Trace-off";
    case 5U: return "Reserved";
    case 6U: return "Reserved";
    default: return "Unknown";
    }
}

bool sn_decode_rip(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    size_t entry_count;

    if (output == NULL || output_capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    if (bytes == NULL || length < 4U || bytes[0] < 1U || bytes[0] > 6U ||
        (bytes[1] != 1U && bytes[1] != 2U) || bytes[2] != 0U || bytes[3] != 0U) {
        return false;
    }
    if ((length - 4U) % 20U != 0U) {
        return false;
    }
    entry_count = (length - 4U) / 20U;
    if (entry_count > 64U) {
        return false;
    }

    for (size_t index = 0U; index < entry_count; ++index) {
        const uint8_t *entry = bytes + 4U + index * 20U;
        if (entry[2U] != 0U || entry[3U] != 0U || entry[19U] > 16U) {
            return false;
        }
    }

    return sn_decode_result_fits(snprintf(output, output_capacity,
        "RIP %s version=%u entries=%zu",
        rip_command_name(bytes[0]), bytes[1], entry_count), output_capacity);
}
