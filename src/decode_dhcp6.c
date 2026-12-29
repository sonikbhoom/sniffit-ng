#include "protocol_decode_internal.h"

#include <stdio.h>
#include <string.h>

#define DHCPV6_MAX_RELAY_DEPTH 4U

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

static const char *message_type_name(uint8_t message_type)
{
    switch (message_type) {
    case 1U: return "SOLICIT";
    case 2U: return "ADVERTISE";
    case 3U: return "REQUEST";
    case 4U: return "CONFIRM";
    case 5U: return "RENEW";
    case 6U: return "REBIND";
    case 7U: return "REPLY";
    case 8U: return "RELEASE";
    case 9U: return "DECLINE";
    case 10U: return "RECONFIGURE";
    case 11U: return "INFORMATION-REQUEST";
    case 12U: return "RELAY-FORW";
    case 13U: return "RELAY-REPL";
    case 14U: return "LEASEQUERY";
    case 15U: return "LEASEQUERY-REPLY";
    case 16U: return "LEASEQUERY-DONE";
    case 17U: return "LEASEQUERY-DATA";
    case 18U: return "RECONFIGURE-GENERAL";
    case 19U: return "DHCPv6-BULK-LEASEQUERY";
    case 20U: return "DHCPv6-LEASEQUERY-DATA";
    case 21U: return "DHCPv6-LEASEQUERY-STATUS";
    default: return "UNKNOWN";
    }
}

bool sn_decode_dhcp6(const uint8_t *bytes,
                     size_t length,
                     char *output,
                     size_t output_capacity)
{
    uint8_t message_type;
    uint32_t transaction_id = 0U;
    size_t cursor;
    size_t option_count = 0U;

    if (output == NULL || output_capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    if (bytes == NULL || length < 4U) {
        return false;
    }

    message_type = bytes[0];
    if (message_type == 12U || message_type == 13U) {
        if (length < 34U) {
            return false;
        }
        cursor = 34U;
        while (cursor + 4U <= length) {
            uint16_t option_length = read_be16(bytes + cursor + 2U);
            if ((size_t)option_length > length - cursor - 4U) {
                return false;
            }
            ++option_count;
            cursor += 4U + option_length;
        }
        if (cursor != length) {
            return false;
        }
        if (bytes[1] >= DHCPV6_MAX_RELAY_DEPTH) {
            return false;
        }
        return sn_decode_result_fits(snprintf(output, output_capacity,
            "DHCPv6 %s hop=%u relay-depth=%u link=16-byte relay-options=%zu",
            message_type_name(message_type), bytes[1], (unsigned)bytes[1] + 1U,
            option_count),
            output_capacity);
    }

    if (message_type > 21U) {
        return false;
    }
    transaction_id = ((uint32_t)bytes[1] << 16) |
                     ((uint32_t)bytes[2] << 8) | bytes[3];
    cursor = 4U;
    while (cursor + 4U <= length) {
        uint16_t option_code = read_be16(bytes + cursor);
        uint16_t option_length = read_be16(bytes + cursor + 2U);
        (void)option_code;
        if ((size_t)option_length > length - cursor - 4U) {
            return false;
        }
        ++option_count;
        cursor += 4U + option_length;
    }
    if (cursor != length) {
        return false;
    }

    return sn_decode_result_fits(snprintf(output, output_capacity,
        "DHCPv6 %s xid=0x%06x options=%zu",
        message_type_name(message_type), transaction_id, option_count),
        output_capacity);
}
