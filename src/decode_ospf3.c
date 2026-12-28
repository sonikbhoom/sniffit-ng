#include "protocol_decode_internal.h"

#include <stdio.h>

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

static uint32_t read_be32(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

bool sn_decode_ospf3(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    static const char *const types[] = {
        "Hello", "Database description", "Link-state request",
        "Link-state update", "Link-state acknowledgment"
    };

    if (output == NULL || output_capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    if (bytes == NULL || length < 16U || bytes[0] != 3U ||
        bytes[1] == 0U || bytes[1] > 5U) {
        return false;
    }

    {
        uint16_t packet_length = read_be16(bytes + 2U);
        uint32_t router_id = read_be32(bytes + 4U);
        uint32_t area_id = read_be32(bytes + 8U);

        if (packet_length < 16U || packet_length > length) {
            return false;
        }
        return sn_decode_result_fits(snprintf(output, output_capacity,
            "OSPFv3 %s length=%u router=0x%08x area=0x%08x instance=%u checksum=0x%04x",
            types[bytes[1] - 1U], packet_length, router_id, area_id,
            bytes[12], read_be16(bytes + 14U)), output_capacity);
    }
}
