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
        if (bytes[1] == 4U && packet_length >= 20U) {
            size_t lsa_count = (packet_length >= 20U) ? (packet_length - 20U) / 20U : 0U;
            return sn_decode_result_fits(snprintf(output, output_capacity,
                "OSPFv3 Link-state update length=%u router=0x%08x area=0x%08x instance=%u checksum=0x%04x lsa-headers=%zu",
                packet_length, router_id, area_id, bytes[12], read_be16(bytes + 14U), lsa_count), output_capacity);
        }
        if (bytes[1] == 1U) {
            if (packet_length < 36U || length < 36U) {
                return false;
            }
            uint32_t interface_id = read_be32(bytes + 16U);
            uint8_t priority = bytes[20];
            uint16_t hello_interval = read_be16(bytes + 22U);
            uint16_t dead_interval = read_be16(bytes + 24U);
            uint32_t designated_router = read_be32(bytes + 26U);
            uint32_t backup_router = read_be32(bytes + 30U);
            if ((packet_length - 36U) % 4U != 0U) {
                return false;
            }
            uint32_t neighbor_count = (packet_length - 36U) / 4U;

            return sn_decode_result_fits(snprintf(output, output_capacity,
                "OSPFv3 Hello length=%u router=0x%08x area=0x%08x instance=%u checksum=0x%04x interface=%u priority=%u hello-interval=%u dead-interval=%u DR=0x%08x BDR=0x%08x neighbors=%u",
                packet_length, router_id, area_id, bytes[12], read_be16(bytes + 14U),
                interface_id, priority, hello_interval, dead_interval,
                designated_router, backup_router, neighbor_count), output_capacity);
        }

        return sn_decode_result_fits(snprintf(output, output_capacity,
            "OSPFv3 %s length=%u router=0x%08x area=0x%08x instance=%u checksum=0x%04x",
            types[bytes[1] - 1U], packet_length, router_id, area_id,
            bytes[12], read_be16(bytes + 14U)), output_capacity);
    }
}
