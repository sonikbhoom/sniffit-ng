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

bool sn_decode_rstp(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    if (output == NULL || output_capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    if (bytes == NULL || length < 36U ||
        read_be16(bytes) != 0U || bytes[2] != 2U || bytes[3] != 2U) {
        return false;
    }

    return sn_decode_result_fits(snprintf(output, output_capacity,
        "RSTP BPDU flags=0x%02x root-priority=%u root-id=0x%012llx root-cost=%u port-id=0x%04x proposal=%s agreement=%s",
        bytes[4], read_be16(bytes + 5U),
        ((unsigned long long)read_be32(bytes + 7U) << 16) | read_be16(bytes + 11U),
        read_be32(bytes + 13U),
        read_be16(bytes + 25U),
        (bytes[4] & 0x04U) != 0U ? "yes" : "no",
        (bytes[4] & 0x02U) != 0U ? "yes" : "no"), output_capacity);
}
