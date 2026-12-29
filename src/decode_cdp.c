#include "protocol_decode_internal.h"

#include <stdio.h>

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

bool sn_decode_cdp(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    size_t cursor;
    size_t tlv_count = 0U;
    char device_id[96] = {0};
    char software[96] = {0};
    char platform[96] = {0};

    if (output == NULL || output_capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    if (bytes == NULL || length < 12U ||
        bytes[0] != 0xaaU || bytes[1] != 0xaaU || bytes[2] != 0x03U ||
        bytes[3] != 0U || bytes[4] != 0U || bytes[5] != 0x0cU ||
        read_be16(bytes + 6U) != 0x2000U) {
        return false;
    }

    cursor = 12U;
    while (cursor < length && tlv_count < 32U) {
        uint16_t tlv_type;
        uint16_t tlv_length;

        if (length - cursor < 4U) {
            return false;
        }
        tlv_type = read_be16(bytes + cursor);
        tlv_length = read_be16(bytes + cursor + 2U);
        if (tlv_length >= 4U) {
            size_t value_length = (size_t)tlv_length - 4U;
            char *target = tlv_type == 1U ? device_id : tlv_type == 5U ? software : tlv_type == 22U ? platform : NULL;
            if (target != NULL) {
                size_t copy_length = value_length < 95U ? value_length : 95U;
                for (size_t index = 0U; index < copy_length; ++index) {
                    unsigned char character = bytes[cursor + 4U + index];
                    if (character < 0x20U || character > 0x7eU) return false;
                    target[index] = (char)character;
                }
            }
        }
        if (tlv_length < 4U || tlv_length > length - cursor) {
            return false;
        }
        ++tlv_count;
        cursor += tlv_length;
    }

    if (cursor != length && tlv_count >= 32U) {
        return false;
    }

    if (device_id[0] != '\0' || software[0] != '\0' || platform[0] != '\0') {
        return sn_decode_result_fits(snprintf(output, output_capacity,
            "CDP version=%u ttl=%u TLVs=%zu checksum=0x%04x device=%s software=%s platform=%s",
            bytes[8], bytes[9], tlv_count, read_be16(bytes + 10U),
            device_id[0] != '\0' ? device_id : "-",
            software[0] != '\0' ? software : "-",
            platform[0] != '\0' ? platform : "-"), output_capacity);
    }
    return sn_decode_result_fits(snprintf(output, output_capacity,
        "CDP version=%u ttl=%u TLVs=%zu checksum=0x%04x",
        bytes[8], bytes[9], tlv_count, read_be16(bytes + 10U)), output_capacity);
}
