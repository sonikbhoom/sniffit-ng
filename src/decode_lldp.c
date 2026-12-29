#include "protocol_decode_internal.h"

#include <stdio.h>

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

bool sn_decode_lldp(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    size_t cursor = 0U;
    size_t tlv_count = 0U;
    uint8_t chassis_subtype = 0U;
    uint8_t port_subtype = 0U;
    uint16_t ttl = 0U;
    bool saw_chassis = false;
    bool saw_port = false;
    bool saw_ttl = false;
    bool saw_end = false;
    char chassis_id[64] = {0};
    char port_id[64] = {0};

    if (output == NULL || output_capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    if (bytes == NULL || length < 14U) {
        return false;
    }

    while (cursor < length && tlv_count < 32U) {
        uint16_t header;
        uint8_t type;
        size_t value_length;

        if (length - cursor < 2U) {
            return false;
        }
        header = read_be16(bytes + cursor);
        cursor += 2U;
        type = (uint8_t)((header >> 9) & 0x7fU);
        value_length = (size_t)(header & 0x01ffU);

        if (value_length > length - cursor) {
            return false;
        }
        ++tlv_count;

        if (type == 0U) {
            if (value_length != 0U) {
                return false;
            }
            saw_end = true;
            break;
        }
        if (value_length == 0U) {
            return false;
        }

        if (type == 1U) {
            if (saw_chassis || value_length < 2U) {
                return false;
            }
            chassis_subtype = bytes[cursor];
            size_t identifier_length = value_length - 1U;
            if (chassis_subtype == 4U || chassis_subtype == 5U || chassis_subtype == 7U) {
                if (chassis_subtype == 4U && identifier_length == 6U) {
                    static const char hex[] = "0123456789abcdef";
                    for (size_t index = 0U; index < 6U; ++index) {
                        unsigned char byte = bytes[cursor + 1U + index];
                        chassis_id[index * 3U] = hex[byte >> 4];
                        chassis_id[index * 3U + 1U] = hex[byte & 0x0fU];
                        chassis_id[index * 3U + 2U] = index + 1U == 6U ? '\0' : ':';
                    }
                } else {
                    size_t copy_length = identifier_length < sizeof(chassis_id) - 1U ? identifier_length : sizeof(chassis_id) - 1U;
                    for (size_t index = 0U; index < copy_length; ++index) {
                        unsigned char character = bytes[cursor + 1U + index];
                        if (character < 0x20U || character > 0x7eU) return false;
                        chassis_id[index] = (char)character;
                    }
                }
            }
            saw_chassis = true;
        } else if (type == 2U) {
            if (saw_port || value_length < 2U) {
                return false;
            }
            port_subtype = bytes[cursor];
            size_t identifier_length = value_length - 1U;
            if (port_subtype == 5U || port_subtype == 7U) {
                size_t copy_length = identifier_length < sizeof(port_id) - 1U ? identifier_length : sizeof(port_id) - 1U;
                for (size_t index = 0U; index < copy_length; ++index) {
                    unsigned char character = bytes[cursor + 1U + index];
                    if (character < 0x20U || character > 0x7eU) return false;
                    port_id[index] = (char)character;
                }
            }
            saw_port = true;
        } else if (type == 3U) {
            if (saw_ttl || value_length != 2U) {
                return false;
            }
            ttl = read_be16(bytes + cursor);
            saw_ttl = true;
        }

        cursor += value_length;
    }

    if (!saw_chassis || !saw_port || !saw_ttl || !saw_end) {
        return false;
    }

    if (chassis_id[0] != '\0' || port_id[0] != '\0') {
        return sn_decode_result_fits(snprintf(output, output_capacity,
            "LLDP TLVs=%zu chassis-subtype=%u chassis-id=%s port-subtype=%u port-id=%s ttl=%u",
            tlv_count, chassis_subtype, chassis_id[0] != '\0' ? chassis_id : "-",
            port_subtype, port_id[0] != '\0' ? port_id : "-", ttl), output_capacity);
    }
    return sn_decode_result_fits(snprintf(output, output_capacity,
        "LLDP TLVs=%zu chassis-subtype=%u port-subtype=%u ttl=%u",
        tlv_count, chassis_subtype, port_subtype, ttl), output_capacity);
}
