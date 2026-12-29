#include "protocol_decode_internal.h"

#include <stdio.h>

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

bool sn_decode_lacp(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    bool saw_actor = false;
    bool saw_partner = false;
    bool saw_collector = false;
    bool saw_end = false;
    uint16_t actor_key = 0U;
    uint16_t partner_key = 0U;
    uint8_t actor_state = 0U;
    uint8_t partner_state = 0U;
    size_t cursor;

    if (output == NULL || output_capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    if (bytes == NULL || length < 60U || bytes[0] != 1U || bytes[1] != 1U) {
        return false;
    }

    cursor = 2U;
    while (cursor < length) {
        uint8_t type;
        uint8_t tlv_length;

        if (length - cursor < 2U) {
            return false;
        }
        type = bytes[cursor];
        tlv_length = bytes[cursor + 1U];
        if (tlv_length > length - cursor) {
            return false;
        }

        if (type == 0U) {
            if (tlv_length != 0U) {
                return false;
            }
            saw_end = true;
            cursor += 2U;
            break;
        }
        if (tlv_length < 2U) {
            return false;
        }
        tlv_length -= 2U;

        if (type == 1U) {
            if (saw_actor || tlv_length != 18U) {
                return false;
            }
            actor_key = read_be16(bytes + cursor + 12U);
            actor_state = bytes[cursor + 17U];
            saw_actor = true;
        } else if (type == 2U) {
            if (saw_partner || tlv_length != 18U) {
                return false;
            }
            partner_key = read_be16(bytes + cursor + 12U);
            partner_state = bytes[cursor + 17U];
            saw_partner = true;
        } else if (type == 3U) {
            if (saw_collector || tlv_length != 14U) {
                return false;
            }
            saw_collector = true;
        }
        cursor += tlv_length + 2U;
    }

    if (!saw_actor || !saw_partner || !saw_collector || !saw_end ||
        cursor > length || length - cursor > 64U) {
        return false;
    }
    for (size_t index = cursor; index < length; ++index) {
        if (bytes[index] != 0U) {
            return false;
        }
    }

    return sn_decode_result_fits(snprintf(output, output_capacity,
        "LACP actor-key=%u partner-key=%u actor-state=0x%02x partner-state=0x%02x",
        actor_key, partner_key, actor_state, partner_state), output_capacity);
}
