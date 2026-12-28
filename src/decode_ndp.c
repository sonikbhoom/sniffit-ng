#include "protocol_decode_internal.h"

#include <stdio.h>

bool sn_decode_ndp(const uint8_t *bytes, size_t length, char *output, size_t output_capacity)
{
    const char *name;
    int formatted_length;

    if (bytes == NULL || length < 4U || output == NULL || output_capacity == 0U) {
        return false;
    }
    switch (bytes[0]) {
    case 133U: name = "NDP Router Solicitation"; break;
    case 134U: name = "NDP Router Advertisement"; break;
    case 135U: name = "NDP Neighbor Solicitation"; break;
    case 136U: name = "NDP Neighbor Advertisement"; break;
    case 137U: name = "NDP Redirect"; break;
    default: return false;
    }
    formatted_length = snprintf(output, output_capacity,
                                "%s type=%u code=%u length=%zu",
                                name, (unsigned int)bytes[0],
                                (unsigned int)bytes[1], length);
    return sn_decode_result_fits(formatted_length, output_capacity);
}
