#include "sniffit_ng/ipv6_reassembly.h"

#include <string.h>

#define IPV6_FRAGMENT_MAX_OFFSET 65528U

static bool ranges_overlap(uint16_t first_offset, uint16_t first_length,
                          uint16_t second_offset, uint16_t second_length)
{
    uint32_t first_end = (uint32_t)first_offset + first_length;
    uint32_t second_end = (uint32_t)second_offset + second_length;

    return (uint32_t)first_offset < second_end &&
           (uint32_t)second_offset < first_end;
}

static struct sn_ipv6_reassembly_datagram *find_datagram(
    struct sn_ipv6_reassembly_table *table,
    const uint8_t source[16],
    const uint8_t destination[16],
    uint32_t identification,
    uint64_t timestamp_ns)
{
    struct sn_ipv6_reassembly_datagram *inactive = NULL;
    struct sn_ipv6_reassembly_datagram *oldest = NULL;

    for (size_t index = 0U; index < SN_IPV6_REASSEMBLY_DATAGRAM_CAPACITY; ++index) {
        struct sn_ipv6_reassembly_datagram *datagram = &table->datagrams[index];

        if (datagram->active && timestamp_ns - datagram->last_seen_ns >=
                                   SN_IPV6_REASSEMBLY_TIMEOUT_NS) {
            datagram->active = false;
        }
        if (datagram->active &&
            datagram->identification == identification &&
            memcmp(datagram->source, source, 16U) == 0 &&
            memcmp(datagram->destination, destination, 16U) == 0) {
            return datagram;
        }
        if (!datagram->active && inactive == NULL) {
            inactive = datagram;
        }
        if (datagram->active &&
            (oldest == NULL || datagram->last_seen_ns < oldest->last_seen_ns)) {
            oldest = datagram;
        }
    }

    if (inactive != NULL) {
        oldest = inactive;
    } else if (oldest == NULL) {
        return NULL;
    }
    memset(oldest, 0, sizeof(*oldest));
    oldest->active = true;
    memcpy(oldest->source, source, 16U);
    memcpy(oldest->destination, destination, 16U);
    oldest->identification = identification;
    return oldest;
}

static bool is_complete(const struct sn_ipv6_reassembly_datagram *datagram)
{
    uint32_t covered_end = 0U;
    bool found_initial = false;

    for (uint32_t expected = 0U; expected < datagram->final_end; ) {
        bool advanced = false;
        for (size_t index = 0U; index < datagram->segment_count; ++index) {
            const struct sn_ipv6_reassembly_segment *segment =
                &datagram->segments[index];
            if (segment->offset == expected) {
                found_initial = true;
                if (segment->length == 0U) {
                    return false;
                }
                expected += segment->length;
                covered_end = expected;
                advanced = true;
                break;
            }
        }
        if (!advanced) {
            return false;
        }
    }

    return found_initial && covered_end == datagram->final_end;
}

void sn_ipv6_reassembly_init(struct sn_ipv6_reassembly_table *table)
{
    if (table != NULL) {
        memset(table, 0, sizeof(*table));
    }
}

void sn_ipv6_reassembly_clear(struct sn_ipv6_reassembly_table *table)
{
    sn_ipv6_reassembly_init(table);
}

enum sn_ipv6_reassembly_result sn_ipv6_reassembly_add(
    struct sn_ipv6_reassembly_table *table,
    const uint8_t source[16],
    const uint8_t destination[16],
    uint32_t identification,
    uint8_t terminal_next_header,
    uint16_t fragment_offset,
    bool more_fragments,
    const uint8_t *fragment_payload,
    size_t fragment_payload_length,
    uint64_t timestamp_ns,
    struct sn_ipv6_reassembled_packet *completed)
{
    struct sn_ipv6_reassembly_datagram *datagram;

    if (table == NULL || source == NULL || destination == NULL ||
        fragment_payload == NULL || completed == NULL) {
        return SN_IPV6_REASSEMBLY_INVALID;
    }
    if (fragment_payload_length == 0U || fragment_payload_length > SN_IPV6_REASSEMBLY_PAYLOAD_CAPACITY ||
        fragment_offset > IPV6_FRAGMENT_MAX_OFFSET) {
        return SN_IPV6_REASSEMBLY_INVALID;
    }

    datagram = find_datagram(table, source, destination, identification, timestamp_ns);
    if (datagram == NULL) {
        return SN_IPV6_REASSEMBLY_DROPPED;
    }

    if (datagram->terminal_next_header != 0U &&
        datagram->terminal_next_header != terminal_next_header) {
        datagram->active = false;
        return SN_IPV6_REASSEMBLY_INVALID;
    }
    datagram->terminal_next_header = terminal_next_header;

    if (datagram->segment_count == 0U) {
        datagram->last_seen_ns = timestamp_ns;
    }

    for (size_t index = 0U; index < datagram->segment_count; ++index) {
        struct sn_ipv6_reassembly_segment *segment = &datagram->segments[index];
        if (ranges_overlap(segment->offset, segment->length,
                           fragment_offset, (uint16_t)fragment_payload_length)) {
            if (segment->length == fragment_payload_length &&
                memcmp(datagram->payload + segment->offset,
                       fragment_payload, fragment_payload_length) == 0) {
                datagram->last_seen_ns = timestamp_ns;
                if (datagram->complete) {
                    completed->source = datagram->source;
                    completed->destination = datagram->destination;
                    completed->identification = datagram->identification;
                    completed->terminal_next_header = datagram->terminal_next_header;
                    completed->payload = datagram->payload;
                    completed->payload_length = datagram->payload_length;
                    return SN_IPV6_REASSEMBLY_COMPLETE;
                }
                return SN_IPV6_REASSEMBLY_PENDING;
            }
            datagram->active = false;
            return SN_IPV6_REASSEMBLY_INVALID;
        }
    }

    if (datagram->segment_count >= SN_IPV6_REASSEMBLY_FRAGMENT_CAPACITY) {
        datagram->active = false;
        return SN_IPV6_REASSEMBLY_DROPPED;
    }
    if ((uint32_t)fragment_offset + fragment_payload_length > SN_IPV6_REASSEMBLY_PAYLOAD_CAPACITY) {
        datagram->active = false;
        return SN_IPV6_REASSEMBLY_INVALID;
    }

    memcpy(datagram->payload + fragment_offset, fragment_payload, fragment_payload_length);
    datagram->segments[datagram->segment_count].offset = fragment_offset;
    datagram->segments[datagram->segment_count].length = (uint16_t)fragment_payload_length;
    ++datagram->segment_count;

    if (!more_fragments) {
        datagram->final_offset = fragment_offset;
        datagram->final_end = (uint16_t)((uint32_t)fragment_offset + fragment_payload_length);
        datagram->payload_length = datagram->final_end;
    }

    datagram->last_seen_ns = timestamp_ns;

    if (datagram->final_end != 0U && is_complete(datagram)) {
        datagram->complete = true;
        completed->source = datagram->source;
        completed->destination = datagram->destination;
        completed->identification = datagram->identification;
        completed->terminal_next_header = datagram->terminal_next_header;
        completed->payload = datagram->payload;
        completed->payload_length = datagram->payload_length;
        return SN_IPV6_REASSEMBLY_COMPLETE;
    }

    return SN_IPV6_REASSEMBLY_PENDING;
}
