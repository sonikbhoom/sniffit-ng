#ifndef SNIFFIT_NG_IPV6_REASSEMBLY_H
#define SNIFFIT_NG_IPV6_REASSEMBLY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SN_IPV6_REASSEMBLY_DATAGRAM_CAPACITY 16U
#define SN_IPV6_REASSEMBLY_FRAGMENT_CAPACITY 64U
#define SN_IPV6_REASSEMBLY_PAYLOAD_CAPACITY 65535U
#define SN_IPV6_REASSEMBLY_TIMEOUT_NS 30000000000ULL

struct sn_ipv6_reassembly_segment {
    uint16_t offset;
    uint16_t length;
};

struct sn_ipv6_reassembly_datagram {
    bool active;
    uint8_t source[16];
    uint8_t destination[16];
    uint32_t identification;
    uint8_t terminal_next_header;
    uint16_t final_offset;
    uint16_t final_end;
    uint16_t payload_length;
    uint64_t last_seen_ns;
    bool complete;
    struct sn_ipv6_reassembly_segment segments[SN_IPV6_REASSEMBLY_FRAGMENT_CAPACITY];
    size_t segment_count;
    uint8_t payload[SN_IPV6_REASSEMBLY_PAYLOAD_CAPACITY];
};

struct sn_ipv6_reassembly_table {
    struct sn_ipv6_reassembly_datagram datagrams[
        SN_IPV6_REASSEMBLY_DATAGRAM_CAPACITY];
};

struct sn_ipv6_reassembled_packet {
    const uint8_t *source;
    const uint8_t *destination;
    uint32_t identification;
    uint8_t terminal_next_header;
    const uint8_t *payload;
    size_t payload_length;
};

enum sn_ipv6_reassembly_result {
    SN_IPV6_REASSEMBLY_PENDING,
    SN_IPV6_REASSEMBLY_COMPLETE,
    SN_IPV6_REASSEMBLY_INVALID,
    SN_IPV6_REASSEMBLY_DROPPED
};

void sn_ipv6_reassembly_init(struct sn_ipv6_reassembly_table *table);
void sn_ipv6_reassembly_clear(struct sn_ipv6_reassembly_table *table);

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
    struct sn_ipv6_reassembled_packet *completed);

#endif
