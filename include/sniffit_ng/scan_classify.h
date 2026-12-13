#ifndef SNIFFIT_NG_SCAN_CLASSIFY_H
#define SNIFFIT_NG_SCAN_CLASSIFY_H

#include "sniffit_ng/packet.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SN_SCAN_OPTIONS_CAPACITY 48U
#define SN_SCAN_FINGERPRINT_CAPACITY 96U
#define SN_SCAN_CLASS_CAPACITY 8U
#define SN_SCAN_UDP_TRACEROUTE_FIRST_PORT 33434U
#define SN_SCAN_UDP_TRACEROUTE_LAST_PORT 33534U

enum sn_scan_kind {
    SN_SCAN_NONE = 0,
    SN_SCAN_TCP_SYN,
    SN_SCAN_TCP_FIN,
    SN_SCAN_TCP_NULL,
    SN_SCAN_TCP_XMAS,
    SN_SCAN_TCP_ODD_FLAGS,
    SN_SCAN_ICMP_ECHO_REQUEST,
    SN_SCAN_ICMP_ECHO_REPLY,
    SN_SCAN_ICMP_TIMESTAMP,
    SN_SCAN_ICMP_ADDRESS_MASK,
    SN_SCAN_ICMP_TIME_EXCEEDED,
    SN_SCAN_ICMP_UNREACHABLE,
    SN_SCAN_UDP_TRACEROUTE,
    SN_SCAN_KIND_COUNT
};

/* Header quoted inside an ICMP error; every field is an unauthenticated claim. */
struct sn_scan_quoted {
    bool present;
    bool ports_present;
    uint8_t source_ipv4[4];
    uint8_t destination_ipv4[4];
    uint8_t protocol;
    uint8_t ttl;
    uint16_t source_port;
    uint16_t destination_port;
};

struct sn_scan_observation {
    enum sn_scan_kind kind;
    uint8_t source_ipv4[4];
    uint8_t destination_ipv4[4];
    uint8_t protocol;
    uint8_t ttl;
    uint8_t initial_ttl;
    uint8_t hop_distance;
    uint16_t ip_id;
    bool dont_fragment;
    uint16_t ip_total_length;
    uint16_t source_port;
    uint16_t destination_port;
    uint8_t tcp_flags;
    uint32_t tcp_sequence;
    uint16_t tcp_window;
    bool tcp_options_malformed;
    bool tcp_options_truncated;
    char tcp_options[SN_SCAN_OPTIONS_CAPACITY];
    uint8_t icmp_type;
    uint8_t icmp_code;
    uint16_t icmp_identifier;
    uint16_t icmp_sequence;
    size_t payload_length;
    struct sn_scan_quoted quoted;
    char fingerprint_class[SN_SCAN_CLASS_CAPACITY];
    char fingerprint[SN_SCAN_FINGERPRINT_CAPACITY];
};

bool sn_scan_classify(const struct sn_packet_view *view,
                      struct sn_scan_observation *observation);

uint32_t sn_scan_kind_bit(enum sn_scan_kind kind);

const char *sn_scan_kind_name(enum sn_scan_kind kind);

/* Writes "syn+fin" style names for a kind bit mask; returns false if truncated. */
bool sn_scan_format_kinds(uint32_t kinds, char *output, size_t capacity);

/* Multi-line header decode; returns false if the output was truncated. */
bool sn_scan_format_detail(const struct sn_scan_observation *observation,
                           char *output, size_t capacity);

#endif
