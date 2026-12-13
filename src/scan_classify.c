#include "sniffit_ng/scan_classify.h"

#include <stdio.h>
#include <string.h>

#define TCP_FIN 0x01U
#define TCP_SYN 0x02U
#define TCP_RST 0x04U
#define TCP_PSH 0x08U
#define TCP_URG 0x20U
#define TCP_FLAG_MASK 0x3fU
#define ICMP_ERROR_QUOTE_OFFSET 8U

static const char *const kind_names[SN_SCAN_KIND_COUNT] = {
    [SN_SCAN_NONE] = "none",
    [SN_SCAN_TCP_SYN] = "syn",
    [SN_SCAN_TCP_FIN] = "fin",
    [SN_SCAN_TCP_NULL] = "null",
    [SN_SCAN_TCP_XMAS] = "xmas",
    [SN_SCAN_TCP_ODD_FLAGS] = "odd-flags",
    [SN_SCAN_ICMP_ECHO_REQUEST] = "echo-req",
    [SN_SCAN_ICMP_ECHO_REPLY] = "echo-reply",
    [SN_SCAN_ICMP_TIMESTAMP] = "timestamp",
    [SN_SCAN_ICMP_ADDRESS_MASK] = "addr-mask",
    [SN_SCAN_ICMP_TIME_EXCEEDED] = "time-exceeded",
    [SN_SCAN_ICMP_UNREACHABLE] = "unreachable",
    [SN_SCAN_UDP_TRACEROUTE] = "udp-trace",
};

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static uint32_t read_be32(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

static bool append_text(char *output, size_t capacity, size_t *used, const char *text)
{
    size_t length = strlen(text);

    if (*used >= capacity || length >= capacity - *used) {
        return false;
    }
    memcpy(output + *used, text, length + 1U);
    *used += length;
    return true;
}

static uint8_t initial_ttl_guess(uint8_t ttl)
{
    if (ttl <= 32U) {
        return 32U;
    }
    if (ttl <= 64U) {
        return 64U;
    }
    if (ttl <= 128U) {
        return 128U;
    }
    return 255U;
}

static void parse_tcp_options(const uint8_t *tcp, size_t header_length,
                              struct sn_scan_observation *observation)
{
    size_t offset = 20U;
    size_t used = 0U;

    observation->tcp_options[0] = '\0';
    while (offset < header_length) {
        uint8_t kind = tcp[offset];
        size_t length;
        char token[12];

        if (kind == 0U) {
            (void)snprintf(token, sizeof(token), "E");
            length = header_length - offset;
        } else if (kind == 1U) {
            (void)snprintf(token, sizeof(token), "N");
            length = 1U;
        } else {
            if (header_length - offset < 2U) {
                observation->tcp_options_malformed = true;
                return;
            }
            length = tcp[offset + 1U];
            if (length < 2U || length > header_length - offset ||
                (kind == 2U && length != 4U) || (kind == 3U && length != 3U) ||
                (kind == 4U && length != 2U) || (kind == 8U && length != 10U)) {
                observation->tcp_options_malformed = true;
                return;
            }
            switch (kind) {
            case 2U:
                (void)snprintf(token, sizeof(token), "M%u",
                               (unsigned int)read_be16(tcp + offset + 2U));
                break;
            case 3U:
                (void)snprintf(token, sizeof(token), "W%u", (unsigned int)tcp[offset + 2U]);
                break;
            case 4U:
                (void)snprintf(token, sizeof(token), "S");
                break;
            case 8U:
                (void)snprintf(token, sizeof(token), "T");
                break;
            default:
                (void)snprintf(token, sizeof(token), "K%u", (unsigned int)kind);
                break;
            }
        }
        if ((used > 0U && !append_text(observation->tcp_options,
                                       sizeof(observation->tcp_options), &used, ",")) ||
            !append_text(observation->tcp_options, sizeof(observation->tcp_options),
                         &used, token)) {
            observation->tcp_options_truncated = true;
            return;
        }
        offset += length;
    }
}

static enum sn_scan_kind classify_tcp_flags(uint8_t flags)
{
    uint8_t masked = flags & TCP_FLAG_MASK;

    if (masked == 0U) {
        return SN_SCAN_TCP_NULL;
    }
    if (masked == TCP_FIN) {
        return SN_SCAN_TCP_FIN;
    }
    if (masked == (TCP_FIN | TCP_PSH | TCP_URG)) {
        return SN_SCAN_TCP_XMAS;
    }
    if (masked == TCP_SYN) {
        return SN_SCAN_TCP_SYN;
    }
    if ((masked & (TCP_SYN | TCP_FIN)) == (TCP_SYN | TCP_FIN) ||
        (masked & (TCP_SYN | TCP_RST)) == (TCP_SYN | TCP_RST)) {
        return SN_SCAN_TCP_ODD_FLAGS;
    }
    return SN_SCAN_NONE;
}

static bool classify_tcp(const struct sn_packet_view *view,
                         struct sn_scan_observation *observation)
{
    const uint8_t *tcp = view->transport;
    size_t header_length;

    if (view->transport_length < 20U) {
        return false;
    }
    header_length = (size_t)(tcp[12] >> 4) * 4U;
    if (header_length < 20U || header_length > view->transport_length) {
        return false;
    }
    observation->tcp_flags = tcp[13];
    observation->kind = classify_tcp_flags(observation->tcp_flags);
    if (observation->kind == SN_SCAN_NONE) {
        return false;
    }
    observation->source_port = read_be16(tcp);
    observation->destination_port = read_be16(tcp + 2U);
    observation->tcp_sequence = read_be32(tcp + 4U);
    observation->tcp_window = read_be16(tcp + 14U);
    parse_tcp_options(tcp, header_length, observation);
    (void)snprintf(observation->fingerprint_class,
                   sizeof(observation->fingerprint_class), "tcp");
    (void)snprintf(observation->fingerprint, sizeof(observation->fingerprint),
                   "tcp:t%u:df%u:w%u:o=%s%s%s",
                   (unsigned int)observation->initial_ttl,
                   observation->dont_fragment ? 1U : 0U,
                   (unsigned int)observation->tcp_window,
                   observation->tcp_options,
                   observation->tcp_options_truncated ? ":trunc" : "",
                   observation->tcp_options_malformed ? ":bad" : "");
    return true;
}

static bool classify_udp(const struct sn_packet_view *view,
                         struct sn_scan_observation *observation)
{
    if (view->transport_length < 8U) {
        return false;
    }
    observation->source_port = read_be16(view->transport);
    observation->destination_port = read_be16(view->transport + 2U);
    if (observation->destination_port < SN_SCAN_UDP_TRACEROUTE_FIRST_PORT ||
        observation->destination_port > SN_SCAN_UDP_TRACEROUTE_LAST_PORT) {
        return false;
    }
    observation->kind = SN_SCAN_UDP_TRACEROUTE;
    (void)snprintf(observation->fingerprint_class,
                   sizeof(observation->fingerprint_class), "udp");
    (void)snprintf(observation->fingerprint, sizeof(observation->fingerprint),
                   "udp:t%u:df%u:p%zu", (unsigned int)observation->initial_ttl,
                   observation->dont_fragment ? 1U : 0U, observation->payload_length);
    return true;
}

static void parse_quoted_header(const struct sn_packet_view *view,
                                struct sn_scan_quoted *quoted)
{
    const uint8_t *inner;
    size_t inner_length;
    size_t header_length;

    if (view->transport_length < ICMP_ERROR_QUOTE_OFFSET + 20U) {
        return;
    }
    inner = view->transport + ICMP_ERROR_QUOTE_OFFSET;
    inner_length = view->transport_length - ICMP_ERROR_QUOTE_OFFSET;
    header_length = (size_t)(inner[0] & 0x0fU) * 4U;
    if ((inner[0] >> 4) != 4U || header_length < 20U || header_length > inner_length) {
        return;
    }
    quoted->present = true;
    quoted->ttl = inner[8];
    quoted->protocol = inner[9];
    memcpy(quoted->source_ipv4, inner + 12U, 4U);
    memcpy(quoted->destination_ipv4, inner + 16U, 4U);
    if ((quoted->protocol == 6U || quoted->protocol == 17U) &&
        inner_length - header_length >= 4U) {
        quoted->ports_present = true;
        quoted->source_port = read_be16(inner + header_length);
        quoted->destination_port = read_be16(inner + header_length + 2U);
    }
}

static bool classify_icmp(const struct sn_packet_view *view,
                          struct sn_scan_observation *observation)
{
    bool error_message = false;

    observation->icmp_type = view->icmp_type;
    observation->icmp_code = view->icmp_code;
    switch (view->icmp_type) {
    case 0U:
        observation->kind = SN_SCAN_ICMP_ECHO_REPLY;
        break;
    case 8U:
        observation->kind = SN_SCAN_ICMP_ECHO_REQUEST;
        break;
    case 13U:
    case 14U:
        observation->kind = SN_SCAN_ICMP_TIMESTAMP;
        break;
    case 17U:
    case 18U:
        observation->kind = SN_SCAN_ICMP_ADDRESS_MASK;
        break;
    case 3U:
        observation->kind = SN_SCAN_ICMP_UNREACHABLE;
        error_message = true;
        break;
    case 11U:
        observation->kind = SN_SCAN_ICMP_TIME_EXCEEDED;
        error_message = true;
        break;
    default:
        return false;
    }
    if (!error_message && view->transport_length >= 8U) {
        observation->icmp_identifier = read_be16(view->transport + 4U);
        observation->icmp_sequence = read_be16(view->transport + 6U);
        observation->payload_length = view->transport_length - 8U;
    }
    if (error_message) {
        parse_quoted_header(view, &observation->quoted);
        observation->payload_length = view->transport_length >= ICMP_ERROR_QUOTE_OFFSET ?
            view->transport_length - ICMP_ERROR_QUOTE_OFFSET : 0U;
    }
    (void)snprintf(observation->fingerprint_class,
                   sizeof(observation->fingerprint_class), "icmp");
    (void)snprintf(observation->fingerprint, sizeof(observation->fingerprint),
                   "icmp%u:t%u:df%u:%c%zu", (unsigned int)observation->icmp_type,
                   (unsigned int)observation->initial_ttl,
                   observation->dont_fragment ? 1U : 0U,
                   error_message ? 'q' : 'p', observation->payload_length);
    return true;
}

bool sn_scan_classify(const struct sn_packet_view *view,
                      struct sn_scan_observation *observation)
{
    const uint8_t *ip;

    if (observation != NULL) {
        memset(observation, 0, sizeof(*observation));
    }
    if (view == NULL || observation == NULL || view->ipv4_packet == NULL ||
        view->ipv4_header_length < 20U || view->ipv4_total_length < view->ipv4_header_length ||
        view->fragment_offset != 0U || !view->transport_header_present ||
        view->transport == NULL) {
        return false;
    }
    ip = view->ipv4_packet;
    memcpy(observation->source_ipv4, view->source_ipv4, 4U);
    memcpy(observation->destination_ipv4, view->destination_ipv4, 4U);
    observation->protocol = view->protocol;
    observation->ttl = ip[8];
    observation->initial_ttl = initial_ttl_guess(observation->ttl);
    observation->hop_distance = (uint8_t)(observation->initial_ttl - observation->ttl);
    observation->ip_id = read_be16(ip + 4U);
    observation->dont_fragment = (ip[6] & 0x40U) != 0U;
    observation->ip_total_length = (uint16_t)view->ipv4_total_length;
    observation->payload_length = view->payload_length;

    switch (view->protocol) {
    case 6U:
        if (classify_tcp(view, observation)) {
            return true;
        }
        break;
    case 17U:
        if (classify_udp(view, observation)) {
            return true;
        }
        break;
    case 1U:
        if (classify_icmp(view, observation)) {
            return true;
        }
        break;
    default:
        break;
    }
    memset(observation, 0, sizeof(*observation));
    return false;
}

uint32_t sn_scan_kind_bit(enum sn_scan_kind kind)
{
    if (kind <= SN_SCAN_NONE || kind >= SN_SCAN_KIND_COUNT) {
        return 0U;
    }
    return UINT32_C(1) << (unsigned int)kind;
}

const char *sn_scan_kind_name(enum sn_scan_kind kind)
{
    if (kind < SN_SCAN_NONE || kind >= SN_SCAN_KIND_COUNT) {
        return "invalid";
    }
    return kind_names[kind];
}

bool sn_scan_format_kinds(uint32_t kinds, char *output, size_t capacity)
{
    size_t used = 0U;

    if (output == NULL || capacity == 0U) {
        return false;
    }
    output[0] = '\0';
    for (int kind = SN_SCAN_NONE + 1; kind < SN_SCAN_KIND_COUNT; ++kind) {
        if ((kinds & sn_scan_kind_bit((enum sn_scan_kind)kind)) == 0U) {
            continue;
        }
        if ((used > 0U && !append_text(output, capacity, &used, "+")) ||
            !append_text(output, capacity, &used, kind_names[kind])) {
            return false;
        }
    }
    return true;
}

static void format_tcp_flags(uint8_t flags, char *output, size_t capacity)
{
    static const struct {
        uint8_t mask;
        const char *name;
    } names[] = {
        {0x80U, "CWR"}, {0x40U, "ECE"}, {0x20U, "URG"}, {0x10U, "ACK"},
        {0x08U, "PSH"}, {0x04U, "RST"}, {0x02U, "SYN"}, {0x01U, "FIN"},
    };
    size_t used = 0U;

    output[0] = '\0';
    for (size_t index = 0U; index < sizeof(names) / sizeof(names[0]); ++index) {
        if ((flags & names[index].mask) != 0U) {
            if ((used > 0U && !append_text(output, capacity, &used, "|")) ||
                !append_text(output, capacity, &used, names[index].name)) {
                return;
            }
        }
    }
    if (used == 0U) {
        (void)append_text(output, capacity, &used, "none");
    }
}

bool sn_scan_format_detail(const struct sn_scan_observation *observation,
                           char *output, size_t capacity)
{
    int written;
    size_t used;

    if (observation == NULL || output == NULL || capacity == 0U) {
        return false;
    }
    written = snprintf(output, capacity,
                       "SCAN %s | ttl=%u init~%u hops~%u id=0x%04x df=%u len=%u\n",
                       sn_scan_kind_name(observation->kind),
                       (unsigned int)observation->ttl,
                       (unsigned int)observation->initial_ttl,
                       (unsigned int)observation->hop_distance,
                       (unsigned int)observation->ip_id,
                       observation->dont_fragment ? 1U : 0U,
                       (unsigned int)observation->ip_total_length);
    if (written < 0 || (size_t)written >= capacity) {
        return false;
    }
    used = (size_t)written;
    if (observation->protocol == 6U) {
        char flags[40];

        format_tcp_flags(observation->tcp_flags, flags, sizeof(flags));
        written = snprintf(output + used, capacity - used,
                           "TCP %u>%u [%s] seq=%lu win=%u opt=%s%s\n",
                           (unsigned int)observation->source_port,
                           (unsigned int)observation->destination_port, flags,
                           (unsigned long)observation->tcp_sequence,
                           (unsigned int)observation->tcp_window,
                           observation->tcp_options[0] != '\0' ?
                               observation->tcp_options : "-",
                           observation->tcp_options_malformed ? " (malformed)" : "");
    } else if (observation->protocol == 17U) {
        written = snprintf(output + used, capacity - used, "UDP %u>%u data=%zu\n",
                           (unsigned int)observation->source_port,
                           (unsigned int)observation->destination_port,
                           observation->payload_length);
    } else if (observation->quoted.present) {
        const struct sn_scan_quoted *quoted = &observation->quoted;

        written = snprintf(output + used, capacity - used,
                           "ICMP %u/%u quotes %u.%u.%u.%u>%u.%u.%u.%u p%u ttl=%u ports %u>%u\n",
                           (unsigned int)observation->icmp_type,
                           (unsigned int)observation->icmp_code,
                           quoted->source_ipv4[0], quoted->source_ipv4[1],
                           quoted->source_ipv4[2], quoted->source_ipv4[3],
                           quoted->destination_ipv4[0], quoted->destination_ipv4[1],
                           quoted->destination_ipv4[2], quoted->destination_ipv4[3],
                           (unsigned int)quoted->protocol, (unsigned int)quoted->ttl,
                           (unsigned int)quoted->source_port,
                           (unsigned int)quoted->destination_port);
    } else {
        written = snprintf(output + used, capacity - used,
                           "ICMP %u/%u id=%u seq=%u data=%zu\n",
                           (unsigned int)observation->icmp_type,
                           (unsigned int)observation->icmp_code,
                           (unsigned int)observation->icmp_identifier,
                           (unsigned int)observation->icmp_sequence,
                           observation->payload_length);
    }
    if (written < 0 || (size_t)written >= capacity - used) {
        return false;
    }
    used += (size_t)written;
    written = snprintf(output + used, capacity - used, "FP %s (claimed source)",
                       observation->fingerprint);
    return written >= 0 && (size_t)written < capacity - used;
}
