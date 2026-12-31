#include "ui_history.h"

#include "sniffit_ng/icmp_payload_view.h"
#include "sniffit_ng/scan_classify.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>

static bool same_flow_endpoint(const struct sn_flow_endpoint *left,
                               const struct sn_flow_endpoint *right)
{
    if (left->address_family != right->address_family) {
        return false;
    }
    if (left->address_family == SN_ADDRESS_FAMILY_IPV6) {
        if (memcmp(left->ipv6, right->ipv6, sizeof(left->ipv6)) != 0) {
            return false;
        }
    } else if (memcmp(left->ipv4, right->ipv4, sizeof(left->ipv4)) != 0) {
        return false;
    }
    return left->port == right->port;
}

bool sn_ui_same_flow_identity(const struct sn_flow *left, const struct sn_flow *right)
{
    return left->protocol == right->protocol &&
           left->dns_session == right->dns_session &&
           left->icmp_echo_session == right->icmp_echo_session &&
           same_flow_endpoint(&left->endpoints[0], &right->endpoints[0]) &&
           same_flow_endpoint(&left->endpoints[1], &right->endpoints[1]);
}

void sn_ui_append_icmp_sample(WINDOW *history,
                              const struct sn_icmp_echo_sample *sample,
                              int pane_width)
{
    const char *type_name = sample->type == 8U ? "request" : "reply";
    const char *direction = sample->direction == 0U ? "A>B" : "B>A";

    if (sample->payload_truncated) {
        (void)wprintw(history,
                      "ICMP Echo %s %s id=%u seq=%u (%zu of %zu bytes shown; truncated)\n",
                      type_name, direction, sample->identifier, sample->sequence,
                      sample->payload_length, sample->original_payload_length);
    } else {
        (void)wprintw(history, "ICMP Echo %s %s id=%u seq=%u (%zu bytes)\n",
                      type_name, direction, sample->identifier, sample->sequence,
                      sample->payload_length);
    }
    if (sample->payload_length == 0U) {
        (void)waddstr(history, "  (empty payload)\n");
    }
    size_t row_bytes = sn_icmp_format_payload_row_bytes(pane_width);
    for (size_t offset = 0U; offset < sample->payload_length;
         offset += row_bytes) {
        char line[SN_ICMP_DISPLAY_LINE_CAPACITY];
        size_t row_length = sample->payload_length - offset;

        if (row_length > row_bytes) {
            row_length = row_bytes;
        }
        if (sn_icmp_format_payload_display_row(offset, sample->payload + offset,
                                              row_length, line, sizeof(line)) == 0U) {
            break;
        }
        (void)wprintw(history, "  %s\n", line);
    }
    (void)waddch(history, '\n');
}

static void append_hex_rows(WINDOW *history,
                            const uint8_t *bytes,
                            size_t length,
                            bool with_ascii,
                            bool fit_width)
{
    size_t row_capacity = 16U;

    if (fit_width && with_ascii && getmaxx(history) > 10) {
        row_capacity = (size_t)(getmaxx(history) - 10) / 4U;
        if (row_capacity == 0U) {
            row_capacity = 1U;
        } else if (row_capacity > 16U) {
            row_capacity = 16U;
        }
    }
    for (size_t offset = 0U; offset < length; offset += row_capacity) {
        size_t row_length = length - offset;

        if (row_length > row_capacity) {
            row_length = row_capacity;
        }
        (void)wprintw(history, "%04zx  ", offset);
        for (size_t index = 0U; index < row_length; ++index) {
            (void)wprintw(history, "%02x%s", bytes[offset + index],
                          index + 1U == row_length ? "" : " ");
        }
        if (with_ascii) {
            for (size_t index = row_length; index < row_capacity; ++index) {
                (void)waddstr(history, "   ");
            }
            (void)waddstr(history, "  |");
            for (size_t index = 0U; index < row_length; ++index) {
                uint8_t byte = bytes[offset + index];
                (void)waddch(history, byte >= 0x20U && byte <= 0x7eU ?
                                        (chtype)byte : (chtype)'.');
            }
            (void)waddstr(history, "|");
        }
        (void)waddch(history, '\n');
    }
}

static int hex_digit_value(char character)
{
    if (character >= '0' && character <= '9') {
        return character - '0';
    }
    if (character >= 'a' && character <= 'f') {
        return character - 'a' + 10;
    }
    if (character >= 'A' && character <= 'F') {
        return character - 'A' + 10;
    }
    return -1;
}

static bool parse_ssh_header_length(const char **cursor,
                                   char delimiter,
                                   size_t *length)
{
    const char *start = *cursor;
    size_t value = 0U;

    while (isdigit((unsigned char)**cursor)) {
        size_t digit = (size_t)(**cursor - '0');

        if (value > (60U - digit) / 10U) {
            return false;
        }
        value = value * 10U + digit;
        ++*cursor;
    }
    if (*cursor == start || **cursor != delimiter || value < 20U ||
        value > 60U || value % 4U != 0U) {
        return false;
    }
    ++*cursor;
    *length = value;
    return true;
}

static bool append_ssh_header_dump(WINDOW *history, const char *text)
{
    static const char ssh_header_marker[] = "; SSH headers IPv4=";
    const char *summary_end = NULL;
    const char *hex_bytes = NULL;
    const char *cursor;
    size_t ipv4_header_length;
    size_t tcp_header_length;
    size_t byte_length;
    bool recognized = false;

    if (strncmp(text, "TCP ", 4U) == 0) {
        const char *marker = strstr(text, ssh_header_marker);

        if (marker == NULL) {
            return false;
        }
        recognized = true;
        summary_end = marker;
        cursor = marker + sizeof(ssh_header_marker) - 1U;
        if (!parse_ssh_header_length(&cursor, ' ', &ipv4_header_length) ||
            strncmp(cursor, "TCP=", 4U) != 0) {
            goto invalid_record;
        }
        cursor += 4U;
        if (!parse_ssh_header_length(&cursor, ' ', &tcp_header_length) ||
            strncmp(cursor, "hex=", 4U) != 0) {
            goto invalid_record;
        }
        hex_bytes = cursor + 4U;
    } else if (strncmp(text, "SSH hdr ", 8U) == 0) {
        recognized = true;
        cursor = text + 8U;
        if (!parse_ssh_header_length(&cursor, '/', &ipv4_header_length) ||
            !parse_ssh_header_length(&cursor, ' ', &tcp_header_length)) {
            goto invalid_record;
        }
        hex_bytes = cursor;
    } else {
        return false;
    }

    byte_length = ipv4_header_length + tcp_header_length;
    if (strlen(hex_bytes) != byte_length * 2U) {
        goto invalid_record;
    }
    for (size_t index = 0U; index < byte_length; ++index) {
        int high = hex_digit_value(hex_bytes[index * 2U]);
        int low = hex_digit_value(hex_bytes[index * 2U + 1U]);

        if (high < 0 || low < 0) {
            goto invalid_record;
        }
    }

    if (summary_end != NULL) {
        (void)wprintw(history, "%.*s\n", (int)(summary_end - text), text);
    } else {
        (void)wprintw(history,
                      "SSH header-only packet IPv4=%zu TCP=%zu bytes\n",
                      ipv4_header_length, tcp_header_length);
    }
    (void)waddch(history, '\n');
    return true;

invalid_record:
    if (recognized) {
        (void)waddstr(history, "SSH header dump unavailable: invalid header record.\n\n");
    }
    return recognized;
}

void sn_ui_append_decode_record(WINDOW *history,
                                const struct sn_packet_decode_record *record)
{
    if (record != NULL && record->text[0] != '\0' &&
        !append_ssh_header_dump(history, record->text)) {
        (void)wprintw(history, "%s\n\n", record->text);
    }
}

bool sn_ui_full_decode_matches_flow(const struct sn_full_decode_record *record,
                                    const struct sn_flow *flow)
{
    return record != NULL && record->active && flow != NULL &&
           record->protocol == flow->protocol &&
           same_flow_endpoint(&record->endpoints[0], &flow->endpoints[0]) &&
           same_flow_endpoint(&record->endpoints[1], &flow->endpoints[1]);
}

bool sn_ui_ssh_header_matches_flow(const struct sn_ssh_header_record *record,
                                   const struct sn_flow *flow)
{
    return record != NULL && record->active && flow != NULL &&
           flow->protocol == 6U && record->endpoints[0].port == flow->endpoints[0].port &&
           record->endpoints[1].port == flow->endpoints[1].port &&
           memcmp(record->endpoints[0].ipv4, flow->endpoints[0].ipv4, 4U) == 0 &&
           memcmp(record->endpoints[1].ipv4, flow->endpoints[1].ipv4, 4U) == 0;
}

bool sn_ui_flow_is_ssh(const struct sn_flow *flow)
{
    return flow != NULL && flow->protocol == 6U &&
           (flow->endpoints[0].port == 22U || flow->endpoints[1].port == 22U);
}

void sn_ui_append_full_decode_record(WINDOW *history,
                                     const struct sn_full_decode_record *record,
                                     bool all_full_decode)
{
    static const struct {
        uint8_t mask;
        const char *name;
    } flag_names[] = {
        {0x80U, "CWR"}, {0x40U, "ECE"}, {0x20U, "URG"},
        {0x10U, "ACK"}, {0x08U, "PSH"}, {0x04U, "RST"},
        {0x02U, "SYN"}, {0x01U, "FIN"}
    };
    struct sn_packet_view view;
    enum sn_packet_result parse_result;

    (void)wprintw(history,
                  "FULL DECODE #%llu %lld.%06ld captured=%zu wire=%zu stored=%zu link=%s\n",
                  (unsigned long long)record->sequence,
                  (long long)record->timestamp.tv_sec,
                  (long)record->timestamp.tv_usec,
                  record->captured_length, record->wire_length, record->stored_length,
                  record->link_type == SN_PACKET_LINK_ETHERNET ?
                      "Ethernet" : "Linux-SLL");
    if (record->link_type == SN_PACKET_LINK_ETHERNET &&
        record->stored_length >= 12U) {
        (void)wprintw(history,
                      "Local-link MAC src=%02x:%02x:%02x:%02x:%02x:%02x "
                      "dst=%02x:%02x:%02x:%02x:%02x:%02x (direction unavailable)\n",
                      record->bytes[6], record->bytes[7], record->bytes[8],
                      record->bytes[9], record->bytes[10], record->bytes[11],
                      record->bytes[0], record->bytes[1], record->bytes[2],
                      record->bytes[3], record->bytes[4], record->bytes[5]);
    } else if (record->link_type == SN_PACKET_LINK_LINUX_SLL &&
               record->stored_length >= 16U) {
        size_t address_length =
            ((size_t)record->bytes[4] << 8) | record->bytes[5];

        (void)wprintw(history, "Linux-SLL packet type=%u local-link source=",
                      (unsigned int)(((unsigned int)record->bytes[0] << 8) |
                                     record->bytes[1]));
        if (address_length > 8U) {
            (void)waddstr(history, "invalid-length");
        } else {
            for (size_t index = 0U; index < address_length; ++index) {
                (void)wprintw(history, "%02x", record->bytes[6U + index]);
            }
        }
        (void)waddch(history, '\n');
    } else {
        (void)waddstr(history,
                      "Ethernet direction is not encoded in the capture header.\n");
    }

    parse_result = sn_packet_parse_link_ipv4(record->bytes, record->stored_length,
                                             record->link_type, &view);
    if (parse_result == SN_PACKET_OK && view.protocol == 6U &&
        view.transport_header_present && view.transport_length >= 20U) {
        char source[INET_ADDRSTRLEN] = "?";
        char destination[INET_ADDRSTRLEN] = "?";
        uint8_t flags = view.transport[13];
        bool has_flag = false;

        (void)inet_ntop(AF_INET, view.source_ipv4, source, sizeof(source));
        (void)inet_ntop(AF_INET, view.destination_ipv4, destination,
                        sizeof(destination));
        (void)wprintw(history,
                  "Packet claims: %s:%u -> %s:%u flags=0x%02x ns=%u [",
                      source,
                      (unsigned int)(((unsigned int)view.transport[0] << 8) |
                                     view.transport[1]),
                      destination,
                      (unsigned int)(((unsigned int)view.transport[2] << 8) |
                                     view.transport[3]), flags,
                      (unsigned int)(view.transport[12] & 0x01U));
        for (size_t index = 0U; index < sizeof(flag_names) / sizeof(flag_names[0]);
             ++index) {
            if ((flags & flag_names[index].mask) != 0U) {
                (void)wprintw(history, "%s%s", has_flag ? "|" : "",
                              flag_names[index].name);
                has_flag = true;
            }
        }
        if (!has_flag) {
            (void)waddstr(history, "none");
        }
        (void)waddstr(history, "]\n");
    }
    if (parse_result == SN_PACKET_OK) {
        struct sn_scan_observation scan;
        char scan_detail[320];

        if (sn_scan_classify(&view, &scan)) {
            (void)sn_scan_format_detail(&scan, scan_detail, sizeof(scan_detail));
            (void)wprintw(history, "%s\n", scan_detail);
        }
    }
    (void)waddstr(history,
                  "IP source is unauthenticated; link source is local-link metadata.\n");
    if (record->stored_length < record->captured_length) {
        (void)wprintw(history, "Hex dump limited to %zu of %zu captured bytes.\n",
                      record->stored_length, record->captured_length);
    }
    if (record->captured_length < record->wire_length) {
        (void)wprintw(history,
                      "Capture truncated: %zu of %zu wire bytes were recorded.\n",
                      record->captured_length, record->wire_length);
    }
    bool with_ascii = all_full_decode ||
                      (record->protocol == 6U &&
                       (record->endpoints[0].port == 23U ||
                        record->endpoints[1].port == 23U));
    (void)waddstr(history, with_ascii ?
        "Hex bytes include headers and payload; printable ASCII is shown at right.\n" :
        "Hex bytes include headers and payload; no ASCII rendering.\n");
    append_hex_rows(history, record->bytes, record->stored_length, with_ascii,
                    all_full_decode);
    (void)waddch(history, '\n');
}

void sn_ui_append_ssh_header_record(WINDOW *history,
                                    const struct sn_ssh_header_record *record)
{
    static const struct {
        uint8_t mask;
        const char *name;
    } flag_names[] = {
        {0x80U, "CWR"}, {0x40U, "ECE"}, {0x20U, "URG"},
        {0x10U, "ACK"}, {0x08U, "PSH"}, {0x04U, "RST"},
        {0x02U, "SYN"}, {0x01U, "FIN"}
    };
    struct sn_packet_view view;
    uint8_t adjusted_bytes[SN_MONITOR_SSH_HEADER_PACKET_CAPACITY];
    enum sn_packet_result parse_result;

    (void)wprintw(history,
                  "FULL DECODE #%llu %lld.%06ld captured=%zu wire=%zu stored=%zu link=%s\n",
                  (unsigned long long)record->sequence,
                  (long long)record->timestamp.tv_sec,
                  (long)record->timestamp.tv_usec,
                  record->captured_length, record->wire_length, record->stored_length,
                  record->link_type == SN_PACKET_LINK_ETHERNET ?
                      "Ethernet" : "Linux-SLL");
    if (record->link_type == SN_PACKET_LINK_ETHERNET &&
        record->stored_length >= 12U) {
        (void)wprintw(history,
                      "Local-link MAC src=%02x:%02x:%02x:%02x:%02x:%02x "
                      "dst=%02x:%02x:%02x:%02x:%02x:%02x (direction unavailable)\n",
                      record->bytes[6], record->bytes[7], record->bytes[8],
                      record->bytes[9], record->bytes[10], record->bytes[11],
                      record->bytes[0], record->bytes[1], record->bytes[2],
                      record->bytes[3], record->bytes[4], record->bytes[5]);
    } else if (record->link_type == SN_PACKET_LINK_LINUX_SLL &&
               record->stored_length >= 16U) {
        size_t address_length =
            ((size_t)record->bytes[4] << 8) | record->bytes[5];

        (void)wprintw(history, "Linux-SLL packet type=%u local-link source=",
                      (unsigned int)(((unsigned int)record->bytes[0] << 8) |
                                     record->bytes[1]));
        if (address_length > 8U) {
            (void)waddstr(history, "invalid-length");
        } else {
            for (size_t index = 0U; index < address_length; ++index) {
                (void)wprintw(history, "%02x", record->bytes[6U + index]);
            }
        }
        (void)waddch(history, '\n');
    } else {
        (void)waddstr(history,
                      "Ethernet direction is not encoded in the capture header.\n");
    }

    if (record->stored_length > sizeof(adjusted_bytes) ||
        record->ipv4_offset > record->stored_length ||
        record->ipv4_header_length > record->stored_length - record->ipv4_offset ||
        record->tcp_header_length > record->stored_length - record->ipv4_offset -
                                        record->ipv4_header_length ||
        record->ipv4_offset + record->ipv4_header_length +
                record->tcp_header_length != record->stored_length) {
        parse_result = SN_PACKET_MALFORMED;
    } else {
        size_t total_length = record->ipv4_header_length +
                              record->tcp_header_length;

        memcpy(adjusted_bytes, record->bytes, record->stored_length);
        adjusted_bytes[record->ipv4_offset + 2U] = (uint8_t)(total_length >> 8);
        adjusted_bytes[record->ipv4_offset + 3U] = (uint8_t)total_length;
        parse_result = sn_packet_parse_link_ipv4(adjusted_bytes,
                                                 record->stored_length,
                                                 record->link_type, &view);
    }
    if (parse_result == SN_PACKET_OK && view.protocol == 6U &&
        view.transport_header_present && view.transport_length >= 20U) {
        char source[INET_ADDRSTRLEN] = "?";
        char destination[INET_ADDRSTRLEN] = "?";
        uint8_t flags = view.transport[13];
        bool has_flag = false;

        (void)inet_ntop(AF_INET, view.source_ipv4, source, sizeof(source));
        (void)inet_ntop(AF_INET, view.destination_ipv4, destination,
                        sizeof(destination));
        (void)wprintw(history,
                      "Packet claims: %s:%u -> %s:%u flags=0x%02x ns=%u [",
                      source,
                      (unsigned int)(((unsigned int)view.transport[0] << 8) |
                                     view.transport[1]),
                      destination,
                      (unsigned int)(((unsigned int)view.transport[2] << 8) |
                                     view.transport[3]), flags,
                      (unsigned int)(view.transport[12] & 0x01U));
        for (size_t index = 0U;
             index < sizeof(flag_names) / sizeof(flag_names[0]); ++index) {
            if ((flags & flag_names[index].mask) != 0U) {
                (void)wprintw(history, "%s%s", has_flag ? "|" : "",
                              flag_names[index].name);
                has_flag = true;
            }
        }
        if (!has_flag) {
            (void)waddstr(history, "none");
        }
        (void)waddstr(history, "]\n");
    }
    (void)waddstr(history,
                  "IP source is unauthenticated; link source is local-link metadata.\n");
    if (record->captured_length < record->wire_length) {
        (void)wprintw(history,
                      "Capture truncated: %zu of %zu wire bytes were recorded.\n",
                      record->captured_length, record->wire_length);
    }
    (void)waddstr(history,
                  "Hex bytes include link, IPv4, and TCP headers only; "
                  "SSH payload is not stored or displayed.\n");
    append_hex_rows(history, record->bytes, record->stored_length, false, false);
    (void)waddch(history, '\n');
}

bool sn_ui_append_latest_full_decode(struct sn_monitor *monitor,
                                     const struct sn_flow *flow,
                                     WINDOW *history,
                                     uint64_t *seen_sequence)
{
    const struct sn_full_decode_record *latest = NULL;

    if (!sn_monitor_flow_has_hex_view(monitor, flow)) {
        return false;
    }
    for (size_t index = 0U; index < sn_monitor_full_decode_count(monitor); ++index) {
        const struct sn_full_decode_record *record =
            sn_monitor_full_decode_at(monitor, index);
        if (sn_ui_full_decode_matches_flow(record, flow)) {
            latest = record;
        }
    }
    if (latest == NULL) {
        if (*seen_sequence == 0U) {
            (void)wprintw(history,
                          "Full Decode: no recent valid %s packet is retained.\n"
                          "Malformed or truncated packets are not attached to flows.\n",
                          monitor->all_full_decode_enabled ? "flow" :
                          flow->scan_kinds != 0U ? "scan" :
                          flow->protocol == 17U ? "UDP/5353" : "TCP/23");
        }
        return false;
    }
    if (latest->sequence <= *seen_sequence) {
        return false;
    }
    sn_ui_append_full_decode_record(history, latest, monitor->all_full_decode_enabled);
    *seen_sequence = latest->sequence;
    return true;
}

bool sn_ui_append_latest_ssh_header(struct sn_monitor *monitor,
                                    const struct sn_flow *flow,
                                    WINDOW *history,
                                    uint64_t *seen_sequence)
{
    const struct sn_ssh_header_record *latest = NULL;
    const struct sn_ssh_header_record *latest_banner = NULL;
    const struct sn_ssh_header_record *latest_kex = NULL;

    if (monitor->all_full_decode_enabled || !monitor->ssh_header_view_enabled ||
        !sn_ui_flow_is_ssh(flow)) {
        return false;
    }
    for (size_t index = 0U; index < sn_monitor_ssh_header_count(monitor); ++index) {
        const struct sn_ssh_header_record *record =
            sn_monitor_ssh_header_at(monitor, index);
        if (sn_ui_ssh_header_matches_flow(record, flow)) {
            latest = record;
            if (record->ssh_identification[0] != '\0') {
                latest_banner = record;
            }
            if (record->ssh_kex_offer[0] != '\0') {
                latest_kex = record;
            }
        }
    }
    if (latest == NULL) {
        if (*seen_sequence == 0U) {
            (void)waddstr(history,
                          "SSH Header View: no recent valid TCP/22 packet is retained.\n"
                          "Malformed or truncated packets are not attached to flows.\n");
        }
        return false;
    }
    if (latest->sequence <= *seen_sequence) {
        return false;
    }
    sn_ui_append_ssh_header_record(history, latest);
    if (latest_banner != NULL) {
        const char *value = strstr(latest_banner->ssh_identification,
                                   "SSH identification=");
        if (value != NULL) {
            value += sizeof("SSH identification=") - 1U;
        } else {
            value = latest_banner->ssh_identification;
        }
        (void)wprintw(history, "SSH identification: %s\n", value);
    }
    if (latest_kex != NULL) {
        (void)wprintw(history, "SSH: %s\n", latest_kex->ssh_kex_offer);
    }
    *seen_sequence = latest->sequence;
    return true;
}
