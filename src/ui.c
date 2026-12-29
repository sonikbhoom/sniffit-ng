#include "sniffit_ng/ui.h"
#include "sniffit_ng/icmp_payload_view.h"
#include "sniffit_ng/scan_classify.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <curses.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

struct ui_detail_context {
    struct sn_monitor *monitor;
    const struct sn_network_info *network_info;
    const struct sn_ui_flow_filter *filter;
    const struct sn_ui_priority_port *priority_ports;
    size_t priority_count;
    const struct sn_flow **flows;
    size_t flow_count;
    size_t *selected;
    size_t *scroll_start;
    bool *show_stats;
    bool colors_enabled;
    bool recording_active;
    bool payload_inspection_active;
    bool *capture_polling;
    const char **capture_status;
    int history_top;
};

#define CTRL_L 12

enum {
    UI_DETAIL_HISTORY_LINES = 16384,
    UI_BACKGROUND_REFRESH_INTERVAL_NS = 1000000000U,
    UI_COLOR_SSH_TELNET = 1,
    UI_COLOR_LOCAL_ADDRESS
};

static bool initialize_ui_colors(void)
{
    short background = COLOR_BLACK;
    short priority_color = COLOR_RED;
    short local_address_color = COLOR_GREEN;

    if (!has_colors() || start_color() == ERR) {
        return false;
    }
    if (COLORS >= 256) {
        priority_color = 131;
        local_address_color = 65;
    }
    if (use_default_colors() != ERR) {
        background = -1;
    }
    return init_pair(UI_COLOR_SSH_TELNET, priority_color, background) != ERR &&
           init_pair(UI_COLOR_LOCAL_ADDRESS, local_address_color, background) != ERR;
}

static uint64_t monotonic_time_ns(void);

static size_t collect_flows(struct sn_monitor *monitor,
                            const struct sn_ui_flow_filter *filter,
                            const struct sn_flow **flows,
                            const struct sn_ui_priority_port *priority_ports,
                            size_t priority_count)
{
    size_t count = 0U;

    for (size_t index = 0U; index < SN_FLOW_TABLE_CAPACITY; ++index) {
        const struct sn_flow *flow = &monitor->flows.entries[index];
        if (flow->active && sn_ui_flow_matches(flow, filter)) {
            flows[count++] = flow;
        }
    }
    sn_ui_sort_flows_by_priority_and_recency(
        flows, count, priority_ports, priority_count,
        monotonic_time_ns(), UI_BACKGROUND_REFRESH_INTERVAL_NS);
    return count;
}

static const char *protocol_name(uint8_t protocol)
{
    switch (protocol) {
    case 6U:
        return "TCP";
    case 17U:
        return "UDP";
    case 1U:
        return "ICMP";
    case 2U:
        return "IGMP";
    case 47U:
        return "GRE";
    case 89U:
        return "OSPFv2";
    case 112U:
        return "VRRP";
    default:
        return "IP";
    }
}

static const char *format_flow_endpoint(const struct sn_flow_endpoint *endpoint,
                                         char *output,
                                         size_t output_capacity)
{
    if (endpoint->address_family == SN_ADDRESS_FAMILY_IPV6) {
        if (inet_ntop(AF_INET6, endpoint->ipv6, output, (socklen_t)output_capacity) != NULL) {
            return output;
        }
    } else if (inet_ntop(AF_INET, endpoint->ipv4, output, (socklen_t)output_capacity) != NULL) {
        return output;
    }
    (void)snprintf(output, output_capacity, "?");
    return output;
}

static const char *flow_port_text(const struct sn_flow *flow,
                                  size_t endpoint_index,
                                  char buffer[6])
{
    if ((flow->dns_session || flow->tls_session || flow->icmp_echo_session) &&
        flow->endpoints[endpoint_index].port == 0U) {
        return "*";
    }
    (void)snprintf(buffer, 6U, "%u",
                   (unsigned int)flow->endpoints[endpoint_index].port);
    return buffer;
}

static uint64_t monotonic_time_ns(void)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0) {
        return 0U;
    }
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

static void draw_filter_line(const struct sn_ui_flow_filter *filter)
{
    char source[INET_ADDRSTRLEN] = "All";
    char destination[INET_ADDRSTRLEN] = "All";
    char protocol[48] = "All";

    if (filter->protocol_enabled) {
        const char *name = protocol_name(filter->protocol);
        if (filter->protocol_port_first == 179U) {
            name = "BGP";
        } else if (filter->protocol_port_first == 67U) {
            name = "DHCPv4";
        }
        (void)snprintf(protocol, sizeof(protocol), "%s", name);
    } else if (filter->service_profile != SN_UI_SERVICE_GENERAL) {
        (void)snprintf(protocol, sizeof(protocol), "%s profile",
                       sn_ui_service_profile_name(filter->service_profile));
    } else if (filter->hidden_protocol_count > 0U && !filter->show_all_protocols) {
        size_t used = (size_t)snprintf(protocol, sizeof(protocol), "All (hiding");
        for (size_t index = 0U; index < filter->hidden_protocol_count &&
                                used < sizeof(protocol); ++index) {
            used += (size_t)snprintf(protocol + used, sizeof(protocol) - used, " %s",
                                     protocol_name(filter->hidden_protocols[index]));
        }
        if (used < sizeof(protocol) - 1U) {
            protocol[used] = ')';
            protocol[used + 1U] = '\0';
        }
    }

    if (filter->source_ip_enabled) {
        (void)inet_ntop(AF_INET, filter->source_ip, source, sizeof(source));
    }
    if (filter->destination_ip_enabled) {
        (void)inet_ntop(AF_INET, filter->destination_ip, destination, sizeof(destination));
    }
    mvprintw(LINES - 2, 0, "Source: %.15s:%s%u  Destination: %.15s:%s%u  Protocol: %s",
             source,
             filter->source_port_enabled ? "" : "All/",
             filter->source_port_enabled ? filter->source_port : 0U,
             destination,
             filter->destination_port_enabled ? "" : "All/",
             filter->destination_port_enabled ? filter->destination_port : 0U,
             protocol);
    clrtoeol();
}

static void draw_title_line(const char *title,
                            size_t local_address_start,
                            size_t local_address_length,
                            bool colors_enabled)
{
    size_t visible_length = COLS > 1 ? (size_t)(COLS - 1) : 0U;

    attron(A_BOLD);
    if (!colors_enabled || local_address_start == SIZE_MAX ||
        local_address_start >= visible_length || local_address_length == 0U) {
        mvaddnstr(0, 0, title, (int)visible_length);
    } else {
        size_t prefix_length = local_address_start;
        size_t address_length = local_address_length;
        size_t suffix_start;

        if (address_length > visible_length - local_address_start) {
            address_length = visible_length - local_address_start;
        }
        if (prefix_length > 0U) {
            mvaddnstr(0, 0, title, (int)prefix_length);
        }
        attroff(A_BOLD);
        attrset(COLOR_PAIR(UI_COLOR_LOCAL_ADDRESS));
        mvaddnstr(0, (int)local_address_start, title + local_address_start,
                  (int)address_length);
        attrset(A_BOLD);
        suffix_start = local_address_start + local_address_length;
        if (suffix_start < visible_length) {
            mvaddnstr(0, (int)suffix_start, title + suffix_start,
                      (int)(visible_length - suffix_start));
        }
    }
    attroff(A_BOLD);
}

static void draw_screen(struct sn_monitor *monitor,
                        const struct sn_network_info *network_info,
                        const struct sn_ui_flow_filter *filter,
                        const struct sn_flow **flows,
                        const struct sn_ui_priority_port *priority_ports,
                        size_t priority_count,
                        size_t flow_count,
                        size_t selected,
                        size_t scroll_start,
                        bool show_stats,
                        bool recording_active,
                        bool payload_inspection_active,
                        const char *capture_status,
                        bool colors_enabled,
                        bool defer_refresh)
{
    char title[256] = "Sniffit NG | Network monitor";
    size_t local_address_start = SIZE_MAX;
    size_t local_address_length = 0U;
    uint8_t local_ipv4[4];
    bool have_local_ipv4 = network_info != NULL &&
        inet_pton(AF_INET, network_info->local_ipv4, local_ipv4) == 1;
    size_t title_length;
    size_t visible_rows;

    if (monitor->full_decode_enabled || monitor->mdns_full_decode_enabled ||
        monitor->all_full_decode_enabled) {
        (void)snprintf(title, sizeof(title),
                       "Sniffit NG | FULL DECODE");
    }
    erase();
    if (COLS < 80 || LINES < 18) {
        if (scroll_start > flow_count) {
            scroll_start = flow_count;
        }
        mvaddnstr(0, 0, "Sniffit NG | COMPACT", COLS - 1);
        mvaddnstr(1, 0, "PROTO  ENDPOINTS                         PKTS",
                  COLS - 1);
        visible_rows = (size_t)(LINES > 4 ? LINES - 4 : 1);
        if (visible_rows > flow_count - scroll_start) {
            visible_rows = flow_count - scroll_start;
        }
        for (size_t row = 0U; row < visible_rows; ++row) {
            const struct sn_flow *flow = flows[scroll_start + row];
            char endpoint_a[INET6_ADDRSTRLEN] = "?";
            char endpoint_b[INET6_ADDRSTRLEN] = "?";
            char marker[3];
            bool priority_flow = sn_ui_flow_is_priority(
                flow, priority_ports, priority_count);
            bool local_flow = have_local_ipv4 &&
                (memcmp(flow->endpoints[0].ipv4, local_ipv4,
                        sizeof(local_ipv4)) == 0 ||
                 memcmp(flow->endpoints[1].ipv4, local_ipv4,
                        sizeof(local_ipv4)) == 0);

            sn_ui_format_flow_marker(priority_flow, local_flow,
                                     marker, sizeof(marker));
            (void)format_flow_endpoint(&flow->endpoints[0], endpoint_a,
                                       sizeof(endpoint_a));
            (void)format_flow_endpoint(&flow->endpoints[1], endpoint_b,
                                       sizeof(endpoint_b));
            mvprintw((int)row + 2, 0, "%s%-5.5s  %.18s<->%.18s  %llu/%llu",
                     marker, protocol_name(flow->protocol), endpoint_a,
                     endpoint_b, (unsigned long long)flow->packets[0],
                     (unsigned long long)flow->packets[1]);
            clrtoeol();
        }
        if (visible_rows == 0U) {
            mvaddnstr(2, 0, flow_count == 0U ?
                      "No connections seen yet." : "No connections match filters.",
                      COLS - 1);
        }
        mvaddnstr(LINES - 1, 0,
                  "j/k move  Enter details  q quit", COLS - 1);
        if (defer_refresh) {
            (void)wnoutrefresh(stdscr);
        } else {
            (void)refresh();
        }
        return;
    }

    title_length = strlen(title);
    if (network_info != NULL && network_info->interface_name[0] != '\0') {
        if (network_info->local_ipv4[0] != '\0') {
            (void)snprintf(title + title_length, sizeof(title) - title_length,
                           " | %s ", network_info->interface_name);
            local_address_start = strlen(title);
            local_address_length = strlen(network_info->local_ipv4);
            title_length = local_address_start;
            (void)snprintf(title + title_length, sizeof(title) - title_length,
                           "%s", network_info->local_ipv4);
        } else {
            (void)snprintf(title + title_length, sizeof(title) - title_length,
                           " | %s", network_info->interface_name);
        }
        if (network_info->external_ipv4[0] != '\0') {
            title_length = strlen(title);
            (void)snprintf(title + title_length, sizeof(title) - title_length,
                           " (external %s)", network_info->external_ipv4);
        }
    }
    title_length = strlen(title);
    if (recording_active) {
        (void)snprintf(title + title_length, sizeof(title) - title_length,
                       " | RECORDING ACTIVE");
    }
    title_length = strlen(title);
    if (payload_inspection_active) {
        (void)snprintf(title + title_length, sizeof(title) - title_length,
                       " | PAYLOAD DISPLAY ENABLED");
    }
    draw_title_line(title, local_address_start, local_address_length,
                    colors_enabled);
    mvprintw(1, 0, "%-7s %-15s:%-5s <-> %-15s:%-5s %s",
             "MARKER", "ENDPOINT A", "PORT", "ENDPOINT B", "PORT",
             "PACKETS A>B/B>A");
    mvhline(2, 0, ACS_HLINE, COLS);

    visible_rows = (size_t)(LINES - (show_stats ? 14 : 5));
    if (scroll_start > flow_count) {
        scroll_start = flow_count;
    }
    if (visible_rows > flow_count - scroll_start) {
        visible_rows = flow_count - scroll_start;
    }
    for (size_t row = 0U; row < visible_rows; ++row) {
        char endpoint_a[INET_ADDRSTRLEN] = "?";
        char endpoint_b[INET_ADDRSTRLEN] = "?";
        char endpoint_a_port[6];
        char endpoint_b_port[6];
        size_t flow_index = scroll_start + row;
        const struct sn_flow *flow = flows[flow_index];
        bool priority_flow = sn_ui_flow_is_priority(
            flow, priority_ports, priority_count);
        bool endpoint_a_is_local = have_local_ipv4 &&
            memcmp(flow->endpoints[0].ipv4, local_ipv4, sizeof(local_ipv4)) == 0;
        bool endpoint_b_is_local = have_local_ipv4 &&
            memcmp(flow->endpoints[1].ipv4, local_ipv4, sizeof(local_ipv4)) == 0;
        bool selected_flow = flow_index == selected;
        bool apply_flow_colors = colors_enabled && !selected_flow;
        attr_t row_attributes = selected_flow ? A_REVERSE : A_NORMAL;
        attr_t priority_attributes = colors_enabled && priority_flow ?
            COLOR_PAIR(UI_COLOR_SSH_TELNET) : 0;
        attr_t session_attributes = row_attributes |
            priority_attributes;

        (void)format_flow_endpoint(&flow->endpoints[0], endpoint_a, sizeof(endpoint_a));
        if (flow->icmp_echo_session) {
            (void)snprintf(endpoint_b, sizeof(endpoint_b), "*");
        } else {
            (void)format_flow_endpoint(&flow->endpoints[1], endpoint_b, sizeof(endpoint_b));
        }
        char marker[3];
        sn_ui_format_flow_marker(priority_flow,
                                 endpoint_a_is_local || endpoint_b_is_local,
                                 marker, sizeof(marker));
        attrset(session_attributes);
        mvprintw((int)row + 3, 0, "%-2.2s %-5.5s ", marker,
                 protocol_name(flow->protocol));
        attrset(row_attributes | (priority_flow ? priority_attributes :
                 (apply_flow_colors && endpoint_a_is_local ?
                  COLOR_PAIR(UI_COLOR_LOCAL_ADDRESS) : 0)));
        printw("%-15s", endpoint_a);
        attrset(session_attributes);
        printw(":%-5s <-> ", flow_port_text(flow, 0U, endpoint_a_port));
        attrset(row_attributes | (priority_flow ? priority_attributes :
                 (apply_flow_colors && endpoint_b_is_local ?
                  COLOR_PAIR(UI_COLOR_LOCAL_ADDRESS) : 0)));
        printw("%-15s", endpoint_b);
        attrset(session_attributes);
        printw(":%-5s %8llu/%-8llu",
               flow_port_text(flow, 1U, endpoint_b_port),
               (unsigned long long)flow->packets[0],
               (unsigned long long)flow->packets[1]);
        attrset(A_NORMAL);
        clrtoeol();
    }
    if (visible_rows == 0U) {
        mvaddstr(3, 0, flow_count == 0U ? "No connections seen yet." :
                                          "No connections match these filters.");
    }

    if (show_stats) {
        int stats_row = LINES - 11;
        mvhline(stats_row - 1, 0, ACS_HLINE, COLS);
        mvprintw(stats_row, 0, "Packet totals: IP %llu  TCP %llu  UDP %llu  ICMP %llu",
                 (unsigned long long)monitor->stats.ipv4_packets,
                 (unsigned long long)monitor->stats.tcp_packets,
                 (unsigned long long)monitor->stats.udp_packets,
                 (unsigned long long)monitor->stats.icmp_packets);
        mvprintw(stats_row + 1, 0, "Packet totals: IGMP %llu  VRRP %llu",
                 (unsigned long long)monitor->stats.igmp_packets,
                 (unsigned long long)monitor->stats.vrrp_packets);
        mvprintw(stats_row + 2, 0, "Byte totals: TCP %llu  UDP %llu",
                 (unsigned long long)monitor->stats.tcp_bytes,
                 (unsigned long long)monitor->stats.udp_bytes);
        mvprintw(stats_row + 3, 0, "Truncated: %llu  Malformed: %llu  Unsupported: %llu  Dropped UI events: %llu",
                 (unsigned long long)monitor->stats.truncated_packets,
                 (unsigned long long)monitor->stats.malformed_packets,
                 (unsigned long long)monitor->stats.unsupported_packets,
                 (unsigned long long)monitor->stats.dropped_events);
    }

    draw_filter_line(filter);
    attron(A_REVERSE);
    if (capture_status != NULL) {
        mvaddnstr(LINES - 1, 0, capture_status, COLS - 1);
    } else {
        mvaddstr(LINES - 1, 0,
             " j/k move  1-5 filter  f/F focus  Enter details  n stats  r reset  q quit ");
    }
    clrtoeol();
    attroff(A_REVERSE);
    if (defer_refresh) {
        (void)wnoutrefresh(stdscr);
    } else {
        (void)refresh();
    }
}

static bool read_line(const char *prompt, char *buffer, size_t capacity,
                      int input_timeout_ms)
{
    size_t maximum;

    if (capacity < 2U || capacity > (size_t)INT32_MAX) {
        return false;
    }
    maximum = capacity - 1U;
    echo();
    curs_set(1);
    move(LINES - 2, 0);
    clrtoeol();
    mvaddstr(LINES - 2, 0, prompt);
    refresh();
    wtimeout(stdscr, -1);
    int result = getnstr(buffer, (int)maximum);
    wtimeout(stdscr, input_timeout_ms);
    noecho();
    curs_set(0);
    return result != ERR;
}

static void set_ip_filter(const char *prompt, bool *enabled, uint8_t address[4],
                          int input_timeout_ms)
{
    char input[64] = {0};

    if (!read_line(prompt, input, sizeof(input), input_timeout_ms)) {
        return;
    }
    if (strcasecmp(input, "all") == 0 || input[0] == '\0') {
        *enabled = false;
    } else if (inet_pton(AF_INET, input, address) == 1) {
        *enabled = true;
    }
}

static void set_port_filter(const char *prompt, bool *enabled, uint16_t *port,
                            int input_timeout_ms)
{
    char input[32] = {0};
    char *end = NULL;
    unsigned long value;

    if (!read_line(prompt, input, sizeof(input), input_timeout_ms)) {
        return;
    }
    if (input[0] == '\0') {
        return;
    }
    value = strtoul(input, &end, 10);
    if (end == input || *end != '\0' || value > UINT16_MAX) {
        return;
    }
    *port = (uint16_t)value;
    *enabled = value != 0UL;
}

static void set_protocol_filter(const char *prompt, struct sn_ui_flow_filter *filter,
                                int input_timeout_ms)
{
    char input[32] = {0};
    uint8_t protocol = 0U;
    uint16_t first = 0U;
    uint16_t last = 0U;

    if (!read_line(prompt, input, sizeof(input), input_timeout_ms)) {
        return;
    }
    if (input[0] == '\0' || strcasecmp(input, "all") == 0) {
        filter->protocol_enabled = false;
        filter->show_all_protocols = true;
        return;
    }
    if (strcasecmp(input, "bgp") == 0) {
        protocol = 6U;
        first = last = 179U;
    } else if (strcasecmp(input, "dhcp4") == 0) {
        protocol = 17U;
        first = 67U;
        last = 68U;
    } else if (strcasecmp(input, "gre") == 0) {
        protocol = 47U;
    } else if (strcasecmp(input, "ospf2") == 0) {
        protocol = 89U;
    } else if (!sn_config_protocol_from_name(input, &protocol)) {
        return;
    }
    filter->protocol = protocol;
    filter->protocol_port_first = first;
    filter->protocol_port_last = last;
    filter->protocol_enabled = true;
    filter->show_all_protocols = false;
}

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

static bool same_flow_identity(const struct sn_flow *left, const struct sn_flow *right)
{
    return left->protocol == right->protocol &&
           left->dns_session == right->dns_session &&
           left->icmp_echo_session == right->icmp_echo_session &&
           same_flow_endpoint(&left->endpoints[0], &right->endpoints[0]) &&
           same_flow_endpoint(&left->endpoints[1], &right->endpoints[1]);
}

static void discard_monitor_events(struct sn_monitor *monitor)
{
    struct sn_monitor_event event;

    while (sn_monitor_next_event(monitor, &event)) {
    }
}

static void append_icmp_sample(WINDOW *history,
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

static void append_decode_record(WINDOW *history,
                                 const struct sn_packet_decode_record *record)
{
    if (record != NULL && record->text[0] != '\0' &&
        !append_ssh_header_dump(history, record->text)) {
        (void)wprintw(history, "%s\n\n", record->text);
    }
}

static bool full_decode_record_matches_flow(
    const struct sn_full_decode_record *record,
    const struct sn_flow *flow)
{
    return record != NULL && record->active && flow != NULL &&
           record->protocol == flow->protocol &&
           same_flow_endpoint(&record->endpoints[0], &flow->endpoints[0]) &&
           same_flow_endpoint(&record->endpoints[1], &flow->endpoints[1]);
}

static bool ssh_header_record_matches_flow(
    const struct sn_ssh_header_record *record,
    const struct sn_flow *flow)
{
    return record != NULL && record->active && flow != NULL &&
           flow->protocol == 6U && record->endpoints[0].port == flow->endpoints[0].port &&
           record->endpoints[1].port == flow->endpoints[1].port &&
           memcmp(record->endpoints[0].ipv4, flow->endpoints[0].ipv4, 4U) == 0 &&
           memcmp(record->endpoints[1].ipv4, flow->endpoints[1].ipv4, 4U) == 0;
}

static bool flow_is_ssh(const struct sn_flow *flow)
{
    return flow != NULL && flow->protocol == 6U &&
           (flow->endpoints[0].port == 22U || flow->endpoints[1].port == 22U);
}

static void append_full_decode_record(WINDOW *history,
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

static void append_ssh_header_record(WINDOW *history,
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

static bool append_latest_full_decode(struct sn_monitor *monitor,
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
        if (full_decode_record_matches_flow(record, flow)) {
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
    append_full_decode_record(history, latest, monitor->all_full_decode_enabled);
    *seen_sequence = latest->sequence;
    return true;
}

static bool append_latest_ssh_header(struct sn_monitor *monitor,
                                     const struct sn_flow *flow,
                                     WINDOW *history,
                                     uint64_t *seen_sequence)
{
    const struct sn_ssh_header_record *latest = NULL;
    const struct sn_ssh_header_record *latest_banner = NULL;
    const struct sn_ssh_header_record *latest_kex = NULL;

    if (monitor->all_full_decode_enabled || !monitor->ssh_header_view_enabled ||
        !flow_is_ssh(flow)) {
        return false;
    }
    for (size_t index = 0U; index < sn_monitor_ssh_header_count(monitor); ++index) {
        const struct sn_ssh_header_record *record =
            sn_monitor_ssh_header_at(monitor, index);
        if (ssh_header_record_matches_flow(record, flow)) {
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
    append_ssh_header_record(history, latest);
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

static void refresh_detail_panel(WINDOW *panel, WINDOW *history, int panel_x,
                                 int requested_top)
{
    int history_height = LINES - 13;
    int latest_line = getcury(history);
    int max_top = latest_line >= history_height ?
        latest_line - history_height + 1 : 0;
    int top_line = requested_top < 0 || requested_top > max_top ? max_top : requested_top;

    (void)wnoutrefresh(panel);
    (void)prefresh(history, top_line, 0, 10, panel_x + 2, LINES - 4, COLS - 3);
}

static void draw_security_advisory(WINDOW *panel, const struct sn_flow *flow)
{
    int available_width = getmaxx(panel) - 4;
    const char *remaining = flow->security_advisory;

    for (int row = 7; row < 10; ++row) {
        (void)mvwhline(panel, row, 2, ' ', available_width);
    }
    if (remaining[0] == '\0' || available_width <= 0) {
        return;
    }
    for (int row = 7; row < 10 && remaining[0] != '\0'; ++row) {
        size_t remaining_length = strlen(remaining);
        size_t line_length = remaining_length < (size_t)available_width ?
            remaining_length : (size_t)available_width;

        if (line_length < remaining_length) {
            size_t split = line_length;

            while (split > 0U && remaining[split - 1U] != ' ') {
                --split;
            }
            if (split > 0U) {
                line_length = split - 1U;
            }
        }
        if (line_length == 0U) {
            line_length = remaining_length < (size_t)available_width ?
                remaining_length : (size_t)available_width;
        }
        (void)mvwaddnstr(panel, row, 2, remaining, (int)line_length);
        remaining += line_length;
        while (*remaining == ' ') {
            ++remaining;
        }
    }
}

static void append_matching_events(struct sn_monitor *monitor,
                                   const struct sn_flow *identity,
                                   WINDOW *panel,
                                   WINDOW *history,
                                   bool payload_inspection_active,
                                   size_t *seen_count,
                                   size_t *seen_next,
                                   size_t *seen_decode_count,
                                   size_t *seen_decode_next,
                                   uint64_t *seen_full_decode_sequence,
                                   int panel_x,
                                   int history_top)
{
    struct sn_monitor_event event;
    bool changed = false;

    while (sn_monitor_next_event(monitor, &event)) {
        const struct sn_flow *updated = &event.flow;

        if (!same_flow_identity(updated, identity)) {
            continue;
        }
        (void)mvwprintw(panel, 5, 2, "Packets A>B/B>A: %llu/%llu",
                        (unsigned long long)updated->packets[0],
                        (unsigned long long)updated->packets[1]);
        (void)mvwprintw(panel, 6, 2, "Bytes A>B/B>A: %llu/%llu",
                        (unsigned long long)updated->bytes[0],
                        (unsigned long long)updated->bytes[1]);
        draw_security_advisory(panel, updated);

        if (updated->decode_history_count > 0U &&
            (updated->decode_history_count != *seen_decode_count ||
             updated->decode_history_next != *seen_decode_next)) {
            const struct sn_packet_decode_record *record =
                sn_flow_decode_history_at(updated, updated->decode_history_count - 1U);
            append_decode_record(history, record);
            *seen_decode_count = updated->decode_history_count;
            *seen_decode_next = updated->decode_history_next;
            changed = true;
        }

        if (payload_inspection_active &&
            (updated->icmp_history_count != *seen_count ||
             updated->icmp_history_next != *seen_next)) {
            const struct sn_icmp_echo_sample *sample =
                sn_flow_icmp_history_at(updated, updated->icmp_history_count - 1U);
            if (sample != NULL) {
                append_icmp_sample(history, sample, getmaxx(history));
                *seen_count = updated->icmp_history_count;
                *seen_next = updated->icmp_history_next;
                changed = true;
            }
        }
        if (sn_monitor_flow_has_hex_view(monitor, identity) ||
            (monitor->ssh_header_view_enabled && flow_is_ssh(identity))) {
            const struct sn_full_decode_record *latest_full = NULL;
            const struct sn_ssh_header_record *latest_ssh = NULL;
            const struct sn_flow *current_flow = NULL;

            for (size_t index = 0U; index < SN_FLOW_TABLE_CAPACITY; ++index) {
                const struct sn_flow *candidate = &monitor->flows.entries[index];

                if (candidate->active && same_flow_identity(candidate, identity)) {
                    current_flow = candidate;
                    break;
                }
            }
            if (sn_monitor_flow_has_hex_view(monitor, identity)) {
                for (size_t index = 0U;
                     index < sn_monitor_full_decode_count(monitor); ++index) {
                    const struct sn_full_decode_record *record =
                        sn_monitor_full_decode_at(monitor, index);

                    if (full_decode_record_matches_flow(record, identity)) {
                        latest_full = record;
                    }
                }
            } else {
                for (size_t index = 0U;
                     index < sn_monitor_ssh_header_count(monitor); ++index) {
                    const struct sn_ssh_header_record *record =
                        sn_monitor_ssh_header_at(monitor, index);

                    if (ssh_header_record_matches_flow(record, identity)) {
                        latest_ssh = record;
                    }
                }
            }
            if (((latest_full != NULL &&
                  latest_full->sequence > *seen_full_decode_sequence) ||
                 (latest_ssh != NULL &&
                  latest_ssh->sequence > *seen_full_decode_sequence)) &&
                current_flow != NULL) {
                (void)werase(history);
                for (size_t index = 0U; index < current_flow->decode_history_count; ++index) {
                    append_decode_record(history,
                                         sn_flow_decode_history_at(current_flow, index));
                }
                if (latest_full != NULL) {
                    append_full_decode_record(history, latest_full,
                                              monitor->all_full_decode_enabled);
                    *seen_full_decode_sequence = latest_full->sequence;
                } else {
                    append_ssh_header_record(history, latest_ssh);
                    *seen_full_decode_sequence = latest_ssh->sequence;
                }
                changed = true;
            }
        }
    }
    if (changed) {
        refresh_detail_panel(panel, history, panel_x, history_top);
    } else {
        (void)wnoutrefresh(panel);
        (void)doupdate();
    }
}

static void draw_detail_contents(struct ui_detail_context *context,
                                 const struct sn_flow *flow,
                                 WINDOW *panel,
                                 WINDOW *history,
                                 int panel_x,
                                 size_t *seen_count,
                                 size_t *seen_next,
                                 size_t *seen_decode_count,
                                 size_t *seen_decode_next,
                                 uint64_t *seen_full_decode_sequence,
                                 bool load_history)
{
    char endpoint_a_port[6];
    char endpoint_b_port[6];
    char service_a_name[40];
    char service_b_name[40];
    const char *service_a = flow->dns_session && flow->endpoints[0].port == 0U ?
        "DNS client" : sn_ui_resolve_service_name(flow->protocol, flow->endpoints[0].port,
                                                  service_a_name, sizeof(service_a_name)) ?
            service_a_name : "unknown";
    const char *service_b = flow->dns_session && flow->endpoints[1].port == 0U ?
        "DNS client" : sn_ui_resolve_service_name(flow->protocol, flow->endpoints[1].port,
                                                  service_b_name, sizeof(service_b_name)) ?
            service_b_name : "unknown";

    if (load_history) {
        (void)werase(history);
        *seen_count = flow->icmp_history_count;
        *seen_next = flow->icmp_history_next;
        *seen_decode_count = flow->decode_history_count;
        *seen_decode_next = flow->decode_history_next;
        *seen_full_decode_sequence = 0U;
    }
    (void)werase(panel);
    (void)box(panel, 0, 0);
    if (flow->icmp_echo_session) {
        (void)mvwprintw(panel, 1, 2, "ICMP ECHO session | local host <-> ping targets");
    } else if (context->monitor->flows.scan_decode && flow->scan_kinds != 0U) {
        char kinds[96];

        (void)sn_scan_format_kinds(flow->scan_kinds, kinds, sizeof(kinds));
        (void)mvwprintw(panel, 1, 2, "%s flow | SCAN %s%s", protocol_name(flow->protocol),
                        kinds,
                        sn_monitor_flow_has_hex_view(context->monitor, flow) ?
                            " | FULL HEX" : "");
    } else {
        (void)mvwprintw(panel, 1, 2, "%s%s flow%s", protocol_name(flow->protocol),
                        flow->dns_session ? " DNS" :
                        flow->tls_session ? " TLS" : "",
                        flow->tcp_syn_only_no_payload ?
                            " | SYN ONLY / NO PAYLOAD" :
                        sn_monitor_flow_has_hex_view(context->monitor, flow) ?
                            " | FULL HEX" :
                        context->monitor->ssh_header_view_enabled && flow_is_ssh(flow) ?
                            " | SSH HEADER VIEW" : "");
    }
    char endpoint_a_text[INET6_ADDRSTRLEN] = "?";
    char endpoint_b_text[INET6_ADDRSTRLEN] = "?";
    (void)format_flow_endpoint(&flow->endpoints[0], endpoint_a_text,
                               sizeof(endpoint_a_text));
    (void)format_flow_endpoint(&flow->endpoints[1], endpoint_b_text,
                               sizeof(endpoint_b_text));
    (void)mvwprintw(panel, 2, 2, "A %s:%s",
                    endpoint_a_text,
                    flow_port_text(flow, 0U, endpoint_a_port));
    if (flow->icmp_echo_session) {
        (void)mvwprintw(panel, 3, 2, "B *:*");
    } else {
        (void)mvwprintw(panel, 3, 2, "B %s:%s",
                        endpoint_b_text,
                        flow_port_text(flow, 1U, endpoint_b_port));
    }
    (void)mvwprintw(panel, 4, 2, "Services A/B: %s / %s",
                    service_a, service_b);
    (void)mvwprintw(panel, 5, 2, "Packets A>B/B>A: %llu/%llu",
                    (unsigned long long)flow->packets[0],
                    (unsigned long long)flow->packets[1]);
    (void)mvwprintw(panel, 6, 2, "Bytes A>B/B>A: %llu/%llu",
                    (unsigned long long)flow->bytes[0],
                    (unsigned long long)flow->bytes[1]);
    draw_security_advisory(panel, flow);
    (void)mvwprintw(panel, LINES - 2, 2, "Traffic: %s", protocol_name(flow->protocol));

    if (!load_history) {
        return;
    }
    for (size_t index = 0U; index < flow->decode_history_count; ++index) {
        append_decode_record(history, sn_flow_decode_history_at(flow, index));
    }
    if (load_history) {
        (void)append_latest_full_decode(context->monitor, flow, history,
                                        seen_full_decode_sequence);
        (void)append_latest_ssh_header(context->monitor, flow, history,
                                       seen_full_decode_sequence);
    }
    if (flow->protocol == 1U && context->payload_inspection_active) {
        for (size_t index = 0U; index < flow->icmp_history_count; ++index) {
            const struct sn_icmp_echo_sample *sample =
                sn_flow_icmp_history_at(flow, index);
            if (sample != NULL) {
                append_icmp_sample(history, sample, getmaxx(history));
            }
        }
        if (flow->icmp_history_count == 0U) {
            (void)waddstr(history, "Waiting for ICMP Echo packets...\n");
        }
    } else if (flow->protocol == 1U &&
               !sn_monitor_flow_has_hex_view(context->monitor, flow)) {
        (void)waddstr(history,
                       "ICMP payload inspection is disabled.\n"
                       "Enable --inspect-payloads and add the acknowledged config comment.\n"
                       "No payload bytes are retained.\n");
    } else if (flow->decode_history_count == 0U) {
        (void)waddstr(history, "No protocol summary is available for this flow.\n");
        if (!sn_monitor_flow_has_hex_view(context->monitor, flow)) {
            (void)waddstr(history, "Payload bytes are hidden.\n");
        }
    }
    refresh_detail_panel(panel, history, panel_x, context->history_top);
}

static void redraw_detail_background(struct ui_detail_context *context,
                                     const struct sn_flow *preferred_flow)
{
    size_t visible_rows = LINES > (*context->show_stats ? 14 : 5) ?
        (size_t)(LINES - (*context->show_stats ? 14 : 5)) : 1U;

    context->flow_count = collect_flows(context->monitor, context->filter,
                                        context->flows, context->priority_ports,
                                        context->priority_count);
    if (context->flow_count == 0U) {
        return;
    }
    if (preferred_flow != NULL) {
        for (size_t index = 0U; index < context->flow_count; ++index) {
            if (same_flow_identity(context->flows[index], preferred_flow)) {
                *context->selected = index;
                break;
            }
        }
    }
    if (*context->selected >= context->flow_count) {
        *context->selected = context->flow_count - 1U;
    }
    *context->scroll_start = sn_ui_window_start(context->flow_count,
                                                 *context->selected,
                                                 visible_rows,
                                                 *context->scroll_start);
}

static void draw_detail_background(struct ui_detail_context *context)
{
    draw_screen(context->monitor, context->network_info, context->filter, context->flows,
                context->priority_ports, context->priority_count,
                context->flow_count, *context->selected, *context->scroll_start,
                *context->show_stats, context->recording_active,
                context->payload_inspection_active, *context->capture_status,
                context->colors_enabled, true);
}

static void show_details(struct ui_detail_context *context,
                         sn_ui_poll_callback poll_capture,
                         void *poll_context)
{
    struct sn_flow identity = *context->flows[*context->selected];
    int panel_x = COLS * 2 / 5;
    int panel_width = COLS - panel_x;
    int history_width = panel_width - 4;
    size_t seen_count = 0U;
    size_t seen_next = 0U;
    size_t seen_decode_count = 0U;
    size_t seen_decode_next = 0U;
    uint64_t seen_full_decode_sequence = 0U;
    uint64_t last_background_refresh_ns = monotonic_time_ns();
    WINDOW *panel = newwin(LINES, panel_width, 0, panel_x);
    WINDOW *history = newpad(UI_DETAIL_HISTORY_LINES, history_width);
    int key;

    if (panel == NULL || history == NULL) {
        if (panel != NULL) {
            delwin(panel);
        }
        if (history != NULL) {
            delwin(history);
        }
        return;
    }
    (void)scrollok(history, true);
    (void)idlok(history, true);
    context->history_top = -1;
    draw_detail_contents(context, &identity, panel, history, panel_x,
                         &seen_count, &seen_next,
                         &seen_decode_count, &seen_decode_next,
                         &seen_full_decode_sequence, true);

    for (;;) {
        key = getch();
        if (key == ERR) {
            if (*context->capture_polling) {
                enum sn_ui_poll_result result = poll_capture(poll_context,
                                                             context->capture_status);
                if (result == SN_UI_POLL_STOPPED) {
                    *context->capture_polling = false;
                } else if (result == SN_UI_POLL_UPDATED) {
                    append_matching_events(context->monitor, &identity, panel, history,
                                           context->payload_inspection_active,
                                           &seen_count, &seen_next,
                                           &seen_decode_count, &seen_decode_next,
                                           &seen_full_decode_sequence, panel_x,
                                           context->history_top);
                }
                if (*context->capture_polling) {
                    uint64_t now_ns = monotonic_time_ns();
                    if (now_ns - last_background_refresh_ns >=
                        UI_BACKGROUND_REFRESH_INTERVAL_NS) {
                        redraw_detail_background(context, &identity);
                        draw_detail_background(context);
                        if (context->flow_count > 0U) {
                            const struct sn_flow *highlighted =
                                context->flows[*context->selected];
                            bool focus_changed =
                                !same_flow_identity(&identity, highlighted);

                            identity = *highlighted;
                            if (focus_changed) {
                                context->history_top = -1;
                            }
                            draw_detail_contents(context, &identity, panel, history,
                                                 panel_x, &seen_count, &seen_next,
                                                 &seen_decode_count, &seen_decode_next,
                                                 &seen_full_decode_sequence,
                                                 focus_changed);
                            refresh_detail_panel(panel, history, panel_x,
                                                 context->history_top);
                        }
                        last_background_refresh_ns = now_ns;
                    }
                }
            }
            continue;
        }
        if (key == CTRL_L) {
            (void)clearok(curscr, TRUE);
            (void)clearok(panel, TRUE);
            (void)clearok(history, TRUE);
            redraw_detail_background(context, &identity);
            draw_detail_background(context);
            draw_detail_contents(context, &identity, panel, history, panel_x,
                                 &seen_count, &seen_next,
                                 &seen_decode_count, &seen_decode_next,
                                 &seen_full_decode_sequence, false);
            refresh_detail_panel(panel, history, panel_x, context->history_top);
            last_background_refresh_ns = monotonic_time_ns();
            continue;
        }
        if (key == KEY_RESIZE) {
            (void)resize_term(0, 0);
            panel_x = COLS * 2 / 5;
            panel_width = COLS - panel_x;
            history_width = panel_width - 4;
            (void)wresize(panel, LINES, panel_width);
            (void)mvwin(panel, 0, panel_x);
            (void)wresize(history, UI_DETAIL_HISTORY_LINES, history_width);
            draw_detail_background(context);
            draw_detail_contents(context, &identity, panel, history, panel_x,
                                 &seen_count, &seen_next,
                                 &seen_decode_count, &seen_decode_next,
                                 &seen_full_decode_sequence, false);
            refresh_detail_panel(panel, history, panel_x, context->history_top);
            last_background_refresh_ns = monotonic_time_ns();
            continue;
        }
        if (key == 'n' || key == 'N') {
            *context->show_stats = !*context->show_stats;
            redraw_detail_background(context, &identity);
            draw_detail_background(context);
            draw_detail_contents(context, &identity, panel, history, panel_x,
                                 &seen_count, &seen_next,
                                 &seen_decode_count, &seen_decode_next,
                                 &seen_full_decode_sequence, false);
            refresh_detail_panel(panel, history, panel_x, context->history_top);
            last_background_refresh_ns = monotonic_time_ns();
            continue;
        }

        if (key == KEY_PPAGE || key == KEY_NPAGE || key == KEY_HOME || key == KEY_END) {
            int history_height = LINES - 13;
            int latest_line = getcury(history);
            int max_top = latest_line >= history_height ?
                latest_line - history_height + 1 : 0;
            int top_line = context->history_top < 0 || context->history_top > max_top ?
                max_top : context->history_top;
            int page = history_height > 1 ? history_height - 1 : 1;

            if (key == KEY_HOME) {
                context->history_top = 0;
            } else if (key == KEY_END) {
                context->history_top = -1;
            } else if (key == KEY_PPAGE) {
                context->history_top = top_line > page ? top_line - page : 0;
            } else {
                context->history_top = max_top - top_line > page ? top_line + page : -1;
            }
            refresh_detail_panel(panel, history, panel_x, context->history_top);
            continue;
        }

        int direction = sn_ui_detail_navigation_direction(key, KEY_UP, KEY_DOWN);
        if (direction != 0) {
            redraw_detail_background(context, &identity);
            if (context->flow_count > 0U) {
                size_t next = *context->selected;
                if (direction < 0 && next > 0U) {
                    --next;
                } else if (direction > 0 && next + 1U < context->flow_count) {
                    ++next;
                }
                if (next != *context->selected) {
                    *context->selected = next;
                    size_t visible_rows = LINES > (*context->show_stats ? 14 : 5) ?
                        (size_t)(LINES - (*context->show_stats ? 14 : 5)) : 1U;
                    *context->scroll_start = sn_ui_window_start(context->flow_count,
                                                                 next, visible_rows,
                                                                 *context->scroll_start);
                    draw_detail_background(context);
                    identity = *context->flows[next];
                    context->history_top = -1;
                    draw_detail_contents(context, &identity, panel, history, panel_x,
                                         &seen_count, &seen_next,
                                         &seen_decode_count, &seen_decode_next,
                                         &seen_full_decode_sequence, true);
                }
            }
            continue;
        }
        if (sn_ui_detail_should_dismiss(key, ERR, KEY_RESIZE)) {
            break;
        }
    }

    delwin(history);
    delwin(panel);
    touchwin(stdscr);
    refresh();
}

static void reset_monitor(struct sn_monitor *monitor)
{
    bool local_ipv4_known = monitor->flows.local_ipv4_known;
    uint8_t local_ipv4[4];

    memcpy(local_ipv4, monitor->flows.local_ipv4, sizeof(local_ipv4));
    sn_monitor_clear_full_decode(monitor);
    sn_monitor_clear_ssh_header_view(monitor);
    sn_flow_table_init(&monitor->flows, monitor->flows.idle_timeout_ns);
    if (local_ipv4_known) {
        sn_flow_table_set_local_ipv4(&monitor->flows, local_ipv4);
    }
    monitor->stats = (struct sn_monitor_stats){0};
    monitor->event_head = 0U;
    monitor->event_count = 0U;
}

int sn_ui_run(struct sn_monitor *monitor,
          const struct sn_network_info *network_info,
              bool recording_active,
              bool payload_inspection_active,
              const struct sn_ui_priority_port *priority_ports,
              size_t priority_count,
              const uint8_t *hidden_protocols,
              size_t hidden_count,
              enum sn_ui_service_profile service_profile,
              sn_ui_poll_callback poll_capture,
              void *poll_context)
{
    struct sn_ui_flow_filter filter = {0};
    struct sn_ui_flow_filter default_filter;
    const struct sn_flow *flows[SN_FLOW_TABLE_CAPACITY];
    size_t selected = 0U;
    size_t scroll_start = 0U;
    bool show_stats = false;
    bool capture_polling = poll_capture != NULL;
    const char *capture_status = NULL;
    bool colors_enabled;
    int key;

    filter.service_profile = service_profile;
    if (monitor == NULL || initscr() == NULL) {
        return 1;
    }
    for (size_t index = 0U; hidden_protocols != NULL && index < hidden_count &&
                            index < SN_CONFIG_HIDE_PROTOCOL_CAPACITY; ++index) {
        filter.hidden_protocols[filter.hidden_protocol_count++] = hidden_protocols[index];
    }
    default_filter = filter;
    cbreak();
    noecho();
    keypad(stdscr, true);
    wtimeout(stdscr, capture_polling ? 50 : -1);
    (void)curs_set(0);
    colors_enabled = initialize_ui_colors();
    for (;;) {
        size_t flow_count = collect_flows(monitor, &filter, flows,
                          priority_ports, priority_count);

        if (capture_polling) {
            if (poll_capture(poll_context, &capture_status) == SN_UI_POLL_STOPPED) {
                capture_polling = false;
            }
            discard_monitor_events(monitor);
        }
        flow_count = collect_flows(monitor, &filter, flows,
                       priority_ports, priority_count);
        if (selected >= flow_count && flow_count > 0U) {
            selected = flow_count - 1U;
        }
        size_t visible_rows = LINES > (show_stats ? 14 : 5) ?
            (size_t)(LINES - (show_stats ? 14 : 5)) : 1U;
        scroll_start = sn_ui_window_start(flow_count, selected,
                                          visible_rows, scroll_start);
        struct ui_detail_context detail_context = {
            .monitor = monitor,
            .network_info = network_info,
            .filter = &filter,
            .priority_ports = priority_ports,
            .priority_count = priority_count,
            .flows = flows,
            .flow_count = flow_count,
            .selected = &selected,
            .scroll_start = &scroll_start,
            .show_stats = &show_stats,
            .colors_enabled = colors_enabled,
            .recording_active = recording_active,
            .payload_inspection_active = payload_inspection_active,
            .capture_polling = &capture_polling,
            .capture_status = &capture_status
        };
        draw_screen(monitor, network_info, &filter, flows,
            priority_ports, priority_count, flow_count, selected, scroll_start,
                show_stats, recording_active, payload_inspection_active,
                capture_status, colors_enabled, false);
        key = getch();
        if (key == 'q' || key == 'Q') {
            break;
        }
        switch (key) {
        case KEY_DOWN:
        case 'j':
        case 'J':
            if (selected + 1U < flow_count) {
                ++selected;
            }
            break;
        case KEY_UP:
        case 'k':
        case 'K':
            if (selected > 0U) {
                --selected;
            }
            break;
        case 'n':
        case 'N':
            show_stats = !show_stats;
            break;
        case 'r':
        case 'R':
            reset_monitor(monitor);
            filter = default_filter;
            selected = 0U;
            scroll_start = 0U;
            break;
        case '\n':
        case KEY_ENTER:
            if (flow_count > 0U) {
                show_details(&detail_context, poll_capture, poll_context);
            }
            break;
        case '1':
        case KEY_F(1):
            set_ip_filter("Source host (IPv4 or all): ",
                          &filter.source_ip_enabled, filter.source_ip,
                          capture_polling ? 50 : -1);
            selected = 0U;
            scroll_start = 0U;
            break;
        case '2':
        case KEY_F(2):
            set_ip_filter("Destination host (IPv4 or all): ",
                          &filter.destination_ip_enabled, filter.destination_ip,
                          capture_polling ? 50 : -1);
            selected = 0U;
            scroll_start = 0U;
            break;
        case '3':
        case KEY_F(3):
            set_port_filter("Source port (0 for all): ",
                            &filter.source_port_enabled, &filter.source_port,
                            capture_polling ? 50 : -1);
            selected = 0U;
            scroll_start = 0U;
            break;
        case '4':
        case KEY_F(4):
            set_port_filter("Destination port (0 for all): ",
                            &filter.destination_port_enabled, &filter.destination_port,
                            capture_polling ? 50 : -1);
            selected = 0U;
            scroll_start = 0U;
            break;
        case 'f':
        case 'F':
            if (key == 'f' && flow_count > 0U) {
                filter.focus_enabled = true;
                filter.protocol = flows[selected]->protocol;
                filter.focus_endpoints[0] = flows[selected]->endpoints[0];
                filter.focus_endpoints[1] = flows[selected]->endpoints[1];
            } else {
                filter.focus_enabled = false;
                memset(filter.focus_endpoints, 0, sizeof(filter.focus_endpoints));
            }
            selected = 0U;
            scroll_start = 0U;
            break;
        case '5':
        case KEY_F(5):
            set_protocol_filter("Protocol (tcp udp icmp igmp vrrp bgp dhcp4 gre ospf2 all): ",
                                &filter,
                                capture_polling ? 50 : -1);
            selected = 0U;
            scroll_start = 0U;
            break;
        case KEY_RESIZE:
            (void)resize_term(0, 0);
            break;
        default:
            break;
        }
    }

    endwin();
    return 0;
}
