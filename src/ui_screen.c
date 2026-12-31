#include "ui_internal.h"
#include "sniffit_ng/theme.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

size_t sn_ui_collect_flows(struct sn_monitor *monitor,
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
        sn_ui_monotonic_time_ns(), UI_BACKGROUND_REFRESH_INTERVAL_NS);
    return count;
}

const char *sn_ui_protocol_name(uint8_t protocol)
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

const char *sn_ui_format_endpoint(const struct sn_flow_endpoint *endpoint,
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

const char *sn_ui_flow_port_text(const struct sn_flow *flow,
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

uint64_t sn_ui_monotonic_time_ns(void)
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
        const char *name = sn_ui_protocol_name(filter->protocol);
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
                                     sn_ui_protocol_name(filter->hidden_protocols[index]));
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
    attr_t title_style = sn_theme_attr(SN_ROLE_TITLE);

    attrset(title_style);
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
        attrset(sn_theme_attr(SN_ROLE_TITLE_LOCAL));
        mvaddnstr(0, (int)local_address_start, title + local_address_start,
                  (int)address_length);
        attrset(title_style);
        suffix_start = local_address_start + local_address_length;
        if (suffix_start < visible_length) {
            mvaddnstr(0, (int)suffix_start, title + suffix_start,
                      (int)(visible_length - suffix_start));
        }
    }
    if (getcury(stdscr) == 0) {
        sn_theme_end_line(stdscr, title_style);
    }
    attrset(A_NORMAL);
}

void sn_ui_draw_screen(struct sn_monitor *monitor,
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
            (void)sn_ui_format_endpoint(&flow->endpoints[0], endpoint_a,
                                        sizeof(endpoint_a));
            (void)sn_ui_format_endpoint(&flow->endpoints[1], endpoint_b,
                                        sizeof(endpoint_b));
            mvprintw((int)row + 2, 0, "%s%-5.5s  %.18s<->%.18s  %llu/%llu",
                     marker, sn_ui_protocol_name(flow->protocol), endpoint_a,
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
    attrset(sn_theme_attr(SN_ROLE_HEADER));
    mvprintw(1, 0, "%-7s %-15s:%-5s <-> %-15s:%-5s %s",
             "MARKER", "ENDPOINT A", "PORT", "ENDPOINT B", "PORT",
             "PACKETS A>B/B>A");
    sn_theme_end_line(stdscr, sn_theme_attr(SN_ROLE_HEADER));
    attrset(A_NORMAL);
    sn_theme_rule(stdscr, 2, 0, COLS);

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
        bool apply_flow_colors = colors_enabled && !selected_flow && !priority_flow;
        attr_t priority_attributes = colors_enabled && priority_flow ?
            sn_theme_attr(SN_ROLE_PRIORITY) : A_NORMAL;
        /* A selected priority row reverses its own colour; two colour pairs cannot be combined. */
        attr_t session_attributes = !selected_flow ? priority_attributes :
            colors_enabled && priority_flow ? priority_attributes | A_REVERSE :
                                              sn_theme_attr(SN_ROLE_SELECTED);

        (void)sn_ui_format_endpoint(&flow->endpoints[0], endpoint_a, sizeof(endpoint_a));
        if (flow->icmp_echo_session) {
            (void)snprintf(endpoint_b, sizeof(endpoint_b), "*");
        } else {
            (void)sn_ui_format_endpoint(&flow->endpoints[1], endpoint_b, sizeof(endpoint_b));
        }
        char marker[3];
        sn_ui_format_flow_marker(priority_flow,
                                 endpoint_a_is_local || endpoint_b_is_local,
                                 marker, sizeof(marker));
        attrset(session_attributes);
        mvprintw((int)row + 3, 0, "%-2.2s %-5.5s ", marker,
                 sn_ui_protocol_name(flow->protocol));
        attrset(apply_flow_colors && endpoint_a_is_local ?
                sn_theme_attr(SN_ROLE_LOCAL) : session_attributes);
        printw("%-15s", endpoint_a);
        attrset(session_attributes);
        printw(":%-5s <-> ", sn_ui_flow_port_text(flow, 0U, endpoint_a_port));
        attrset(apply_flow_colors && endpoint_b_is_local ?
                sn_theme_attr(SN_ROLE_LOCAL) : session_attributes);
        printw("%-15s", endpoint_b);
        attrset(session_attributes);
        printw(":%-5s %8llu/%-8llu",
               sn_ui_flow_port_text(flow, 1U, endpoint_b_port),
               (unsigned long long)flow->packets[0],
               (unsigned long long)flow->packets[1]);
        if (selected_flow && getcury(stdscr) == (int)row + 3) {
            sn_theme_end_line(stdscr, session_attributes);
        } else {
            attrset(A_NORMAL);
            clrtoeol();
        }
        attrset(A_NORMAL);
    }
    if (visible_rows == 0U) {
        mvaddstr(3, 0, flow_count == 0U ? "No connections seen yet." :
                                          "No connections match these filters.");
    }

    if (show_stats) {
        int stats_row = LINES - 11;
        sn_theme_rule(stdscr, stats_row - 1, 0, COLS);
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
    attrset(sn_theme_attr(SN_ROLE_FOOTER));
    if (capture_status != NULL) {
        mvaddnstr(LINES - 1, 0, capture_status, COLS - 1);
    } else {
        mvaddstr(LINES - 1, 0,
             " j/k move  1-5 filter  f/F focus  Enter details  n stats  r reset  q quit ");
    }
    if (getcury(stdscr) == LINES - 1) {
        sn_theme_end_line(stdscr, sn_theme_attr(SN_ROLE_FOOTER));
    }
    attrset(A_NORMAL);
    if (defer_refresh) {
        (void)wnoutrefresh(stdscr);
    } else {
        (void)refresh();
    }
}
