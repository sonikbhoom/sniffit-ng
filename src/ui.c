#include "ui_internal.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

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

static void discard_monitor_events(struct sn_monitor *monitor)
{
    struct sn_monitor_event event;

    while (sn_monitor_next_event(monitor, &event)) {
    }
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
    colors_enabled = sn_ui_init_colors();
    for (;;) {
        size_t flow_count = sn_ui_collect_flows(monitor, &filter, flows,
                          priority_ports, priority_count);

        if (capture_polling) {
            if (poll_capture(poll_context, &capture_status) == SN_UI_POLL_STOPPED) {
                capture_polling = false;
            }
            discard_monitor_events(monitor);
        }
        flow_count = sn_ui_collect_flows(monitor, &filter, flows,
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
        sn_ui_draw_screen(monitor, network_info, &filter, flows,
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
                sn_ui_show_details(&detail_context, poll_capture, poll_context);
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
