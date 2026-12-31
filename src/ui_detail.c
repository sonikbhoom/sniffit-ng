#include "ui_internal.h"
#include "sniffit_ng/scan_classify.h"
#include "sniffit_ng/theme.h"
#include "ui_history.h"

#include <arpa/inet.h>
#include <string.h>

#define CTRL_L 12

enum { UI_DETAIL_HISTORY_LINES = 16384 };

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

        if (!sn_ui_same_flow_identity(updated, identity)) {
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
            sn_ui_append_decode_record(history, record);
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
                sn_ui_append_icmp_sample(history, sample, getmaxx(history));
                *seen_count = updated->icmp_history_count;
                *seen_next = updated->icmp_history_next;
                changed = true;
            }
        }
        if (sn_monitor_flow_has_hex_view(monitor, identity) ||
            (monitor->ssh_header_view_enabled && sn_ui_flow_is_ssh(identity))) {
            const struct sn_full_decode_record *latest_full = NULL;
            const struct sn_ssh_header_record *latest_ssh = NULL;
            const struct sn_flow *current_flow = NULL;

            for (size_t index = 0U; index < SN_FLOW_TABLE_CAPACITY; ++index) {
                const struct sn_flow *candidate = &monitor->flows.entries[index];

                if (candidate->active && sn_ui_same_flow_identity(candidate, identity)) {
                    current_flow = candidate;
                    break;
                }
            }
            if (sn_monitor_flow_has_hex_view(monitor, identity)) {
                for (size_t index = 0U;
                     index < sn_monitor_full_decode_count(monitor); ++index) {
                    const struct sn_full_decode_record *record =
                        sn_monitor_full_decode_at(monitor, index);

                    if (sn_ui_full_decode_matches_flow(record, identity)) {
                        latest_full = record;
                    }
                }
            } else {
                for (size_t index = 0U;
                     index < sn_monitor_ssh_header_count(monitor); ++index) {
                    const struct sn_ssh_header_record *record =
                        sn_monitor_ssh_header_at(monitor, index);

                    if (sn_ui_ssh_header_matches_flow(record, identity)) {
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
                    sn_ui_append_decode_record(history,
                                         sn_flow_decode_history_at(current_flow, index));
                }
                if (latest_full != NULL) {
                    sn_ui_append_full_decode_record(history, latest_full,
                                              monitor->all_full_decode_enabled);
                    *seen_full_decode_sequence = latest_full->sequence;
                } else {
                    sn_ui_append_ssh_header_record(history, latest_ssh);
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

    /* A flow without packets is the placeholder for "nothing matches". */
    if (flow->packets[0] == 0U && flow->packets[1] == 0U) {
        (void)werase(history);
        (void)werase(panel);
        sn_theme_box(panel);
        (void)mvwprintw(panel, 1, 2, "No connection selected.");
        refresh_detail_panel(panel, history, panel_x, context->history_top);
        return;
    }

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
    sn_theme_box(panel);
    (void)wattrset(panel, sn_theme_attr(SN_ROLE_HEADER));
    if (flow->icmp_echo_session) {
        (void)mvwprintw(panel, 1, 2, "ICMP ECHO session | local host <-> ping targets");
    } else if (context->monitor->flows.scan_decode && flow->scan_kinds != 0U) {
        char kinds[96];

        (void)sn_scan_format_kinds(flow->scan_kinds, kinds, sizeof(kinds));
        (void)mvwprintw(panel, 1, 2, "%s flow | SCAN %s%s", sn_ui_protocol_name(flow->protocol),
                        kinds,
                        sn_monitor_flow_has_hex_view(context->monitor, flow) ?
                            " | FULL HEX" : "");
    } else {
        (void)mvwprintw(panel, 1, 2, "%s%s flow%s", sn_ui_protocol_name(flow->protocol),
                        flow->dns_session ? " DNS" :
                        flow->tls_session ? " TLS" : "",
                        flow->tcp_syn_only_no_payload ?
                            " | SYN ONLY / NO PAYLOAD" :
                        sn_monitor_flow_has_hex_view(context->monitor, flow) ?
                            " | FULL HEX" :
                        context->monitor->ssh_header_view_enabled && sn_ui_flow_is_ssh(flow) ?
                            " | SSH HEADER VIEW" : "");
    }
    (void)wattrset(panel, A_NORMAL);
    char endpoint_a_text[INET6_ADDRSTRLEN] = "?";
    char endpoint_b_text[INET6_ADDRSTRLEN] = "?";
    (void)sn_ui_format_endpoint(&flow->endpoints[0], endpoint_a_text,
                                sizeof(endpoint_a_text));
    (void)sn_ui_format_endpoint(&flow->endpoints[1], endpoint_b_text,
                                sizeof(endpoint_b_text));
    (void)mvwprintw(panel, 2, 2, "A %s:%s",
                    endpoint_a_text,
                    sn_ui_flow_port_text(flow, 0U, endpoint_a_port));
    if (flow->icmp_echo_session) {
        (void)mvwprintw(panel, 3, 2, "B *:*");
    } else {
        (void)mvwprintw(panel, 3, 2, "B %s:%s",
                        endpoint_b_text,
                        sn_ui_flow_port_text(flow, 1U, endpoint_b_port));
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
    (void)mvwprintw(panel, LINES - 2, 2, "Traffic: %s", sn_ui_protocol_name(flow->protocol));

    if (!load_history) {
        return;
    }
    for (size_t index = 0U; index < flow->decode_history_count; ++index) {
        sn_ui_append_decode_record(history, sn_flow_decode_history_at(flow, index));
    }
    if (load_history) {
        (void)sn_ui_append_latest_full_decode(context->monitor, flow, history,
                                        seen_full_decode_sequence);
        (void)sn_ui_append_latest_ssh_header(context->monitor, flow, history,
                                       seen_full_decode_sequence);
    }
    if (flow->protocol == 1U && context->payload_inspection_active) {
        for (size_t index = 0U; index < flow->icmp_history_count; ++index) {
            const struct sn_icmp_echo_sample *sample =
                sn_flow_icmp_history_at(flow, index);
            if (sample != NULL) {
                sn_ui_append_icmp_sample(history, sample, getmaxx(history));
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

    context->flow_count = sn_ui_collect_flows(context->monitor, context->filter,
                                              context->flows, context->priority_ports,
                                              context->priority_count);
    if (context->flow_count == 0U) {
        return;
    }
    if (preferred_flow != NULL) {
        for (size_t index = 0U; index < context->flow_count; ++index) {
            if (sn_ui_same_flow_identity(context->flows[index], preferred_flow)) {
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
    sn_ui_draw_screen(context->monitor, context->network_info, context->filter,
                      context->flows, context->priority_ports, context->priority_count,
                      context->flow_count, *context->selected, *context->scroll_start,
                      *context->show_stats, context->recording_active,
                      context->payload_inspection_active, *context->capture_status,
                      context->colors_enabled, true);
}

void sn_ui_show_details(struct ui_detail_context *context,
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
    uint64_t last_background_refresh_ns = sn_ui_monotonic_time_ns();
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
    sn_theme_background(panel);
    sn_theme_background(history);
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
                    uint64_t now_ns = sn_ui_monotonic_time_ns();
                    if (now_ns - last_background_refresh_ns >=
                        UI_BACKGROUND_REFRESH_INTERVAL_NS) {
                        redraw_detail_background(context, &identity);
                        draw_detail_background(context);
                        if (context->flow_count > 0U) {
                            const struct sn_flow *highlighted =
                                context->flows[*context->selected];
                            bool focus_changed =
                                !sn_ui_same_flow_identity(&identity, highlighted);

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
            last_background_refresh_ns = sn_ui_monotonic_time_ns();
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
            last_background_refresh_ns = sn_ui_monotonic_time_ns();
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
            last_background_refresh_ns = sn_ui_monotonic_time_ns();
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
        if (sn_ui_detail_should_dismiss(key, KEY_ENTER)) {
            break;
        }
        redraw_detail_background(context, &identity);
        if (sn_ui_apply_list_key(context, key)) {
            struct sn_flow next = {0};

            redraw_detail_background(context, &identity);
            if (context->flow_count > 0U) {
                next = *context->flows[*context->selected];
            }
            bool focus_changed = !sn_ui_same_flow_identity(&identity, &next);

            identity = next;
            if (focus_changed) {
                context->history_top = -1;
            }
            draw_detail_background(context);
            draw_detail_contents(context, &identity, panel, history, panel_x,
                                 &seen_count, &seen_next,
                                 &seen_decode_count, &seen_decode_next,
                                 &seen_full_decode_sequence, focus_changed);
            refresh_detail_panel(panel, history, panel_x, context->history_top);
            last_background_refresh_ns = sn_ui_monotonic_time_ns();
        }
    }

    delwin(history);
    delwin(panel);
    touchwin(stdscr);
    refresh();
}
