#define _POSIX_C_SOURCE 200809L

#include "sniffit_ng/arp_ui.h"
#include "sniffit_ng/theme.h"

#include <curses.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define PANEL_MIN_TIMELINE_ROWS 3
#define CTRL_L 12
#define ESCAPE_KEY 27
#define LIVE_INPUT_TIMEOUT_MS 50
#define ARP_VENDOR_DATABASE "/usr/share/arp-scan/ieee-oui.txt"

struct view {
    const struct sn_arp_analysis *analysis;
    const struct sn_arp_state *state;
    const struct sn_arp_view_totals *totals;
    struct sn_arp_vendor_db *vendors;
    const struct sn_arp_host *hosts[SN_ARP_HOST_CAPACITY];
    size_t host_count;
    size_t selected;
    size_t first;
    bool show_stats;
    bool colors;
    size_t panel_scroll;
    size_t panel_page;
    size_t panel_max_scroll;
    sn_arp_ui_poll_callback poll_callback;
    void *poll_context;
    char *error_buffer;
    size_t error_capacity;
    bool live_finished;
    bool live_failed;
};

static void put_line(WINDOW *window, int row, int column, int width, const char *text,
                     attr_t attributes)
{
    if (row < 0 || width <= 0) {
        return;
    }
    (void)wattrset(window, attributes);
    (void)mvwaddnstr(window, row, column, text, width);
    (void)wattrset(window, A_NORMAL);
}

/* A full-row line: title, column header, footer or highlighted row. */
static void put_bar(WINDOW *window, int row, const char *text, attr_t attributes)
{
    put_line(window, row, 0, COLS, text, attributes);
    /* Text that filled the row has already moved the cursor on. */
    if (getcury(window) == row) {
        sn_theme_end_line(window, attributes);
    }
}

static attr_t host_attributes(const struct view *view, const struct sn_arp_host *host)
{
    attr_t attributes = A_NORMAL;

    if (host->alerts != 0U) {
        if (view->colors) {
            unsigned int scanner_alerts = SN_ARP_ALERT_TALKATIVE |
                                          SN_ARP_ALERT_RANGE_POLLER |
                                          SN_ARP_ALERT_SWEEP;
            enum sn_theme_role role = host->baseline ? SN_ROLE_BASELINE : SN_ROLE_PRIORITY;

            if ((host->alerts & SN_ARP_ALERT_MAC_CHANGE) != 0U) {
                role = SN_ROLE_PRIORITY;
            } else if ((host->alerts & scanner_alerts) != 0U) {
                role = SN_ROLE_SCANNER;
            }
            attributes = sn_theme_attr(role);
        }
        attributes |= host->baseline ? A_DIM : A_BOLD;
    } else if (view->colors && view->totals->local_ipv4_known &&
               memcmp(host->ip, view->totals->local_ipv4, sizeof(host->ip)) == 0) {
        attributes = sn_theme_attr(SN_ROLE_HOST_LOCAL);
    }
    return attributes;
}

static void keep_selection_visible(struct view *view, int visible_rows)
{
    size_t rows = visible_rows > 0 ? (size_t)visible_rows : 1U;

    if (view->selected < view->first) {
        view->first = view->selected;
    } else if (view->selected >= view->first + rows) {
        view->first = view->selected + 1U - rows;
    }
}

static void draw_background(const struct view *view, const struct sn_arp_view_layout *layout)
{
    char text[SN_ARP_VIEW_LINE];
    char stats[SN_ARP_VIEW_STATS_LINES][SN_ARP_VIEW_LINE];
    size_t alerting = 0U;
    size_t rows;

    (void)werase(stdscr);
    if (layout->too_small) {
        put_line(stdscr, 0, 0, COLS, "Terminal too small: need at least 80x18. Press q to quit.",
                 A_NORMAL);
        (void)wnoutrefresh(stdscr);
        return;
    }
    for (size_t index = 0U; index < view->host_count; ++index) {
        alerting += view->hosts[index]->alerts != 0U && !view->hosts[index]->baseline ? 1U : 0U;
    }
    (void)snprintf(text, sizeof(text), "arpwatch-ng-tui  %s  ARP packets %" PRIu64
                   "  hosts %zu  alerting %zu",
                   view->totals->source != NULL ? view->totals->source : "-",
                   view->totals->arp_packets, view->host_count, alerting);
    put_bar(stdscr, 0, text, sn_theme_attr(SN_ROLE_TITLE));
    sn_arp_view_header(text, sizeof(text), COLS);
    put_bar(stdscr, 1, text, sn_theme_attr(SN_ROLE_HEADER));
    sn_theme_rule(stdscr, 2, 0, COLS);

    rows = (size_t)layout->visible_rows;
    for (size_t row = 0U; row < rows && view->first + row < view->host_count; ++row) {
        const struct sn_arp_host *host = view->hosts[view->first + row];
        attr_t attributes = host_attributes(view, host);

        sn_arp_view_host_row(host, view->vendors, text, sizeof(text), COLS);
        if (view->first + row == view->selected) {
            /* A coloured row reverses itself; two colour pairs cannot be combined. */
            attributes |= (attributes & A_COLOR) != 0U ? A_REVERSE
                                                       : sn_theme_attr(SN_ROLE_SELECTED);
            put_bar(stdscr, layout->first_row + (int)row, text, attributes);
        } else {
            put_line(stdscr, layout->first_row + (int)row, 0, COLS, text, attributes);
        }
    }
    if (view->host_count == 0U) {
        put_line(stdscr, layout->first_row, 0, COLS, "No ARP hosts observed.",
                 sn_theme_attr(SN_ROLE_MUTED));
    }
    if (view->show_stats) {
        size_t count = sn_arp_view_stats(view->analysis, view->totals, stats,
                                         SN_ARP_VIEW_STATS_LINES);

        sn_theme_rule(stdscr, layout->stats_row - 1, 0, COLS);
        for (size_t index = 0U; index < count; ++index) {
            put_line(stdscr, layout->stats_row + (int)index, 0, COLS, stats[index], A_NORMAL);
        }
    }
    put_bar(stdscr, LINES - 1,
            " j/k move  Enter details  n stats  g/G ends  q quit  (! alert  ~ baseline) ",
            sn_theme_attr(SN_ROLE_FOOTER));
    (void)wnoutrefresh(stdscr);
}

/* Fixed header (title and facts), then a timeline that PgUp/PgDn/Home/End scroll. */
static void draw_panel(WINDOW *panel, struct view *view, const struct sn_arp_view_layout *layout)
{
    char detail[SN_ARP_VIEW_DETAIL_LINES][SN_ARP_VIEW_LINE];
    const struct sn_arp_observation *packets[SN_ARP_HISTORY_CAPACITY];
    const struct sn_arp_host *host = view->hosts[view->selected];
    char text[SN_ARP_VIEW_LINE];
    int width = layout->panel_width - 4;
    int last_row = LINES - 4;
    int row = 1;
    int budget;
    int area;
    size_t count;
    size_t packet_count;

    (void)werase(panel);
    sn_theme_box(panel);
    (void)snprintf(text, sizeof(text), "ARP host %u.%u.%u.%u%s", host->ip[0], host->ip[1],
                   host->ip[2], host->ip[3], host->baseline ? " | BASELINE" : "");
    put_line(panel, row++, 2, width, text, sn_theme_attr(SN_ROLE_HEADING));

    budget = last_row - row - 1 - PANEL_MIN_TIMELINE_ROWS;
    if (budget < 0) {
        budget = 0;
    }
    count = sn_arp_view_detail(host, detail,
                               (size_t)budget < SN_ARP_VIEW_DETAIL_LINES ? (size_t)budget
                                                                         : SN_ARP_VIEW_DETAIL_LINES);
    for (size_t index = 0U; index < count; ++index) {
        put_line(panel, row++, 2, width, detail[index], A_NORMAL);
    }

    area = last_row - (row + 1) + 1;
    if (area < 1) {
        area = 1;
    }
    packet_count = sn_arp_view_host_packets(view->state, host->ip, packets, SN_ARP_HISTORY_CAPACITY);
    view->panel_scroll = sn_arp_view_clamp_scroll(packet_count, (size_t)area, view->panel_scroll);
    view->panel_page = area > 1 ? (size_t)area - 1U : 1U;
    view->panel_max_scroll = packet_count > (size_t)area ? packet_count - (size_t)area : 0U;
    if (packet_count > (size_t)area) {
        size_t last = view->panel_scroll + (size_t)area;

        (void)snprintf(text, sizeof(text), "Queries and responses (newest first) %zu-%zu/%zu",
                       view->panel_scroll + 1U, last < packet_count ? last : packet_count,
                       packet_count);
    } else {
        (void)snprintf(text, sizeof(text), "Queries and responses (newest first)");
    }
    put_line(panel, row++, 2, width, text, sn_theme_attr(SN_ROLE_HEADING));
    if (packet_count == 0U) {
        put_line(panel, row, 2, width, "No recent packets retained for this host.",
                 sn_theme_attr(SN_ROLE_MUTED));
    }
    for (size_t index = view->panel_scroll;
         index < packet_count && row <= last_row; ++index) {
        sn_arp_view_observation(packets[index], view->vendors, text, sizeof(text));
        put_line(panel, row++, 2, width, text, A_NORMAL);
    }
    (void)sn_arp_alerts_text(host->alerts, text, sizeof(text));
    (void)mvwprintw(panel, LINES - 3, 2, "Alerts: %.*s", width > 9 ? width - 8 : 1,
                    text[0] != '\0' ? text : "none");
    put_line(panel, LINES - 2, 2, width, "PgUp/PgDn scroll  j/k host  n stats",
             sn_theme_attr(SN_ROLE_MUTED));
}

static void redraw(struct view *view, WINDOW *panel)
{
    struct sn_arp_view_layout layout = sn_arp_view_layout(LINES, COLS, view->show_stats);

    keep_selection_visible(view, layout.visible_rows);
    draw_background(view, &layout);
    if (panel != NULL && !layout.too_small && view->host_count > 0U) {
        draw_panel(panel, view, &layout);
        (void)wnoutrefresh(panel);
    }
    (void)doupdate();
}

static void redraw_panel(struct view *view, WINDOW *panel)
{
    struct sn_arp_view_layout layout = sn_arp_view_layout(LINES, COLS, view->show_stats);

    if (panel != NULL && !layout.too_small && view->host_count > 0U) {
        draw_panel(panel, view, &layout);
        (void)wnoutrefresh(panel);
    }
    (void)doupdate();
}

static void refresh_hosts(struct view *view)
{
    uint8_t selected_ip[4];
    bool preserve_selection = view->selected < view->host_count;

    if (preserve_selection) {
        memcpy(selected_ip, view->hosts[view->selected]->ip, sizeof(selected_ip));
    }
    view->host_count = sn_arp_analysis_sorted(view->analysis, view->hosts,
                                               SN_ARP_HOST_CAPACITY);
    if (preserve_selection) {
        for (size_t index = 0U; index < view->host_count; ++index) {
            if (memcmp(view->hosts[index]->ip, selected_ip, sizeof(selected_ip)) == 0) {
                view->selected = index;
                return;
            }
        }
    }
    view->selected = 0U;
    view->first = 0U;
}

static enum sn_arp_ui_poll_result poll_live(struct view *view)
{
    enum sn_arp_ui_poll_result result;

    result = view->poll_callback(view->poll_context, view->error_buffer,
                                 view->error_capacity);
    if (result == SN_ARP_UI_POLL_UPDATED) {
        refresh_hosts(view);
    } else if (result == SN_ARP_UI_POLL_STOPPED) {
        view->live_finished = true;
    } else if (result == SN_ARP_UI_POLL_FAILED) {
        view->live_finished = true;
        view->live_failed = true;
    }
    return result;
}

static bool is_quit_key(int key)
{
    return key == 'q' || key == 'Q' || key == ESCAPE_KEY;
}

static void move_selection(struct view *view, int direction)
{
    size_t before = view->selected;

    if (direction < 0 && view->selected > 0U) {
        --view->selected;
    } else if (direction > 0 && view->selected + 1U < view->host_count) {
        ++view->selected;
    }
    if (view->selected != before) {
        view->panel_scroll = 0U;
    }
}

/* The list keys keep working; PgUp/PgDn/Home/End scroll the panel; Enter, q or Esc closes it. */
static void run_panel(struct view *view)
{
    struct sn_arp_view_layout layout = sn_arp_view_layout(LINES, COLS, view->show_stats);
    WINDOW *panel;
    int key;

    if (layout.too_small || view->host_count == 0U) {
        return;
    }
    panel = newwin(LINES, layout.panel_width, 0, layout.panel_x);
    if (panel == NULL) {
        return;
    }
    view->panel_scroll = 0U;
    sn_theme_background(panel);
    redraw(view, panel);
    for (;;) {
        bool background_changed = false;
        bool panel_changed = false;

        key = getch();
        if (key == ERR && view->poll_callback != NULL) {
            enum sn_arp_ui_poll_result result = poll_live(view);

            if (result == SN_ARP_UI_POLL_UPDATED) {
                redraw(view, panel);
            } else if (result == SN_ARP_UI_POLL_STOPPED ||
                       result == SN_ARP_UI_POLL_FAILED) {
                break;
            }
            continue;
        }
        if (key == KEY_RESIZE) {
            (void)resize_term(0, 0);
            layout = sn_arp_view_layout(LINES, COLS, view->show_stats);
            if (layout.too_small) {
                break;
            }
            (void)wresize(panel, LINES, layout.panel_width);
            (void)mvwin(panel, 0, layout.panel_x);
            background_changed = true;
        } else if (key == 'n' || key == 'N') {
            view->show_stats = !view->show_stats;
            background_changed = true;
        } else if (key == KEY_UP || key == 'k' || key == 'K') {
            move_selection(view, -1);
            background_changed = true;
        } else if (key == KEY_DOWN || key == 'j' || key == 'J') {
            move_selection(view, 1);
            background_changed = true;
        } else if (key == 'g' || key == 'G') {
            view->selected = key == 'G' && view->host_count > 0U ? view->host_count - 1U : 0U;
            view->panel_scroll = 0U;
            background_changed = true;
        } else if (key == KEY_NPAGE) {
            view->panel_scroll += view->panel_page;
            panel_changed = true;
        } else if (key == KEY_PPAGE) {
            view->panel_scroll = view->panel_scroll > view->panel_page
                ? view->panel_scroll - view->panel_page : 0U;
            panel_changed = true;
        } else if (key == KEY_HOME) {
            view->panel_scroll = 0U;
            panel_changed = true;
        } else if (key == KEY_END) {
            view->panel_scroll = view->panel_max_scroll;
            panel_changed = true;
        } else if (key == CTRL_L) {
            (void)clearok(curscr, TRUE);
            background_changed = true;
        } else if (key == '\n' || key == '\r' || key == KEY_ENTER || is_quit_key(key)) {
            break;
        }
        if (background_changed) {
            redraw(view, panel);
        } else if (panel_changed) {
            redraw_panel(view, panel);
        }
    }
    (void)delwin(panel);
    (void)touchwin(stdscr);
}

static int run_view(const struct sn_arp_analysis *analysis, const struct sn_arp_state *state,
                    const struct sn_arp_view_totals *totals,
                    sn_arp_ui_poll_callback poll_callback, void *poll_context,
                    char *error_buffer, size_t error_capacity)
{
    struct view view = {0};
    struct sn_arp_view_totals empty = {0};
    FILE *vendor_file;
    int key;

    if (analysis == NULL || state == NULL) {
        return 1;
    }
    view.analysis = analysis;
    view.state = state;
    view.totals = totals != NULL ? totals : &empty;
    view.host_count = sn_arp_analysis_sorted(analysis, view.hosts, SN_ARP_HOST_CAPACITY);
    view.poll_callback = poll_callback;
    view.poll_context = poll_context;
    view.error_buffer = error_buffer;
    view.error_capacity = error_capacity;
    vendor_file = fopen(ARP_VENDOR_DATABASE, "r");
    if (vendor_file != NULL) {
        view.vendors = sn_arp_vendor_load(vendor_file);
        (void)fclose(vendor_file);
    }
    if (initscr() == NULL) {
        sn_arp_vendor_free(view.vendors);
        return 1;
    }
    (void)cbreak();
    (void)noecho();
    (void)keypad(stdscr, TRUE);
    (void)set_escdelay(100);
    (void)wtimeout(stdscr, poll_callback != NULL ? LIVE_INPUT_TIMEOUT_MS : -1);
    (void)curs_set(0);
    view.colors = sn_theme_start();
    sn_theme_background(stdscr);
    for (;;) {
        struct sn_arp_view_layout layout = sn_arp_view_layout(LINES, COLS, view.show_stats);
        size_t page = layout.visible_rows > 1 ? (size_t)layout.visible_rows - 1U : 1U;

        if (view.live_finished) {
            break;
        }
        redraw(&view, NULL);
        key = getch();
        if (key == ERR && poll_callback != NULL) {
            enum sn_arp_ui_poll_result result = poll_live(&view);

            if (result == SN_ARP_UI_POLL_UPDATED) {
                redraw(&view, NULL);
            } else if (result == SN_ARP_UI_POLL_STOPPED ||
                       result == SN_ARP_UI_POLL_FAILED) {
                break;
            }
            continue;
        }
        if (is_quit_key(key) || (key == ERR && poll_callback == NULL)) {
            break;
        }
        if (key == KEY_RESIZE) {
            (void)resize_term(0, 0);
        } else if (key == KEY_UP || key == 'k' || key == 'K') {
            move_selection(&view, -1);
        } else if (key == KEY_DOWN || key == 'j' || key == 'J') {
            move_selection(&view, 1);
        } else if (key == KEY_PPAGE) {
            view.selected = view.selected > page ? view.selected - page : 0U;
        } else if (key == KEY_NPAGE && view.host_count > 0U) {
            view.selected = view.selected + page < view.host_count ? view.selected + page
                                                                    : view.host_count - 1U;
        } else if (key == 'g' || key == KEY_HOME) {
            view.selected = 0U;
        } else if ((key == 'G' || key == KEY_END) && view.host_count > 0U) {
            view.selected = view.host_count - 1U;
        } else if (key == 'n' || key == 'N') {
            view.show_stats = !view.show_stats;
        } else if (key == CTRL_L) {
            (void)clearok(curscr, TRUE);
        } else if (key == '\n' || key == '\r' || key == KEY_ENTER) {
            run_panel(&view);
        }
        if (view.live_finished) {
            break;
        }
    }
    (void)endwin();
    sn_arp_vendor_free(view.vendors);
    return view.live_failed ? 1 : 0;
}

int sn_arp_ui_run(const struct sn_arp_analysis *analysis, const struct sn_arp_state *state,
                  const struct sn_arp_view_totals *totals)
{
    return run_view(analysis, state, totals, NULL, NULL, NULL, 0U);
}

int sn_arp_ui_run_live(struct sn_arp_replay_stats *stats,
                       struct sn_arp_view_totals *totals,
                       sn_arp_ui_poll_callback poll_callback, void *poll_context,
                       char *error_buffer, size_t error_capacity)
{
    if (stats == NULL || stats->analysis == NULL || poll_callback == NULL) {
        if (error_buffer != NULL && error_capacity > 0U) {
            (void)snprintf(error_buffer, error_capacity, "invalid live ARP viewer arguments");
        }
        return 1;
    }
    return run_view(stats->analysis, &stats->state, totals, poll_callback,
                    poll_context, error_buffer, error_capacity);
}
