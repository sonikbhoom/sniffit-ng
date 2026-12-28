#define _POSIX_C_SOURCE 200809L

#include "sniffit_ng/ui_startup.h"

#include <ctype.h>
#include <curses.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <term.h>
#include <time.h>
#include <unistd.h>

struct startup_item {
    const char *name;
    const char *warning;
    bool enabled;
};

static void display_startup(const struct sn_ui_startup_options *options, bool colors,
                            char spinner)
{
    struct startup_item items[] = {
        {"Payload inspection", "Sensitive payload data", options->payload_inspection},
        {"All packet hex/ASCII", "May expose credentials and private data", options->all_packet_hex},
        {"Telnet packet hex", "May expose credentials and private data", options->telnet_hex},
        {"mDNS packet hex", "May expose device and service names", options->mdns_hex},
        {"External plugins", "Trusted native code; may inspect packets", options->tainted_extensions},
        {"Payload logging", "Persistent sensitive payloads", options->payload_logging},
        {"Packet recording", "Persistent complete packets", options->pcap_recording},
        {"Priority port log", "Persistent address metadata", options->priority_logging},
        {"Raw flow metadata", "IPv4 metadata only", options->raw_flows},
        {"External IP lookup", "May contact ifconfig.io", options->external_lookup},
        {"Promiscuous capture", "May receive additional traffic", options->promiscuous_capture},
        {"Scan database", "Persistent claimed-source metadata, 30 days", options->scan_database},
        {"Scan packet hex", "Stores first 64 bytes; may include payload", options->scan_hex},
        {"CVE-2026-142748 detection", "HTTP request-attempt detection; not RCE proof", options->cve_2026_142748_detection},
    };
    char program[48];
    const char *name = options->program != NULL ? options->program : "sniffit-ng";
    const char *last_separator = strrchr(name, '/');
    size_t index = 0U;

    if (last_separator != NULL) {
        name = last_separator + 1;
    }
    while (name[index] != '\0' && index + 1U < sizeof(program)) {
        unsigned char character = (unsigned char)name[index];

        program[index] = character >= 32U && character < 127U ? (char)character : '?';
        ++index;
    }
    program[index] = '\0';
    (void)erase();
    (void)attron(A_BOLD);
    (void)mvprintw(0, 0, "%s startup", program);
    (void)attroff(A_BOLD);
    (void)mvaddnstr(1, 0, "Inspect only authorized traffic.", COLS > 0 ? COLS - 1 : 0);
    for (index = 0U; index < sizeof(items) / sizeof(items[0]); ++index) {
        int row = (int)index + 3;

        if (row >= LINES - 1) {
            break;
        }
        (void)mvprintw(row, 0, "-> %-22s: ", items[index].name);
        if (colors) {
            (void)attron(COLOR_PAIR(items[index].enabled ? 1 : 2));
        }
        (void)addstr(items[index].enabled ? "enabled " : "disabled");
        if (colors) {
            (void)attroff(COLOR_PAIR(items[index].enabled ? 1 : 2));
        }
        if (items[index].enabled && COLS > 37) {
            (void)addnstr("  ", 2);
            (void)addnstr(items[index].warning, COLS - 37);
        }
    }
    (void)mvprintw(LINES - 1, 0, "[%c] %s", spinner,
                   options->wait_for_space ? "Press Space to begin" : "Press Space to skip");
    (void)refresh();
}

enum sn_ui_startup_result sn_ui_startup_show(const struct sn_ui_startup_options *options)
{
    SCREEN *screen;
    bool colors = false;
    enum sn_ui_startup_result result = SN_UI_STARTUP_READY;
    static const char spinner_frames[] = "|/-\\";
    struct timespec started;
    size_t spinner_frame = 0U;
    int key;

    if (options == NULL || (options->delay_ms == 0U && !options->wait_for_space) ||
        !isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        return SN_UI_STARTUP_SKIPPED;
    }
    screen = newterm(NULL, stdout, stdin);
    if (screen == NULL) {
        return SN_UI_STARTUP_SKIPPED;
    }
    (void)set_term(screen);
    char *cursor_capability = tigetstr("cup");
    if (cursor_capability == NULL || cursor_capability == (char *)-1 ||
        LINES < 15 || COLS < 40 || cbreak() == ERR || noecho() == ERR ||
        clock_gettime(CLOCK_MONOTONIC, &started) != 0) {
        (void)endwin();
        delscreen(screen);
        return SN_UI_STARTUP_SKIPPED;
    }
    (void)keypad(stdscr, TRUE);
    (void)curs_set(0);
    if (has_colors() && start_color() != ERR) {
        (void)use_default_colors();
        (void)init_pair(1, COLORS >= 256 ? 65 : COLOR_GREEN, -1);
        (void)init_pair(2, COLORS >= 256 ? 131 : COLOR_RED, -1);
        colors = true;
    }
    display_startup(options, colors, spinner_frames[spinner_frame]);
    for (;;) {
        struct timespec now;
        int64_t elapsed_ms;
        size_t next_frame;
        int wait_ms = 120;

        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            result = SN_UI_STARTUP_FAILED;
            break;
        }
        elapsed_ms = ((int64_t)now.tv_sec - (int64_t)started.tv_sec) * 1000 +
            ((int64_t)now.tv_nsec - (int64_t)started.tv_nsec) / 1000000;
        if (!options->wait_for_space && elapsed_ms >= (int64_t)options->delay_ms) {
            break;
        }
        if (!options->wait_for_space && (int64_t)options->delay_ms - elapsed_ms < wait_ms) {
            wait_ms = (int)((int64_t)options->delay_ms - elapsed_ms);
        }
        next_frame = (size_t)(elapsed_ms / 120) % (sizeof(spinner_frames) - 1U);
        if (next_frame != spinner_frame) {
            spinner_frame = next_frame;
            (void)mvaddch(LINES - 1, 1, spinner_frames[spinner_frame]);
            (void)refresh();
        }
        (void)timeout(wait_ms);
        key = getch();
        if (key == ' ') {
            break;
        }
        if (key == ERR) {
            struct pollfd input = {.fd = STDIN_FILENO, .events = POLLIN};
            int ready = poll(&input, 1U, 0);

            if ((ready < 0 && errno != EINTR) ||
                (ready > 0 && (input.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0)) {
                result = SN_UI_STARTUP_FAILED;
                break;
            }
        }
        if (key == KEY_RESIZE) {
            display_startup(options, colors, spinner_frames[spinner_frame]);
        }
    }
    (void)endwin();
    delscreen(screen);
    return result;
}
