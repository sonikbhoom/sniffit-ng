#include "sniffit_ng/ui.h"
#include "sniffit_ng/ui_startup.h"
#include "test_temp.h"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include "test_scan_frames.h"
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <pcap/pcap.h>
#include <pty.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static void write_be16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)(value & 0xffU);
}

static void seed_full_decode(struct sn_monitor *monitor)
{
    struct sn_full_decode_record *record;
    uint8_t *ip;
    uint8_t *tcp;

    assert(sn_monitor_set_full_decode(monitor, true));
    record = &monitor->full_decode_records[0];
    record->active = true;
    record->protocol = 6U;
    record->endpoints[0] = monitor->flows.entries[0].endpoints[0];
    record->endpoints[1] = monitor->flows.entries[0].endpoints[1];
    record->sequence = 1U;
    record->timestamp.tv_sec = 1700000000;
    record->timestamp.tv_usec = 123456;
    record->link_type = SN_PACKET_LINK_ETHERNET;
    record->captured_length = 61U;
    record->wire_length = 61U;
    record->stored_length = 61U;
    record->bytes[6] = 0x02U;
    record->bytes[11] = 0x01U;
    write_be16(record->bytes + 12U, 0x0800U);
    ip = record->bytes + 14U;
    ip[0] = 0x45U;
    write_be16(ip + 2U, 47U);
    ip[8] = 64U;
    ip[9] = 6U;
    ip[12] = 152U;
    ip[13] = 2U;
    ip[14] = 23U;
    ip[15] = 104U;
    ip[16] = 192U;
    ip[17] = 168U;
    ip[18] = 1U;
    ip[19] = 7U;
    tcp = ip + 20U;
    write_be16(tcp, 40000U);
    write_be16(tcp + 2U, 23U);
    tcp[4] = 0x01U;
    tcp[5] = 0x02U;
    tcp[6] = 0x03U;
    tcp[7] = 0x04U;
    tcp[12] = 0x50U;
    tcp[13] = 0x02U;
    write_be16(tcp + 14U, 0x4000U);
    tcp[20] = 0xffU;
    tcp[21] = 0xfdU;
    tcp[22] = 0x01U;
    tcp[23] = 'U';
    tcp[24] = 'S';
    tcp[25] = 'E';
    tcp[26] = 'R';
    monitor->full_decode_next = 1U;
    monitor->full_decode_count = 1U;
    monitor->full_decode_sequence = 1U;
}

static void seed_flows(struct sn_monitor *monitor)
{
    struct sn_flow *first = &monitor->flows.entries[0];
    struct sn_flow *second = &monitor->flows.entries[1];
    struct sn_flow *ssdp = &monitor->flows.entries[2];

    first->active = true;
    first->protocol = 6U;
    first->endpoints[0].ipv4[0] = 152U;
    first->endpoints[0].ipv4[1] = 2U;
    first->endpoints[0].ipv4[2] = 23U;
    first->endpoints[0].ipv4[3] = 104U;
    first->endpoints[0].port = 40000U;
    first->endpoints[1].ipv4[0] = 192U;
    first->endpoints[1].ipv4[1] = 168U;
    first->endpoints[1].ipv4[2] = 1U;
    first->endpoints[1].ipv4[3] = 7U;
    first->endpoints[1].port = 23U;
    first->packets[0] = 1U;
    first->tcp_syn_only_no_payload = true;
    (void)snprintf(first->security_advisory, sizeof(first->security_advisory),
                   "SECURITY: unencrypted and unauthenticated diagnostic traffic");
    first->decode_history_count = 1U;
    (void)snprintf(first->decode_history[0].text,
                   sizeof(first->decode_history[0].text), "ICMP Echo request");

    second->active = true;
    second->protocol = 17U;
    second->endpoints[0].ipv4[0] = 192U;
    second->endpoints[0].ipv4[1] = 168U;
    second->endpoints[0].ipv4[2] = 1U;
    second->endpoints[0].ipv4[3] = 7U;
    second->endpoints[0].port = 40001U;
    second->endpoints[1].ipv4[0] = 192U;
    second->endpoints[1].ipv4[1] = 0U;
    second->endpoints[1].ipv4[2] = 2U;
    second->endpoints[1].ipv4[3] = 1U;
    second->endpoints[1].port = 53U;
    second->packets[0] = 1U;

    ssdp->active = true;
    ssdp->protocol = 17U;
    ssdp->endpoints[0] = (struct sn_flow_endpoint){.ipv4 = {192U, 0U, 2U, 6U}, .port = 58494U};
    ssdp->endpoints[1] = (struct sn_flow_endpoint){.ipv4 = {239U, 255U, 255U, 250U}, .port = 1900U};
    ssdp->packets[0] = 3U;
}

struct ui_poll_context {
    struct sn_monitor *monitor;
    int trigger_fd;
    int acknowledgment_fd;
    bool injected;
    bool second_injected;
};

static void inject_mdns(struct sn_monitor *monitor)
{
    uint8_t frame[54U] = {0};
    uint8_t *ip = frame + 14U;
    uint8_t *udp = ip + 20U;
    size_t before = sn_monitor_full_decode_count(monitor);
    struct sn_capture_packet packet = {
        .data = frame, .captured_length = sizeof(frame), .wire_length = sizeof(frame),
        .timestamp = {.tv_sec = 1700000003}, .link_type = SN_PACKET_LINK_ETHERNET
    };

    write_be16(frame + 12U, 0x0800U);
    ip[0] = 0x45U;
    write_be16(ip + 2U, 40U);
    ip[8] = 255U;
    ip[9] = 17U;
    memcpy(ip + 12U, (const uint8_t[]){192U, 0U, 2U, 190U, 224U, 0U, 0U, 251U}, 8U);
    write_be16(udp, 5353U);
    write_be16(udp + 2U, 5353U);
    write_be16(udp + 4U, 20U);
    udp[8] = 0xcaU;
    udp[9] = 0xfeU;

    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_full_decode_count(monitor) == before);
    assert(sn_monitor_set_hex_views(monitor, false, true));
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_full_decode_count(monitor) == 1U);
    assert(sn_monitor_full_decode_at(monitor, 0U)->protocol == 17U);
}

static enum sn_ui_poll_result inject_new_flow(void *opaque, const char **status)
{
    struct ui_poll_context *context = opaque;
    struct sn_flow *selected = &context->monitor->flows.entries[0];
    char trigger;

    (void)status;
    if (context->second_injected) {
        if (read(context->trigger_fd, &trigger, 1U) == 1 && trigger == 'm') {
            inject_mdns(context->monitor);
            assert(write(context->acknowledgment_fd, "m", 1U) == 1);
            return SN_UI_POLL_UPDATED;
        }
        return SN_UI_POLL_IDLE;
    }
    if (context->injected) {
        uint8_t frame[54U] = {0};
        uint8_t *ip = frame + 14U;
        uint8_t *tcp = ip + 20U;
        struct sn_capture_packet packet = {0};

        if (read(context->trigger_fd, &trigger, 1U) != 1) {
            return SN_UI_POLL_IDLE;
        }
        context->second_injected = true;
        write_be16(frame + 12U, 0x0800U);
        ip[0] = 0x45U;
        write_be16(ip + 2U, 40U);
        ip[8] = 64U;
        ip[9] = 6U;
        ip[12] = 10U;
        ip[15] = 1U;
        ip[16] = 10U;
        ip[19] = 2U;
        write_be16(tcp, 22U);
        write_be16(tcp + 2U, 1234U);
        tcp[12] = 0x50U;
        tcp[13] = 0x10U;
        packet.data = frame;
        packet.captured_length = sizeof(frame);
        packet.wire_length = sizeof(frame);
        packet.timestamp.tv_sec = 1700000002;
        packet.link_type = SN_PACKET_LINK_ETHERNET;
        assert(sn_monitor_process(context->monitor, &packet) ==
               SN_MONITOR_PROCESSED);
         assert(context->monitor->stats.tcp_packets == 2U);
        return SN_UI_POLL_UPDATED;
    }
    if (read(context->trigger_fd, &trigger, 1U) != 1) {
        return SN_UI_POLL_IDLE;
    }

    context->injected = true;
    selected->packets[0] = 2U;
    if (context->monitor->full_decode_enabled) {
        struct sn_full_decode_record *previous =
            &context->monitor->full_decode_records[0];
        struct sn_full_decode_record *next =
            &context->monitor->full_decode_records[1];

        *next = *previous;
        next->sequence = 2U;
        next->bytes[55] = 0xfbU;
        next->bytes[56] = 0x03U;
        context->monitor->full_decode_next = 2U;
        context->monitor->full_decode_count = 2U;
        context->monitor->full_decode_sequence = 2U;
    }
    {
        static const uint8_t banner[] = "SSH-2.0-OpenSSH_9.6\r\n";
        uint8_t frame[54U + sizeof(banner)] = {0};
        uint8_t *ip = frame + 14U;
        uint8_t *tcp = ip + 20U;
        struct sn_capture_packet packet = {0};

        frame[6] = 0x02U;
        frame[11] = 0x01U;
        write_be16(frame + 12U, 0x0800U);
        ip[0] = 0x45U;
        write_be16(ip + 2U, (uint16_t)(20U + 20U + sizeof(banner) - 1U));
        ip[8] = 64U;
        ip[9] = 6U;
        ip[12] = 10U;
        ip[15] = 2U;
        ip[16] = 10U;
        ip[19] = 1U;
        write_be16(tcp, 22U);
        write_be16(tcp + 2U, 1234U);
        tcp[3] = 0x16U;
        tcp[4] = 0x01U;
        tcp[5] = 0x02U;
        tcp[6] = 0x03U;
        tcp[7] = 0x04U;
        tcp[12] = 0x50U;
        tcp[13] = 0x02U;
        memcpy(frame + 54U, banner, sizeof(banner) - 1U);
        packet.data = frame;
        packet.captured_length = sizeof(frame);
        packet.wire_length = sizeof(frame);
        packet.timestamp.tv_sec = 1700000001;
        packet.timestamp.tv_usec = 234567;
        packet.link_type = SN_PACKET_LINK_ETHERNET;

        context->monitor->events[0] = (struct sn_monitor_event){
            .kind = SN_MONITOR_FLOW_UPDATED,
            .flow = *selected
        };
        context->monitor->event_head = 0U;
        context->monitor->event_count = 1U;
        assert(sn_monitor_process(context->monitor, &packet) ==
               SN_MONITOR_PROCESSED);
    }
    return SN_UI_POLL_UPDATED;
}

static bool read_until(int fd, char *output, size_t capacity, size_t *length,
                       const char *text, int timeout_ms)
{
    struct pollfd descriptor = {.fd = fd, .events = POLLIN};

    if (strstr(output, text) != NULL) {
        return true;
    }
    while (*length + 1U < capacity) {
        ssize_t bytes_read;
        int ready = poll(&descriptor, 1U, timeout_ms);

        if (ready <= 0) {
            return false;
        }
        bytes_read = read(fd, output + *length, capacity - *length - 1U);
        if (bytes_read <= 0) {
            return false;
        }
        *length += (size_t)bytes_read;
        output[*length] = '\0';
        if (strstr(output, text) != NULL) {
            return true;
        }
    }
    return false;
}

static size_t count_occurrences(const char *text, const char *needle)
{
    size_t count = 0U;
    size_t needle_length = strlen(needle);

    while ((text = strstr(text, needle)) != NULL) {
        ++count;
        text += needle_length;
    }
    return count;
}

static void test_startup_screen(const char *terminal, unsigned short columns,
                                unsigned short rows, bool manual, unsigned int delay_ms,
                                const char *enabled_color, const char *disabled_color)
{
    struct winsize size = {.ws_row = rows, .ws_col = columns};
    char output[16384] = {0};
    size_t output_length = 0U;
    int master_fd;
    int status;
    pid_t child = forkpty(&master_fd, NULL, NULL, &size);

    assert(child >= 0);
    if (child == 0) {
        const struct sn_ui_startup_options options = {
            .program = "/example/sniffit-dns",
            .delay_ms = delay_ms,
            .wait_for_space = manual,
            .payload_inspection = true,
            .all_packet_hex = true,
            .tainted_extensions = true,
            .cve_2026_142748_detection = true,
        };
        struct timespec started;
        struct timespec ended;

        (void)setenv("TERM", terminal, 1);
        assert(clock_gettime(CLOCK_MONOTONIC, &started) == 0);
        assert(sn_ui_startup_show(&options) == SN_UI_STARTUP_READY);
        assert(clock_gettime(CLOCK_MONOTONIC, &ended) == 0);
        if (!manual) {
            int64_t elapsed_ms = ((int64_t)ended.tv_sec - started.tv_sec) * 1000 +
                ((int64_t)ended.tv_nsec - started.tv_nsec) / 1000000;

            assert(elapsed_ms >= (int64_t)delay_ms - 10);
        }
        (void)printf("STARTUP_COMPLETE\n");
        (void)fflush(stdout);
        _exit(0);
    }
    if (!read_until(master_fd, output, sizeof(output), &output_length,
                    manual ? "Press Space to begin" : "Press Space to skip", 2000)) {
        (void)fprintf(stderr, "startup screen did not render for TERM=%s %ux%u:\n%s\n",
                      terminal, columns, rows, output);
        assert(false);
    }
    assert(strstr(output, "sniffit-dns startup") != NULL);
    if (strstr(output, "Payload inspection") == NULL || strstr(output, "enabled") == NULL) {
        (void)fprintf(stderr, "startup output for %s:\n%s\n", terminal, output);
    }
    assert(strstr(output, "Payload inspection") != NULL && strstr(output, "enabled") != NULL);
    assert(strstr(output, "All packet hex/ASCII") != NULL);
    assert(strstr(output, "Telnet packet hex") != NULL && strstr(output, "disabled") != NULL);
    assert(strstr(output, "may inspect packets") != NULL);
    assert(strstr(output, "CVE-2026-142748 detection") != NULL);
    assert(strstr(output, "not RCE") != NULL);
    if (enabled_color != NULL) {
        assert(strstr(output, enabled_color) != NULL && strstr(output, disabled_color) != NULL);
    } else {
        /* Only SGR foreground colours count; cursor motion such as ESC[3B is allowed. */
        for (const char *escape = strstr(output, "\033[3"); escape != NULL;
             escape = strstr(escape + 1, "\033[3")) {
            assert(!(escape[3] >= '0' && escape[3] <= '9' &&
                     (escape[4] == 'm' || escape[4] == ';')));
        }
    }
    if (manual) {
        output[0] = '\0';
        output_length = 0U;
        assert(write(master_fd, "x", 1U) == 1);
        assert(read_until(master_fd, output, sizeof(output), &output_length, "/", 1000));
        assert(waitpid(child, &status, WNOHANG) == 0);
        assert(write(master_fd, " ", 1U) == 1);
    } else {
        assert(read_until(master_fd, output, sizeof(output), &output_length, "/", 1000));
    }
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "STARTUP_COMPLETE", 2000));
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(close(master_fd) == 0);
}

static void test_startup_suppressed(void)
{
    const struct sn_ui_startup_options options = {.delay_ms = 0U};

    assert(sn_ui_startup_show(&options) == SN_UI_STARTUP_SKIPPED);
    assert(sn_ui_startup_show(NULL) == SN_UI_STARTUP_SKIPPED);
}

static void test_startup_space_skips_delay(void)
{
    struct winsize size = {.ws_row = 18U, .ws_col = 80U};
    char output[16384] = {0};
    size_t output_length = 0U;
    int master_fd;
    int status;
    pid_t child = forkpty(&master_fd, NULL, NULL, &size);

    assert(child >= 0);
    if (child == 0) {
        const struct sn_ui_startup_options options = {
            .program = "sniffit-ng", .delay_ms = 5000U
        };

        (void)setenv("TERM", "xterm-256color", 1);
        assert(sn_ui_startup_show(&options) == SN_UI_STARTUP_READY);
        (void)printf("STARTUP_COMPLETE\n");
        (void)fflush(stdout);
        _exit(0);
    }
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Press Space to skip", 2000));
    assert(write(master_fd, " ", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "STARTUP_COMPLETE", 2000));
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(close(master_fd) == 0);
}

static void test_startup_interrupt(int signal_number)
{
    struct winsize size = {.ws_row = 18U, .ws_col = 80U};
    char output[16384] = {0};
    size_t output_length = 0U;
    struct termios attributes;
    int master_fd;
    int status;
    pid_t child = forkpty(&master_fd, NULL, NULL, &size);

    assert(child >= 0);
    if (child == 0) {
        const struct sn_ui_startup_options options = {
            .program = "sniffit-ng", .wait_for_space = true
        };

        (void)setenv("TERM", "xterm-256color", 1);
        (void)sn_ui_startup_show(&options);
        _exit(0);
    }
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Press Space to begin", 2000));
    assert(kill(child, signal_number) == 0);
    assert(waitpid(child, &status, 0) == child);
    assert(tcgetattr(master_fd, &attributes) == 0);
    assert((attributes.c_lflag & (ICANON | ECHO)) == (ICANON | ECHO));
    assert(close(master_fd) == 0);
}

static void close_startup_input(int signal_number)
{
    (void)signal_number;
    (void)close(STDIN_FILENO);
}

static void test_startup_input_failure(void)
{
    struct winsize size = {.ws_row = 18U, .ws_col = 80U};
    char output[16384] = {0};
    size_t output_length = 0U;
    int master_fd;
    int status;
    pid_t child = forkpty(&master_fd, NULL, NULL, &size);

    assert(child >= 0);
    if (child == 0) {
        const struct sn_ui_startup_options options = {
            .program = "sniffit-ng", .wait_for_space = true
        };
        struct sigaction action = {0};

        (void)setenv("TERM", "xterm-256color", 1);
        action.sa_handler = close_startup_input;
        assert(sigemptyset(&action.sa_mask) == 0);
        assert(sigaction(SIGUSR1, &action, NULL) == 0);
        assert(sn_ui_startup_show(&options) == SN_UI_STARTUP_FAILED);
        (void)printf("STARTUP_INPUT_FAILED\n");
        (void)fflush(stdout);
        _exit(0);
    }
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Press Space to begin", 2000));
    assert(kill(child, SIGUSR1) == 0);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "STARTUP_INPUT_FAILED", 2000));
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(close(master_fd) == 0);
}

static void test_frontend_cli_startup(const char *binary, const char *heading, bool suppressed)
{
    struct winsize size = {.ws_row = 24U, .ws_col = 100U};
    char config_path[4096];
    char pcap_path[4096];
    char output[16384] = {0};
    size_t output_length = 0U;
    int config_fd;
    int pcap_fd;
    int master_fd;
    int status;
    FILE *config_file;
    pcap_t *dead_capture;
    pcap_dumper_t *dumper;
    pid_t child;

    assert(sn_test_temp_template(config_path, sizeof(config_path), "sn-startup-config"));
    assert(sn_test_temp_template(pcap_path, sizeof(pcap_path), "sn-startup-pcap"));
    config_fd = mkstemp(config_path);
    assert(config_fd >= 0);
    config_file = fdopen(config_fd, "w");
    assert(config_file != NULL);
    assert(fputs(suppressed ?
                 "startup_delay_ms = 0\ntainted_extensions = true\n"
                 SN_CONFIG_PLUGIN_ACK_COMMENT "\n" :
                 "startup_delay_ms = 0\nstartup_wait_for_space = true\n",
                 config_file) >= 0);
    assert(fclose(config_file) == 0);
    pcap_fd = mkstemp(pcap_path);
    assert(pcap_fd >= 0 && close(pcap_fd) == 0);
    dead_capture = pcap_open_dead(DLT_EN10MB, 256);
    assert(dead_capture != NULL);
    dumper = pcap_dump_open(dead_capture, pcap_path);
    assert(dumper != NULL);
    pcap_dump_close(dumper);
    pcap_close(dead_capture);
    child = forkpty(&master_fd, NULL, NULL, &size);
    assert(child >= 0);
    if (child == 0) {
        (void)setenv("TERM", "xterm-256color", 1);
        execl(binary, binary, "--read-pcap", pcap_path,
              "--config", config_path, (char *)NULL);
        _exit(127);
    }
    if (!suppressed) {
        assert(read_until(master_fd, output, sizeof(output), &output_length,
                          "Press Space to begin", 3000));
        assert(strstr(output, heading) != NULL);
        output[0] = '\0';
        output_length = 0U;
        assert(read_until(master_fd, output, sizeof(output), &output_length, "/", 1000));
        assert(strstr(output, "q quit") == NULL);
        assert(waitpid(child, &status, WNOHANG) == 0);
        assert(write(master_fd, " ", 1U) == 1);
    }
    assert(read_until(master_fd, output, sizeof(output), &output_length, "q quit", 3000));
    if (suppressed) {
        assert(strstr(output, heading) == NULL);
        assert(strstr(output, "external decoder plugins are enabled") != NULL);
    }
    assert(write(master_fd, "q", 1U) == 1);
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(close(master_fd) == 0);

    assert(unlink(config_path) == 0 && unlink(pcap_path) == 0);
}

static void test_all_full_decode_cli_replay(void)
{
    struct winsize size = {.ws_row = 45U, .ws_col = 80U};
    struct pcap_pkthdr header = {0};
    uint8_t frame[614U] = {0};
    uint8_t icmp_frame[50U] = {0};
    uint8_t *ip = frame + 14U;
    uint8_t *tcp = ip + 20U;
    char config_path[4096];
    char pcap_path[4096];
    char output[32768] = {0};
    size_t output_length = 0U;
    int config_fd;
    int pcap_fd;
    int master_fd;
    int status;
    FILE *config_file;
    pcap_t *dead_capture;
    pcap_dumper_t *dumper;
    pid_t child;

    assert(sn_test_temp_template(config_path, sizeof(config_path), "sn-all-decode-config"));
    assert(sn_test_temp_template(pcap_path, sizeof(pcap_path), "sn-all-decode-pcap"));
    config_fd = mkstemp(config_path);
    assert(config_fd >= 0);
    config_file = fdopen(config_fd, "w");
    assert(config_file != NULL);
    assert(fputs("startup_delay_ms = 0\nhide_protocol =\nall_full_decode = true\n"
                 SN_CONFIG_DECODE_ACK_COMMENT "\n", config_file) >= 0);
    assert(fclose(config_file) == 0);
    pcap_fd = mkstemp(pcap_path);
    assert(pcap_fd >= 0 && close(pcap_fd) == 0);
    dead_capture = pcap_open_dead(DLT_EN10MB, 1024);
    assert(dead_capture != NULL);
    dumper = pcap_dump_open(dead_capture, pcap_path);
    assert(dumper != NULL);
    write_be16(frame + 12U, 0x0800U);
    ip[0] = 0x45U;
    write_be16(ip + 2U, 600U);
    ip[8] = 64U;
    ip[9] = 6U;
    ip[12] = 192U;
    ip[14] = 2U;
    ip[15] = 1U;
    ip[16] = 192U;
    ip[18] = 2U;
    ip[19] = 2U;
    write_be16(tcp, 40000U);
    write_be16(tcp + 2U, 80U);
    tcp[12] = 0x50U;
    tcp[13] = 0x18U;
    memset(frame + 54U, 'x', sizeof(frame) - 54U);
    memcpy(frame + 54U, "GET / HTTP/1.0\r\n", 16U);
    memcpy(frame + 80U, "ABC", 3U);
    frame[83] = 0x1bU;
    frame[84] = 0x7fU;
    frame[85] = 0x80U;
    frame[86] = 'Z';
    frame[87] = '9';
    memcpy(frame + 320U, "MIDPOINT", 8U);
    memcpy(frame + 608U, "ENDXYZ", 6U);
    header.ts.tv_sec = 1700000000;
    header.caplen = header.len = sizeof(frame);
    pcap_dump((u_char *)dumper, &header, frame);
    write_be16(ip + 2U, 50U);
    write_be16(tcp + 2U, 443U);
    frame[54] = 0x17U;
    frame[55] = 0x03U;
    memcpy(frame + 56U, "CIP", 3U);
    frame[59] = 0x1bU;
    frame[60] = 0x7fU;
    frame[61] = 0x80U;
    frame[62] = 'E';
    frame[63] = 'R';
    header.ts.tv_sec = 1700000001;
    header.caplen = header.len = 64U;
    pcap_dump((u_char *)dumper, &header, frame);
    write_be16(icmp_frame + 12U, 0x0800U);
    icmp_frame[14] = 0x45U;
    write_be16(icmp_frame + 16U, 36U);
    icmp_frame[22] = 64U;
    icmp_frame[23] = 1U;
    icmp_frame[26] = 192U;
    icmp_frame[29] = 3U;
    icmp_frame[30] = 192U;
    icmp_frame[33] = 4U;
    icmp_frame[34] = 8U;
    memcpy(icmp_frame + 42U, "PINGTEST", 8U);
    header.ts.tv_sec = 1700000002;
    header.caplen = header.len = sizeof(icmp_frame);
    pcap_dump((u_char *)dumper, &header, icmp_frame);
    assert(pcap_dump_flush(dumper) == 0);
    pcap_dump_close(dumper);
    pcap_close(dead_capture);

    child = forkpty(&master_fd, NULL, NULL, &size);
    assert(child >= 0);
    if (child == 0) {
        (void)setenv("TERM", "xterm-256color", 1);
        execl(GENERAL_CLI_PATH, GENERAL_CLI_PATH, "--read-pcap", pcap_path,
              "--config", config_path, (char *)NULL);
        _exit(127);
    }
    assert(read_until(master_fd, output, sizeof(output), &output_length, "q quit", 3000));
    assert(strstr(output, "sensitive built-in decoding is enabled") != NULL);
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\n", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "|ENDXYZ|", 2000));
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\x0c", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "ENDXYZ", 2000));
    assert(strstr(output, "MIDPOINT") == NULL);
    assert(strstr(output, "A 192.0.2.1:") != NULL);
    assert(strstr(output, "Services A/B:") != NULL);
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\033OH", 3U) == 3);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "ABC...Z9", 2000));
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\033[6~", 4U) == 4);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "MIDPOINT", 2000));
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\033[5~", 4U) == 4);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "ABC...Z9", 2000));
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\033OF", 3U) == 3);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "ENDXYZ", 2000));
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\nj\n", 3U) == 3);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "CIP...ER", 2000));
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\nj\n", 3U) == 3);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "PINGTE", 2000));
    assert(strstr(output, "No payload bytes are retained") == NULL);
    assert(write(master_fd, "qq", 2U) == 2);
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(close(master_fd) == 0);

    config_file = fopen(config_path, "w");
    assert(config_file != NULL);
    assert(fputs("startup_delay_ms = 0\nhide_protocol =\nall_full_decode = false\n"
                 SN_CONFIG_DECODE_ACK_COMMENT "\n", config_file) >= 0);
    assert(fclose(config_file) == 0);
    output[0] = '\0';
    output_length = 0U;
    child = forkpty(&master_fd, NULL, NULL, &size);
    assert(child >= 0);
    if (child == 0) {
        (void)setenv("TERM", "xterm-256color", 1);
        execl(GENERAL_CLI_PATH, GENERAL_CLI_PATH, "--read-pcap", pcap_path,
              "--config", config_path, (char *)NULL);
        _exit(127);
    }
    assert(read_until(master_fd, output, sizeof(output), &output_length, "q quit", 3000));
    assert(strstr(output, "sensitive built-in decoding is enabled") == NULL);
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\n", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "HTTP request method=GET", 2000));
    assert(!read_until(master_fd, output, sizeof(output), &output_length,
                       "FULL DECODE #", 100));
    assert(strstr(output, "ABC...Z9") == NULL);
    assert(write(master_fd, "\033\033", 2U) == 2);
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(close(master_fd) == 0);
    assert(unlink(config_path) == 0 && unlink(pcap_path) == 0);
}

static void test_scancap_cli_replay(void)
{
    static const struct scan_ip_spec scanner = {
        .source = {198U, 51U, 100U, 7U}, .destination = {192U, 0U, 2U, 10U}, .ttl = 52U,
    };
    static const struct scan_ip_spec client = {
        .source = {203U, 0U, 113U, 44U}, .destination = {192U, 0U, 2U, 10U}, .ttl = 60U,
    };
    struct winsize size = {.ws_row = 24U, .ws_col = 100U};
    struct pcap_pkthdr header = {0};
    char config_path[4096];
    char pcap_path[4096];
    char root[4096];
    char directory[4200];
    char output[32768] = {0};
    uint8_t frame[SCAN_FRAME_CAPACITY];
    uint8_t transport[128];
    size_t output_length = 0U;
    struct stat info;
    int config_fd;
    int pcap_fd;
    int master_fd;
    int status;
    pcap_t *dead_capture;
    pcap_dumper_t *dumper;
    pid_t child;
    DIR *listing;
    struct dirent *entry;

    assert(sn_test_temp_template(config_path, sizeof(config_path), "sn-scancap-config"));
    assert(sn_test_temp_template(pcap_path, sizeof(pcap_path), "sn-scancap-pcap"));
    assert(sn_test_temp_template(root, sizeof(root), "sn-scancap-db"));
    assert(mkdtemp(root) != NULL);
    assert(snprintf(directory, sizeof(directory), "%s/scancap", root) > 0);
    config_fd = mkstemp(config_path);
    assert(config_fd >= 0);
    assert(write(config_fd, "startup_delay_ms = 0\n", 21U) == 21);
    assert(close(config_fd) == 0);
    pcap_fd = mkstemp(pcap_path);
    assert(pcap_fd >= 0 && close(pcap_fd) == 0);
    dead_capture = pcap_open_dead(DLT_EN10MB, SCAN_FRAME_CAPACITY);
    assert(dead_capture != NULL);
    dumper = pcap_dump_open(dead_capture, pcap_path);
    assert(dumper != NULL);
    header.ts.tv_sec = 1793491200;
    header.caplen = header.len = (bpf_u_int32)scan_build_frame(
        frame, &scanner, 6U, transport,
        scan_build_tcp(transport, 40000U, 23U, 0x29U, 1024U, NULL, 0U, 0U));
    pcap_dump((u_char *)dumper, &header, frame);
    header.caplen = header.len = (bpf_u_int32)scan_build_frame(
        frame, &client, 6U, transport,
        scan_build_tcp(transport, 50000U, 443U, 0x18U, 501U, NULL, 0U, 20U));
    pcap_dump((u_char *)dumper, &header, frame);
    pcap_dump_close(dumper);
    pcap_close(dead_capture);

    child = forkpty(&master_fd, NULL, NULL, &size);
    assert(child >= 0);
    if (child == 0) {
        (void)setenv("TERM", "xterm-256color", 1);
        execl(SCANCAP_CLI_PATH, SCANCAP_CLI_PATH, "--read-pcap", pcap_path,
              "--config", config_path, "--scan-db", directory, "--theme", "unicorn",
              (char *)NULL);
        _exit(127);
    }
    assert(read_until(master_fd, output, sizeof(output), &output_length, "q quit", 3000));
    assert(strstr(output, "48;5;53") != NULL);
    assert(strstr(output, "recorded=1 ") != NULL);
    assert(strstr(output, "scan / trace") != NULL);
    assert(strstr(output, "198.51.100.7") != NULL);
    assert(strstr(output, "203.0.113.44") == NULL);
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\n", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length, "| SCAN xmas", 2000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "FP tcp:t64:df0:w1024:o=", 2000));
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "r", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "No connection selected.", 2000));
    assert(write(master_fd, "qq", 2U) == 2);
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(close(master_fd) == 0);

    assert(stat(directory, &info) == 0 && (info.st_mode & 0777U) == 0700U);
    listing = opendir(directory);
    assert(listing != NULL);
    while ((entry = readdir(listing)) != NULL) {
        char path[4500];

        if (entry->d_name[0] == '.') {
            continue;
        }
        assert(snprintf(path, sizeof(path), "%s/%s", directory, entry->d_name) > 0);
        assert(stat(path, &info) == 0 && (info.st_mode & 0777U) == 0600U);
        assert(unlink(path) == 0);
    }
    closedir(listing);
    assert(rmdir(directory) == 0 && rmdir(root) == 0);
    assert(unlink(config_path) == 0 && unlink(pcap_path) == 0);
}

int main(void)
{
    struct winsize terminal_size = {0};
    int trigger_pipe[2];
    int acknowledgment_pipe[2];
    int master_fd;
    pid_t child;
    int child_status;
    char output[16384] = {0};
    size_t output_length = 0U;
    bool details_opened;
    bool new_flow_visible_while_open;
    bool details_followed_highlight;
    bool source_filter_applied;
    bool source_filter_cleared;
    bool protocol_filter_applied;
    bool filters_cleared_by_reset;
    bool ssh_header_dump_visible;
    bool ssh_header_row_visible;

    test_startup_suppressed();
    test_startup_space_skips_delay();
    test_startup_screen("xterm-256color", 80U, 18U, true, 0U,
                        "\033[38;5;65m", "\033[38;5;131m");
    test_startup_screen("xterm", 100U, 24U, false, 150U, "\033[32m", "\033[31m");
    test_startup_screen("vt100", 80U, 18U, false, 150U, NULL, NULL);
    test_startup_interrupt(SIGINT);
    test_startup_interrupt(SIGTERM);
    test_startup_input_failure();
    test_frontend_cli_startup(GENERAL_CLI_PATH, "sniffit-ng startup", false);
    test_frontend_cli_startup(DNS_CLI_PATH, "sniffit-dns startup", false);
    test_frontend_cli_startup(LAN_CLI_PATH, "sniffit-lan startup", false);
    test_frontend_cli_startup(ROUTING_CLI_PATH, "sniffit-routing startup", false);
    test_frontend_cli_startup(DNS_CLI_PATH, "sniffit-dns startup", true);
    test_all_full_decode_cli_replay();
    test_scancap_cli_replay();

    terminal_size.ws_row = 18U;
    terminal_size.ws_col = 40U;
    assert(pipe(trigger_pipe) == 0);
    assert(pipe(acknowledgment_pipe) == 0);
    assert(fcntl(trigger_pipe[0], F_SETFL, O_NONBLOCK) == 0);
    child = forkpty(&master_fd, NULL, NULL, &terminal_size);
    assert(child >= 0);
    if (child == 0) {
        struct sn_monitor *monitor = calloc(1U, sizeof(*monitor));
        struct sn_network_info network_info = {.interface_name = "lo"};
        struct ui_poll_context poll_context;
        if (monitor == NULL) {
            _exit(127);
        }
        (void)setenv("TERM", "xterm-256color", 1);
        sn_monitor_init(monitor, UINT64_MAX);
        poll_context = (struct ui_poll_context){
            .monitor = monitor,
            .trigger_fd = trigger_pipe[0],
            .acknowledgment_fd = acknowledgment_pipe[1]
        };
        int result = sn_ui_run(monitor, &network_info, false, false,
                               NULL, 0U, NULL, 0U,
                               SN_UI_SERVICE_GENERAL,
                               NULL, &poll_context);
        sn_monitor_destroy(monitor);
        free(monitor);
        _exit(result);
    }
    (void)close(trigger_pipe[0]);
    (void)close(acknowledgment_pipe[1]);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Sniffit NG | COMPACT", 2000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "PROTO  ENDPOINTS", 2000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "j/k move", 2000));
    assert(write(master_fd, "q", 1U) == 1);
    assert(waitpid(child, &child_status, 0) == child);
    assert(WIFEXITED(child_status) && WEXITSTATUS(child_status) == 0);
    assert(close(master_fd) == 0);
    assert(close(trigger_pipe[1]) == 0);
    assert(close(acknowledgment_pipe[0]) == 0);
    output[0] = '\0';
    output_length = 0U;

    terminal_size.ws_row = 45U;
    terminal_size.ws_col = 80U;
    assert(pipe(trigger_pipe) == 0);
    assert(pipe(acknowledgment_pipe) == 0);
    assert(fcntl(trigger_pipe[0], F_SETFL, O_NONBLOCK) == 0);
    child = forkpty(&master_fd, NULL, NULL, &terminal_size);
    assert(child >= 0);
    if (child == 0) {
        struct sn_monitor monitor;
        enum sn_decoder_mode decoder_modes[SN_DECODER_MODULE_COUNT] = {0};
        struct sn_network_info network_info = {
            .interface_name = "ppp0",
            .local_ipv4 = "192.168.1.7",
            .external_ipv4 = "203.0.113.7"
        };
        struct ui_poll_context poll_context;
        const struct sn_ui_priority_port priority_ports[] = {
            {.protocol = 6U, .port = 23U},
            {.protocol = 17U, .port = 53U}
        };
        const struct sn_ui_startup_options startup = {
            .program = "sniffit-ng", .wait_for_space = true, .delay_ms = 1000U
        };

        (void)close(trigger_pipe[1]);
        (void)close(acknowledgment_pipe[0]);
        (void)setenv("TERM", "xterm-256color", 1);
        assert(sn_ui_startup_show(&startup) == SN_UI_STARTUP_READY);
        sn_monitor_init(&monitor, UINT64_MAX);
        decoder_modes[SN_DECODER_SSH] = SN_DECODER_RAW;
        sn_monitor_set_decode_options(&monitor, false, false, decoder_modes);
        seed_flows(&monitor);
        seed_full_decode(&monitor);
        poll_context = (struct ui_poll_context){
            .monitor = &monitor,
            .trigger_fd = trigger_pipe[0],
            .acknowledgment_fd = acknowledgment_pipe[1]
        };
        int result = sn_ui_run(&monitor, &network_info, false, false,
                       priority_ports,
                       sizeof(priority_ports) / sizeof(priority_ports[0]),
                       NULL, 0U,
                       SN_UI_SERVICE_GENERAL,
                       inject_new_flow, &poll_context);
        sn_monitor_destroy(&monitor);
        _exit(result);
    }

    (void)close(trigger_pipe[0]);
    (void)close(acknowledgment_pipe[1]);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Press Space to begin", 2000));
    assert(write(master_fd, " ", 1U) == 1);
    output[0] = '\0';
    output_length = 0U;
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "ppp0 ", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "FULL DECODE", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "192.168.1.7", 1000));
    assert(strstr(output, "external 203.0.113.7") != NULL);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "q quit", 1000));
    assert(strstr(output, "<->") != NULL);
    assert(count_occurrences(output, "\033[38;5;65m") == 1U);
    assert(strstr(output, "\033[38;5;131m") != NULL);
    assert(strstr(output, "DIRECTION") == NULL);
    assert(strstr(output, "IN?") == NULL);
    assert(strstr(output, "t priority") == NULL);

    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "1", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "host (IPv4 or all):", 1000));
    assert(!read_until(master_fd, output, sizeof(output), &output_length,
                       "__filter_input_probe__", 100));
    assert(write(master_fd, "192.168.1.7\n", sizeof("192.168.1.7\n") - 1U) ==
           (ssize_t)(sizeof("192.168.1.7\n") - 1U));
    source_filter_applied = read_until(master_fd, output, sizeof(output),
                                       &output_length, "192.168.1.7:All/0", 1000);
    assert(source_filter_applied);

    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "1", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "host (IPv4 or all):", 1000));
    assert(write(master_fd, "all\n", sizeof("all\n") - 1U) ==
           (ssize_t)(sizeof("all\n") - 1U));
    source_filter_cleared = read_until(master_fd, output, sizeof(output),
                                       &output_length, "All:All/0", 1000);
    assert(source_filter_cleared);

    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\n", 1U) == 1);
    details_opened = read_until(master_fd, output, sizeof(output), &output_length,
                                "TCP flow", 1000);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "SYN ONLY / NO PAYLOAD", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "152.2.23.104:40000", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "FULL DECODE #1", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "captured=61", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "wire=61", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "stored=61", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "link=Ethernet", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Local-link MAC src=02:00", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Packet claims: 152.2.23.104:40000", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "flags=0x02 ns=0 [SYN]", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "ns=0", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "IP source is unauthenticated", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "ff fd 01", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "USER", 1000));
        assert(read_until(master_fd, output, sizeof(output), &output_length,
                 "SECURITY: unencrypted and", 1000));
        assert(read_until(master_fd, output, sizeof(output), &output_length,
                          "unauthenticated", 1000));
        assert(read_until(master_fd, output, sizeof(output), &output_length,
                          "diagnostic traffic", 1000));
        assert(strstr(output, "Bytes A>B/B>A: 1/0") <
            strstr(output, "SECURITY: unencrypted and"));
        assert(strstr(output, "| SECURITY:") == NULL);
    if (details_opened) {
        assert(write(trigger_pipe[1], "x", 1U) == 1);
    }
    new_flow_visible_while_open = read_until(master_fd, output, sizeof(output),
                                             &output_length, "10.0.0.1", 2000);
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\033OB\033OB", 6U) == 6);
    details_followed_highlight =
        read_until(master_fd, output, sizeof(output), &output_length,
                   "SSH HEADER VIEW", 1000);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "SECURITY: SSH payload is not decoded", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "FULL DECODE #1", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Local-link MAC src=02:00", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Packet claims:", 1000));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "SSH identification: SSH-2.0-OpenSSH_9.6", 1000));
    ssh_header_dump_visible =
        read_until(master_fd, output, sizeof(output), &output_length,
                   "Hex bytes include link", 1000);
    ssh_header_row_visible =
        read_until(master_fd, output, sizeof(output), &output_length,
                   "0000  00 00 00 00 00 00", 1000);
    assert(strstr(output, "de ad be ef") == NULL);
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "n", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Packet totals: IP 1  TCP 1", 1000));
    assert(write(trigger_pipe[1], "y", 1U) == 1);
    assert(write(master_fd, "nn", 2U) == 2);
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "\n1", 2U) == 2);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "host (IPv4 or all):", 1000));
    assert(write(master_fd, "192.168.1.7\n", sizeof("192.168.1.7\n") - 1U) ==
           (ssize_t)(sizeof("192.168.1.7\n") - 1U));
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "192.168.1.7:All/0", 1000));

    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "5", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Protocol (tcp udp icmp igmp vrrp bgp dhcp4 gre ospf2 all):", 1000));
    assert(write(master_fd, "icmp\n", sizeof("icmp\n") - 1U) ==
           (ssize_t)(sizeof("icmp\n") - 1U));
    protocol_filter_applied = read_until(master_fd, output, sizeof(output),
                                         &output_length, "Protocol: ICMP", 1000);
    assert(protocol_filter_applied);

    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "5", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "bgp dhcp4 gre ospf2 all", 1000));
    assert(write(master_fd, "bgp\n", 4U) == 4);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Protocol: BGP", 1000));

    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "5", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "bgp dhcp4 gre ospf2 all", 1000));
    assert(write(master_fd, "udp\n1", 5U) == 5);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "host (IPv4 or all):", 1000));
    assert(write(master_fd, "192.0.2.6\n", 10U) == 10);
    output[0] = '\0';
    output_length = 0U;
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "239.255.255.250:1900", 1000));
    assert(write(master_fd, "\n", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Services A/B: unknown / SSDP", 1000));
    /* The list keys work with details open and leave the window in place. */
    assert(write(master_fd, "f\x0c", 2U) == 2);
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "F\x0c", 2U) == 2);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Services A/B: unknown / SSDP", 1000));
    assert(write(master_fd, "1", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "host (IPv4 or all):", 1000));
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "203.0.113.99\n", 13U) == 13);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "No connection selected.", 1000));
    assert(write(master_fd, "1", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "host (IPv4 or all):", 1000));
    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "192.0.2.6\n\x0c", 11U) == 11);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "Services A/B: unknown / SSDP", 1000));
    assert(write(master_fd, "q", 1U) == 1);

            assert(write(trigger_pipe[1], "m", 1U) == 1);
            {
                struct pollfd acknowledgment = {
                    .fd = acknowledgment_pipe[0], .events = POLLIN
                };
                char acknowledged;

                assert(poll(&acknowledgment, 1U, 3000) == 1);
                assert(read(acknowledgment_pipe[0], &acknowledged, 1U) == 1);
                assert(acknowledged == 'm');
            }
            output[0] = '\0';
            output_length = 0U;
            assert(write(master_fd, "1", 1U) == 1);
            assert(read_until(master_fd, output, sizeof(output), &output_length,
                     "host (IPv4 or all):", 1000));
            assert(write(master_fd, "192.0.2.190\n", sizeof("192.0.2.190\n") - 1U) ==
                (ssize_t)(sizeof("192.0.2.190\n") - 1U));
            assert(read_until(master_fd, output, sizeof(output), &output_length,
                              "192.0.2.190:All/0", 3000));
            assert(write(master_fd, "\n", 1U) == 1);
            assert(read_until(master_fd, output, sizeof(output), &output_length,
                     "Services A/B: mDNS / mDNS", 1000));
            assert(read_until(master_fd, output, sizeof(output), &output_length,
                     "ca fe", 1000));
            assert(write(master_fd, "\n", 1U) == 1);

    output[0] = '\0';
    output_length = 0U;
    assert(write(master_fd, "r", 1U) == 1);
    assert(read_until(master_fd, output, sizeof(output), &output_length,
                      "All", 1000));
    (void)read_until(master_fd, output, sizeof(output), &output_length,
                     "__filter_input_probe__", 100);
    filters_cleared_by_reset = count_occurrences(output, "All") >= 2U;
    assert(filters_cleared_by_reset);

    assert(write(master_fd, "q", 1U) == 1);
    assert(waitpid(child, &child_status, 0) == child);
    assert(WIFEXITED(child_status));
    assert(WEXITSTATUS(child_status) == 0);
    assert(close(master_fd) == 0);
    assert(close(trigger_pipe[1]) == 0);
    assert(close(acknowledgment_pipe[0]) == 0);
    assert(details_opened);
    assert(new_flow_visible_while_open);
    assert(details_followed_highlight);
    assert(ssh_header_dump_visible);
    assert(ssh_header_row_visible);
    assert(protocol_filter_applied);
    assert(filters_cleared_by_reset);
    puts("curses pty interaction test passed");
    return 0;
}
