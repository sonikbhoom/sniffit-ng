#include "sniffit_ng/capture.h"
#include "sniffit_ng/config.h"
#include "sniffit_ng/detection_log.h"
#include "sniffit_ng/monitor.h"
#include "sniffit_ng/packet_inspect.h"
#include "sniffit_ng/pcap_writer.h"
#include "sniffit_ng/payload_log.h"
#include "sniffit_ng/priority_log.h"
#include "sniffit_ng/privilege.h"
#include "sniffit_ng/scan_db.h"
#include "sniffit_ng/ui.h"
#include "sniffit_ng/ui_startup.h"

#include <stdbool.h>
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef SNIFFIT_NG_SERVICE_PROFILE
#define SNIFFIT_NG_SERVICE_PROFILE SN_UI_SERVICE_GENERAL
#endif
#ifndef SNIFFIT_NG_SCAN_DATABASE
#define SNIFFIT_NG_SCAN_DATABASE 0
#endif

#define SN_CONFIG_PATH_CAPACITY 4096U

struct scan_request {
    bool database;
    bool full_decode;
    char directory[SN_SCAN_DB_PATH_CAPACITY];
};

static bool configure_scan_monitor(struct sn_monitor *monitor, const struct scan_request *scan)
{
    if (SNIFFIT_NG_SERVICE_PROFILE != SN_UI_SERVICE_SCAN) {
        return true;
    }
    sn_monitor_set_scan_decode(monitor, true);
    return sn_monitor_set_scan_hex_view(monitor, scan->full_decode);
}

static bool open_scan_db(const struct scan_request *scan,
                         enum sn_scan_db_source source,
                         const char *interface_name,
                         const uint8_t *local_ipv4,
                         struct sn_scan_db **db)
{
    *db = NULL;
#if SNIFFIT_NG_SCAN_DATABASE
    struct sn_scan_db_options options;
    char error[256] = {0};

    if (!scan->database) {
        return true;
    }
    sn_scan_db_options_init(&options);
    options.directory = scan->directory;
    options.interface_name = interface_name;
    options.version = SNIFFIT_NG_VERSION;
    options.source = source;
    options.store_packet_head = scan->full_decode;
    if (local_ipv4 != NULL) {
        options.local_ipv4_known = true;
        memcpy(options.local_ipv4, local_ipv4, sizeof(options.local_ipv4));
    }
    *db = sn_scan_db_open(&options, error, sizeof(error));
    if (*db == NULL) {
        fprintf(stderr, "sniffit-scancap: cannot open scan database in %s: %s\n",
                scan->directory, error);
        return false;
    }
#else
    (void)scan;
    (void)source;
    (void)interface_name;
    (void)local_ipv4;
#endif
    return true;
}

static void scan_db_observe(struct sn_scan_db *db, const struct sn_capture_packet *packet)
{
#if SNIFFIT_NG_SCAN_DATABASE
    if (db != NULL && !sn_scan_db_stats(db)->failed) {
        (void)sn_scan_db_observe(db, packet);
    }
#else
    (void)db;
    (void)packet;
#endif
}

static void scan_db_flush(struct sn_scan_db *db)
{
#if SNIFFIT_NG_SCAN_DATABASE
    if (db != NULL && !sn_scan_db_stats(db)->failed) {
        (void)sn_scan_db_flush(db);
    }
#else
    (void)db;
#endif
}

static bool scan_db_finish(struct sn_scan_db *db, const struct scan_request *scan)
{
#if SNIFFIT_NG_SCAN_DATABASE
    struct sn_scan_db_stats stats;
    char error[256];
    bool closed;

    if (db == NULL) {
        return true;
    }
    stats = *sn_scan_db_stats(db);
    (void)snprintf(error, sizeof(error), "%s", sn_scan_db_error(db));
    closed = sn_scan_db_close(db);
    fprintf(stderr,
            "sniffit-scancap: %s: recorded=%llu local_ignored=%llu rate_limited=%llu "
            "raw_capped=%llu index_capped=%llu fingerprint_changes=%llu "
            "fingerprint_matches=%llu hop_changes=%llu\n",
            scan->directory, (unsigned long long)stats.recorded,
            (unsigned long long)stats.ignored_local,
            (unsigned long long)stats.rate_limited, (unsigned long long)stats.raw_capped,
            (unsigned long long)stats.index_capped,
            (unsigned long long)stats.fingerprint_changes,
            (unsigned long long)stats.fingerprint_matches,
            (unsigned long long)stats.hop_changes);
    if (!closed) {
        fprintf(stderr, "sniffit-scancap: scan database stopped: %s\n",
                error[0] != '\0' ? error : "close failed");
    }
    return closed;
#else
    (void)db;
    (void)scan;
    return true;
#endif
}

static void print_usage(FILE *stream, const char *program)
{
    fprintf(stream, "Usage: %s --read-pcap FILE [--config FILE] [--inspect-payloads]\n", program);
    fprintf(stream, "       %s --inspect-pcap FILE\n", program);
    fprintf(stream, "       %s --interface DEVICE [--promiscuous] [--config FILE] [--inspect-payloads]\n", program);
    fprintf(stream, "       %s [--read-pcap FILE|--interface DEVICE] --write-pcap FILE\n", program);
    fprintf(stream, "       %s [--read-pcap FILE|--interface DEVICE] --payload-logging [--payload-log FILE]\n", program);
    if (SNIFFIT_NG_SCAN_DATABASE) {
        fprintf(stream, "       %s [--read-pcap FILE|--interface DEVICE] --scan-db ABSOLUTE_DIR\n", program);
    }
    fprintf(stream, "       %s --help | --version\n", program);
}

static bool drop_privileges_for_offline(void)
{
    char message[256] = {0};
    bool dropped = sn_drop_privileges_for_offline(message, sizeof(message));

    if (message[0] != '\0') {
        fprintf(stderr, "sniffit-ng: %s\n", message);
    }
    return dropped;
}

static int inspect_pcap(const char *path)
{
    char error[256] = {0};
    struct sn_capture_packet packet;
    struct sn_capture *capture = sn_capture_open_offline(path, error, sizeof(error));
    enum sn_capture_result result;
    size_t packet_number = 0U;
    int status = 0;

    if (capture == NULL) {
        fprintf(stderr, "sniffit-ng: %s\n", error);
        return 1;
    }
    if (!drop_privileges_for_offline()) {
        sn_capture_close(capture);
        return 1;
    }
    puts("Address attribution: IPv4 source is an unauthenticated packet claim; "
         "link-layer source identifies only the captured local link.");
    puts("Capture direction is shown only when encoded by the link header; "
         "Ethernet pcap records do not encode ingress versus egress.");
    while ((result = sn_capture_next(capture, &packet,
                                     error, sizeof(error))) == SN_CAPTURE_PACKET) {
        ++packet_number;
        if (!sn_packet_inspect(stdout, &packet, packet_number)) {
            fprintf(stderr, "sniffit-ng: failed writing packet inspection\n");
            status = 1;
            break;
        }
    }
    if (result == SN_CAPTURE_ERROR) {
        fprintf(stderr, "sniffit-ng: capture read failed: %s\n", error);
        status = 1;
    } else if (result == SN_CAPTURE_EOF && status == 0) {
        printf("EOF packets=%zu\n", packet_number);
    }
    sn_capture_close(capture);
    return status;
}

static bool load_application_config(const char *requested_path,
                                    struct sn_app_config *config,
                                    char *error,
                                    size_t error_capacity)
{
    char default_path[SN_CONFIG_PATH_CAPACITY];
    const char *config_path = requested_path;
    const char *base;

    sn_config_init(config);
    if (config_path == NULL) {
        base = getenv("XDG_CONFIG_HOME");
        if (base != NULL && base[0] != '\0') {
            if (snprintf(default_path, sizeof(default_path),
                         "%s/sniffit-ng/config", base) >= (int)sizeof(default_path)) {
                (void)snprintf(error, error_capacity, "default config path is too long");
                return false;
            }
        } else {
            base = getenv("HOME");
            if (base == NULL || base[0] == '\0') {
                return true;
            }
            if (snprintf(default_path, sizeof(default_path),
                         "%s/.config/sniffit-ng/config", base) >= (int)sizeof(default_path)) {
                (void)snprintf(error, error_capacity, "default config path is too long");
                return false;
            }
        }
        config_path = default_path;
        if (access(config_path, F_OK) != 0) {
            if (errno == ENOENT) {
                return true;
            }
            (void)snprintf(error, error_capacity, "cannot access default config: %s",
                           strerror(errno));
            return false;
        }
    }
    return sn_config_load_file(config_path, config, error, error_capacity);
}

struct live_context {
    struct sn_capture *capture;
    struct sn_monitor *monitor;
    struct sn_payload_log *payload_log;
    struct sn_priority_log *priority_log;
    struct sn_pcap_writer *pcap_writer;
    struct sn_scan_db *scan_db;
    struct sn_detection_log *detection_log;
    bool detection_log_failed;
    char error[256];
};

static void drain_monitor_events(struct sn_monitor *monitor)
{
    struct sn_monitor_event event;

    while (sn_monitor_next_event(monitor, &event)) {
    }
}

static enum sn_ui_poll_result poll_live_capture(void *context,
                                                const char **status)
{
    struct live_context *live = context;
    bool updated = false;

    if (status != NULL) {
        *status = NULL;
    }

    for (unsigned int index = 0U; index < 64U; ++index) {
        struct sn_capture_packet packet;
        enum sn_capture_result result = sn_capture_next(
            live->capture, &packet, live->error, sizeof(live->error));

        if (result == SN_CAPTURE_TIMEOUT) {
            scan_db_flush(live->scan_db);
            return updated ? SN_UI_POLL_UPDATED : SN_UI_POLL_IDLE;
        }
        if (result != SN_CAPTURE_PACKET) {
            char message[sizeof(live->error)];
            (void)snprintf(message, sizeof(message), "Capture stopped: %.200s",
                           live->error[0] != '\0' ? live->error : "unknown libpcap error");
            (void)snprintf(live->error, sizeof(live->error), "%s", message);
            if (status != NULL) {
                *status = live->error;
            }
            return SN_UI_POLL_STOPPED;
        }

        (void)sn_monitor_process(live->monitor, &packet);
        scan_db_observe(live->scan_db, &packet);
        if (live->detection_log != NULL && !live->detection_log_failed &&
            !sn_detection_log_observe_nemesiis(live->detection_log, &packet)) {
            fprintf(stderr, "sniffit-ng: CVE detection log write failed; logging disabled\n");
            live->detection_log_failed = true;
        }
        updated = true;
        if (live->payload_log != NULL &&
            !sn_payload_log_write_packet(live->payload_log, &packet)) {
            (void)snprintf(live->error, sizeof(live->error),
                           "Capture stopped: payload log write failed");
            if (status != NULL) {
                *status = live->error;
            }
            return SN_UI_POLL_STOPPED;
        }
        if (!sn_priority_log_observe(live->priority_log, &packet)) {
            (void)snprintf(live->error, sizeof(live->error),
                           "Capture stopped: priority log write failed");
            if (status != NULL) {
                *status = live->error;
            }
            return SN_UI_POLL_STOPPED;
        }
        if (live->pcap_writer != NULL &&
            !sn_pcap_writer_write(live->pcap_writer, &packet)) {
            (void)snprintf(live->error, sizeof(live->error),
                           "Capture stopped: pcap write failed");
            if (status != NULL) {
                *status = live->error;
            }
            return SN_UI_POLL_STOPPED;
        }
    }
    return updated ? SN_UI_POLL_UPDATED : SN_UI_POLL_IDLE;
}

static bool acknowledge_capture_recording(void)
{
    FILE *terminal = fopen("/dev/tty", "r+");
    bool accepted;

    if (terminal == NULL || !isatty(fileno(terminal))) {
        if (terminal != NULL) {
            fclose(terminal);
        }
        fprintf(stderr, "sniffit-ng: capture recording requires an interactive terminal for acknowledgment\n");
        return false;
    }
    accepted = sn_capture_recording_confirm(terminal, terminal);
    fclose(terminal);
    return accepted;
}

static int replay_pcap(const char *path,
                       bool payload_logging_enabled,
                       bool pcap_recording_enabled,
                       bool payload_inspection_enabled,
                       bool cve_2026_142748_detection,
                       bool full_decode_enabled,
                       bool all_full_decode_enabled,
                       bool mdns_full_decode_enabled,
                       bool show_raw_flows,
                       bool tainted_extensions,
                       const enum sn_decoder_mode decoder_modes[
                           SN_DECODER_MODULE_COUNT],
                       const struct sn_ui_priority_port *priority_ports,
                       size_t priority_count,
                       const uint8_t *hidden_protocols,
                       size_t hidden_count,
                       const char *priority_log_path,
                       const struct sn_priority_log_limits *priority_log_limits,
                       const char *detection_log_path,
                       const char *payload_log_path,
                       const char *pcap_output_path,
                       const struct scan_request *scan)
{
    char error[256] = {0};
    struct sn_capture_packet packet;
    struct sn_capture *capture;
    struct sn_payload_log *payload_log = NULL;
    struct sn_priority_log *priority_log = NULL;
    struct sn_pcap_writer *pcap_writer = NULL;
    struct sn_detection_log *detection_log = NULL;
    struct sn_scan_db *scan_db = NULL;
    struct sn_monitor monitor;
    enum sn_packet_link_type link_type;
    enum sn_capture_result result;
    int status = 0;

    capture = sn_capture_open_offline(path, error, sizeof(error));
    if (capture == NULL) {
        fprintf(stderr, "sniffit-ng: %s\n", error);
        return 1;
    }
    /* The file is already open, so a root-only capture stays readable. */
    if (!drop_privileges_for_offline()) {
        sn_capture_close(capture);
        return 1;
    }

    if (pcap_recording_enabled) {
        if (!sn_capture_get_link_type(capture, &link_type)) {
            fprintf(stderr, "sniffit-ng: cannot determine capture link type\n");
            sn_capture_close(capture);
            return 1;
        }
        pcap_writer = sn_pcap_writer_open(pcap_output_path, link_type,
                                          error, sizeof(error));
        if (pcap_writer == NULL) {
            fprintf(stderr, "sniffit-ng: cannot open pcap recording: %s\n", error);
            sn_capture_close(capture);
            return 1;
        }
    }

    if (payload_logging_enabled) {
        payload_log = sn_payload_log_open(payload_log_path, error, sizeof(error));
        if (payload_log == NULL) {
            fprintf(stderr, "sniffit-ng: cannot open payload log: %s\n", error);
            (void)sn_pcap_writer_close(pcap_writer);
            sn_capture_close(capture);
            return 1;
        }
    }
    if (priority_log_path != NULL && priority_log_path[0] != '\0' &&
        priority_count > 0U) {
        priority_log = sn_priority_log_open(priority_log_path, priority_ports,
                                            priority_count, NULL,
                                            priority_log_limits, SN_PRIORITY_LOG_REPLAY,
                                            error, sizeof(error));
        if (priority_log == NULL) {
            fprintf(stderr, "sniffit-ng: cannot open priority log: %s\n", error);
            (void)sn_payload_log_close(payload_log);
            (void)sn_pcap_writer_close(pcap_writer);
            sn_capture_close(capture);
            return 1;
        }
    }
    if (detection_log_path != NULL && detection_log_path[0] != '\0') {
        detection_log = sn_detection_log_open(detection_log_path,
                                              priority_log_limits->max_bytes,
                                              priority_log_limits->keep,
                                              error, sizeof(error));
        if (detection_log == NULL) {
            fprintf(stderr, "sniffit-ng: cannot open CVE detection log: %s\n", error);
            (void)sn_priority_log_close(priority_log);
            (void)sn_payload_log_close(payload_log);
            (void)sn_pcap_writer_close(pcap_writer);
            sn_capture_close(capture);
            return 1;
        }
    }
    if (!open_scan_db(scan, SN_SCAN_DB_REPLAY, NULL, NULL, &scan_db)) {
        (void)sn_detection_log_close(detection_log);
        (void)sn_priority_log_close(priority_log);
        (void)sn_payload_log_close(payload_log);
        (void)sn_pcap_writer_close(pcap_writer);
        sn_capture_close(capture);
        return 1;
    }

    sn_monitor_init(&monitor, SN_FLOW_DEFAULT_IDLE_TIMEOUT_NS);
    if (!sn_monitor_set_hex_views(&monitor, full_decode_enabled, mdns_full_decode_enabled) ||
        !configure_scan_monitor(&monitor, scan) ||
        !sn_monitor_set_all_full_decode(&monitor, all_full_decode_enabled)) {
        fprintf(stderr, "sniffit-ng: could not allocate full-decode history\n");
        sn_monitor_destroy(&monitor);
        (void)scan_db_finish(scan_db, scan);
        (void)sn_detection_log_close(detection_log);
        (void)sn_priority_log_close(priority_log);
        (void)sn_payload_log_close(payload_log);
        (void)sn_pcap_writer_close(pcap_writer);
        sn_capture_close(capture);
        return 1;
    }
    sn_monitor_set_payload_inspection(&monitor, payload_inspection_enabled);
    sn_flow_table_set_nemesiis_detection(&monitor.flows, cve_2026_142748_detection);
    sn_monitor_set_decode_options(&monitor, show_raw_flows, tainted_extensions,
                                  decoder_modes);
    while ((result = sn_capture_next(capture, &packet, error, sizeof(error))) != SN_CAPTURE_EOF) {
        if (result == SN_CAPTURE_TIMEOUT) {
            continue;
        }
        if (result == SN_CAPTURE_ERROR) {
            fprintf(stderr, "sniffit-ng: capture read failed: %s\n", error);
            status = 1;
            break;
        }
        (void)sn_monitor_process(&monitor, &packet);
        drain_monitor_events(&monitor);
        scan_db_observe(scan_db, &packet);
        if (detection_log != NULL &&
            !sn_detection_log_observe_nemesiis(detection_log, &packet)) {
            fprintf(stderr, "sniffit-ng: CVE detection log write failed; logging disabled\n");
            (void)sn_detection_log_close(detection_log);
            detection_log = NULL;
        }
        if (payload_log != NULL && !sn_payload_log_write_packet(payload_log, &packet)) {
            fprintf(stderr, "sniffit-ng: failed writing payload log\n");
            status = 1;
            break;
        }
        if (!sn_priority_log_observe(priority_log, &packet)) {
            fprintf(stderr, "sniffit-ng: failed writing priority log\n");
            status = 1;
            break;
        }
        if (pcap_writer != NULL && !sn_pcap_writer_write(pcap_writer, &packet)) {
            fprintf(stderr, "sniffit-ng: failed writing pcap recording\n");
            status = 1;
            break;
        }
    }

    sn_capture_close(capture);
    if (!scan_db_finish(scan_db, scan)) {
        status = 1;
    }
    if (!sn_pcap_writer_close(pcap_writer)) {
        fprintf(stderr, "sniffit-ng: failed closing pcap recording\n");
        status = 1;
    }
    if (!sn_payload_log_close(payload_log)) {
        fprintf(stderr, "sniffit-ng: failed closing payload log\n");
        status = 1;
    }
    if (!sn_priority_log_close(priority_log)) {
        fprintf(stderr, "sniffit-ng: failed closing priority log\n");
        status = 1;
    }
    if (!sn_detection_log_close(detection_log)) {
        fprintf(stderr, "sniffit-ng: failed closing CVE detection log\n");
        status = 1;
    }
    if (status != 0) {
        sn_monitor_destroy(&monitor);
        return status;
    }
    status = sn_ui_run(&monitor, NULL,
                       payload_logging_enabled || pcap_recording_enabled,
                       payload_inspection_enabled,
                       priority_ports, priority_count,
                       hidden_protocols, hidden_count,
                       SNIFFIT_NG_SERVICE_PROFILE,
                       NULL, NULL);
    sn_monitor_destroy(&monitor);
    return status;
}

static int run_live_capture(const char *device,
                            bool promiscuous,
                            bool payload_logging_enabled,
                            bool payload_inspection_enabled,
                            bool cve_2026_142748_detection,
                            bool full_decode_enabled,
                            bool all_full_decode_enabled,
                            bool mdns_full_decode_enabled,
                            bool show_raw_flows,
                            bool tainted_extensions,
                            const enum sn_decoder_mode decoder_modes[
                                SN_DECODER_MODULE_COUNT],
                            const struct sn_ui_priority_port *priority_ports,
                            size_t priority_count,
                            const uint8_t *hidden_protocols,
                            size_t hidden_count,
                            const char *priority_log_path,
                       const struct sn_priority_log_limits *priority_log_limits,
                            const char *detection_log_path,
                            bool resolve_external_addr,
                            const char *payload_log_path,
                            const char *pcap_output_path,
                            const struct scan_request *scan)
{
    char error[256] = {0};
    struct sn_capture *capture;
    struct sn_payload_log *payload_log = NULL;
    struct sn_priority_log *priority_log = NULL;
    struct sn_pcap_writer *pcap_writer = NULL;
    struct sn_detection_log *detection_log = NULL;
    struct sn_scan_db *scan_db = NULL;
    struct sn_monitor monitor;
    struct sn_network_info network_info;
    struct live_context live;
    enum sn_packet_link_type link_type;
    uint8_t local_ipv4[4];
    bool local_ipv4_known;
    int ui_result;

    if (!sn_enable_capture_capability(error, sizeof(error))) {
        fprintf(stderr, "sniffit-ng: cannot enable live capture: %s\n", error);
        return 1;
    }
    capture = sn_capture_open_live(device, 65535, promiscuous, 100,
                                   error, sizeof(error));
    if (capture == NULL) {
        fprintf(stderr, "sniffit-ng: cannot open interface %s: %s\n", device, error);
        (void)sn_drop_privileges_to_real_user(error, sizeof(error));
        return 1;
    }
    if (!sn_capture_set_nonblocking(capture, error, sizeof(error))) {
        fprintf(stderr, "sniffit-ng: cannot configure live capture: %s\n", error);
        sn_capture_close(capture);
        (void)sn_drop_privileges_to_real_user(error, sizeof(error));
        return 1;
    }
    if (!sn_capture_get_link_type(capture, &link_type)) {
        fprintf(stderr, "sniffit-ng: cannot determine capture link type\n");
        sn_capture_close(capture);
        (void)sn_drop_privileges_to_real_user(error, sizeof(error));
        return 1;
    }
    if (!sn_drop_privileges_to_real_user(error, sizeof(error))) {
        fprintf(stderr, "sniffit-ng: refusing to process packets with elevated privileges: %s\n",
                error);
        sn_capture_close(capture);
        return 1;
    }
    sn_network_info_init(&network_info, device);
    local_ipv4_known = sn_network_info_find_local_ipv4(&network_info) &&
                       inet_pton(AF_INET, network_info.local_ipv4, local_ipv4) == 1;
    if (resolve_external_addr &&
        sn_ipv4_is_rfc1918(network_info.local_ipv4) &&
        !sn_network_info_resolve_external_ipv4(&network_info)) {
        fprintf(stderr, "sniffit-ng: external IPv4 lookup failed; continuing with local address only\n");
    }
    if (payload_logging_enabled) {
        payload_log = sn_payload_log_open(payload_log_path, error, sizeof(error));
        if (payload_log == NULL) {
            fprintf(stderr, "sniffit-ng: cannot open payload log after privilege drop: %s\n",
                    error);
            sn_capture_close(capture);
            return 1;
        }
    }
    if (priority_log_path != NULL && priority_log_path[0] != '\0' &&
        priority_count > 0U) {
        priority_log = sn_priority_log_open(priority_log_path, priority_ports,
                                            priority_count, network_info.local_ipv4,
                                            priority_log_limits, SN_PRIORITY_LOG_LIVE,
                                            error, sizeof(error));
        if (priority_log == NULL) {
            fprintf(stderr, "sniffit-ng: cannot open priority log after privilege drop: %s\n",
                    error);
            (void)sn_payload_log_close(payload_log);
            sn_capture_close(capture);
            return 1;
        }
    }
    if (pcap_output_path != NULL) {
        pcap_writer = sn_pcap_writer_open(pcap_output_path, link_type,
                                          error, sizeof(error));
        if (pcap_writer == NULL) {
            fprintf(stderr, "sniffit-ng: cannot open pcap recording after privilege drop: %s\n",
                    error);
            (void)sn_priority_log_close(priority_log);
            (void)sn_payload_log_close(payload_log);
            sn_capture_close(capture);
            return 1;
        }
    }
    if (detection_log_path != NULL && detection_log_path[0] != '\0') {
        detection_log = sn_detection_log_open(detection_log_path,
                                              priority_log_limits->max_bytes,
                                              priority_log_limits->keep,
                                              error, sizeof(error));
        if (detection_log == NULL) {
            fprintf(stderr, "sniffit-ng: cannot open CVE detection log after privilege drop: %s\n",
                    error);
            (void)sn_pcap_writer_close(pcap_writer);
            (void)sn_priority_log_close(priority_log);
            (void)sn_payload_log_close(payload_log);
            sn_capture_close(capture);
            return 1;
        }
    }
    if (!open_scan_db(scan, SN_SCAN_DB_LIVE, device,
                      local_ipv4_known ? local_ipv4 : NULL, &scan_db)) {
        (void)sn_detection_log_close(detection_log);
        (void)sn_pcap_writer_close(pcap_writer);
        (void)sn_priority_log_close(priority_log);
        (void)sn_payload_log_close(payload_log);
        sn_capture_close(capture);
        return 1;
    }

    sn_monitor_init(&monitor, SN_FLOW_DEFAULT_IDLE_TIMEOUT_NS);
    if (!sn_monitor_set_hex_views(&monitor, full_decode_enabled, mdns_full_decode_enabled) ||
        !configure_scan_monitor(&monitor, scan) ||
        !sn_monitor_set_all_full_decode(&monitor, all_full_decode_enabled)) {
        fprintf(stderr, "sniffit-ng: could not allocate full-decode history\n");
        sn_monitor_destroy(&monitor);
        sn_capture_close(capture);
        (void)scan_db_finish(scan_db, scan);
        (void)sn_detection_log_close(detection_log);
        (void)sn_pcap_writer_close(pcap_writer);
        (void)sn_priority_log_close(priority_log);
        (void)sn_payload_log_close(payload_log);
        return 1;
    }
    sn_monitor_set_payload_inspection(&monitor, payload_inspection_enabled);
    if (local_ipv4_known) {
        sn_flow_table_set_local_ipv4(&monitor.flows, local_ipv4);
    }
    sn_flow_table_set_nemesiis_detection(&monitor.flows, cve_2026_142748_detection);
    sn_monitor_set_decode_options(&monitor, show_raw_flows, tainted_extensions,
                                  decoder_modes);
    live.capture = capture;
    live.monitor = &monitor;
    live.payload_log = payload_log;
    live.priority_log = priority_log;
    live.pcap_writer = pcap_writer;
    live.scan_db = scan_db;
    live.detection_log = detection_log;
    live.detection_log_failed = false;
    live.error[0] = '\0';
    ui_result = sn_ui_run(&monitor, &network_info,
                          payload_logging_enabled || pcap_writer != NULL,
                          payload_inspection_enabled,
                          priority_ports, priority_count,
                          hidden_protocols, hidden_count,
                          SNIFFIT_NG_SERVICE_PROFILE,
                          poll_live_capture, &live);

    sn_monitor_destroy(&monitor);
    sn_capture_close(capture);
    (void)scan_db_finish(scan_db, scan);
    if (!sn_pcap_writer_close(pcap_writer)) {
        fprintf(stderr, "sniffit-ng: failed closing pcap recording\n");
        ui_result = 1;
    }
    if (!sn_priority_log_close(priority_log)) {
        fprintf(stderr, "sniffit-ng: failed closing priority log\n");
        ui_result = 1;
    }
    if (!sn_detection_log_close(detection_log)) {
        fprintf(stderr, "sniffit-ng: failed closing CVE detection log\n");
        ui_result = 1;
    }
    if (!sn_payload_log_close(payload_log)) {
        fprintf(stderr, "sniffit-ng: failed closing payload log\n");
        ui_result = 1;
    }
    return live.error[0] == '\0' ? ui_result : 1;
}

int main(int argc, char **argv)
{
    const char *pcap_path = NULL;
    const char *inspect_pcap_path = NULL;
    const char *pcap_output_path = NULL;
    const char *interface_name = NULL;
    const char *payload_log_path = NULL;
    const char *config_path = NULL;
    const char *scan_db_path = NULL;
    bool payload_logging_enabled = false;
    bool payload_inspection_requested = false;
    bool payload_inspection_enabled;
    bool promiscuous = false;
    struct sn_app_config config;
    struct scan_request scan = {0};
    char config_error[256] = {0};

    for (int index = 1; index < argc; ++index) {
        if (strcmp(argv[index], "--help") == 0 && argc == 2) {
            print_usage(stdout, argv[0]);
            return 0;
        }
        if (strcmp(argv[index], "--version") == 0 && argc == 2) {
            puts("Sniffit NG " SNIFFIT_NG_VERSION);
            return 0;
        }
        if (strcmp(argv[index], "--read-pcap") == 0 && index + 1 < argc && pcap_path == NULL) {
            pcap_path = argv[++index];
        } else if (strcmp(argv[index], "--inspect-pcap") == 0 &&
                   index + 1 < argc && inspect_pcap_path == NULL) {
            inspect_pcap_path = argv[++index];
        } else if (strcmp(argv[index], "--interface") == 0 &&
                   index + 1 < argc && interface_name == NULL) {
            interface_name = argv[++index];
        } else if (strcmp(argv[index], "--promiscuous") == 0) {
            promiscuous = true;
        } else if (strcmp(argv[index], "--payload-logging") == 0) {
            payload_logging_enabled = true;
        } else if (strcmp(argv[index], "--write-pcap") == 0 && index + 1 < argc &&
                   pcap_output_path == NULL) {
            pcap_output_path = argv[++index];
        } else if (strcmp(argv[index], "--inspect-payloads") == 0) {
            payload_inspection_requested = true;
        } else if (strcmp(argv[index], "--config") == 0 && index + 1 < argc &&
                   config_path == NULL) {
            config_path = argv[++index];
        } else if (strcmp(argv[index], "--payload-log") == 0 && index + 1 < argc &&
                   payload_log_path == NULL) {
            payload_log_path = argv[++index];
        } else if (SNIFFIT_NG_SCAN_DATABASE && strcmp(argv[index], "--scan-db") == 0 &&
                   index + 1 < argc && scan_db_path == NULL && argv[index + 1][0] == '/') {
            scan_db_path = argv[++index];
        } else {
            print_usage(stderr, argv[0]);
            return 2;
        }
    }

    if (inspect_pcap_path != NULL) {
        if (pcap_path != NULL || interface_name != NULL || promiscuous ||
            payload_logging_enabled || payload_inspection_requested ||
            pcap_output_path != NULL || payload_log_path != NULL ||
            config_path != NULL || scan_db_path != NULL) {
            print_usage(stderr, argv[0]);
            return 2;
        }
        return inspect_pcap(inspect_pcap_path);
    }

    if ((pcap_path == NULL) == (interface_name == NULL) ||
        (promiscuous && interface_name == NULL) ||
        (payload_log_path != NULL && !payload_logging_enabled)) {
        print_usage(stderr, argv[0]);
        return 2;
    }
    if (!load_application_config(config_path, &config,
                                 config_error, sizeof(config_error))) {
        fprintf(stderr, "sniffit-ng: invalid configuration: %s\n", config_error);
        return 2;
    }
    payload_inspection_enabled = config.inspect_payloads || payload_inspection_requested;
    if (payload_inspection_enabled && !config.decode_acknowledged) {
        fprintf(stderr,
                "sniffit-ng: detailed decoding and payload display requires this exact active config comment:\n%s\n",
                SN_CONFIG_DECODE_ACK_COMMENT);
        return 2;
    }
    if ((payload_logging_enabled || pcap_output_path != NULL) &&
        !acknowledge_capture_recording()) {
        fprintf(stderr, "sniffit-ng: capture recording was not acknowledged; refusing to continue\n");
        return 1;
    }
    if (payload_logging_enabled && payload_log_path == NULL) {
        payload_log_path = "sniffit-ng-payload.log";
    }
    scan.full_decode = SNIFFIT_NG_SERVICE_PROFILE == SN_UI_SERVICE_SCAN && config.scan_full_decode;
    /* Replays record only into an explicit directory so fixtures never mix with live history. */
    scan.database = SNIFFIT_NG_SCAN_DATABASE && (interface_name != NULL || scan_db_path != NULL);
#if SNIFFIT_NG_SCAN_DATABASE
    if (scan.database) {
        if (scan_db_path != NULL) {
            if (strlen(scan_db_path) >= sizeof(scan.directory)) {
                fprintf(stderr, "%s: --scan-db path is too long\n", argv[0]);
                return 2;
            }
            (void)snprintf(scan.directory, sizeof(scan.directory), "%s", scan_db_path);
        } else if (!sn_scan_db_resolve_directory(config.priority_log_path, scan.directory,
                                                 sizeof(scan.directory), config_error,
                                                 sizeof(config_error))) {
            fprintf(stderr, "%s: %s\n", argv[0], config_error);
            return 2;
        }
    }
#endif

    const struct sn_ui_startup_options startup = {
        .program = argv[0],
        .delay_ms = config.startup_delay_ms,
        .wait_for_space = config.startup_wait_for_space,
        .payload_inspection = payload_inspection_enabled,
        .telnet_hex = config.full_decode,
        .all_packet_hex = config.all_full_decode,
        .mdns_hex = config.mdns_full_decode,
        .tainted_extensions = config.tainted_extensions,
        .payload_logging = payload_logging_enabled,
        .pcap_recording = pcap_output_path != NULL,
        .priority_logging = config.priority_log_path[0] != '\0' && config.ui_priority_count > 0U,
        .raw_flows = config.show_raw_flows,
        .external_lookup = interface_name != NULL && config.resolve_external_addr,
        .promiscuous_capture = promiscuous,
        .scan_database = scan.database,
        .scan_hex = scan.full_decode,
        .cve_2026_142748_detection = config.cve_2026_142748_detection,
    };
    enum sn_ui_startup_result startup_result = sn_ui_startup_show(&startup);

    if (startup_result == SN_UI_STARTUP_FAILED) {
        fprintf(stderr, "%s: startup checklist input failed; capture not started\n", argv[0]);
        return 1;
    }
    if (startup_result == SN_UI_STARTUP_SKIPPED) {
        bool raw_decoder_enabled = false;

        for (size_t index = 0U; index < SN_DECODER_MODULE_COUNT; ++index) {
            raw_decoder_enabled = raw_decoder_enabled ||
                                  config.decoder_modes[index] == SN_DECODER_RAW;
        }
        if (payload_inspection_enabled || raw_decoder_enabled || config.full_decode ||
            config.all_full_decode ||
            config.mdns_full_decode || scan.full_decode ||
            config.cve_2026_142748_detection) {
            fprintf(stderr, "%s: sensitive built-in decoding is enabled; detailed protocol, raw header, payload, packet-byte, and CVE request data may contain private information\n", argv[0]);
        }
        if (config.tainted_extensions) {
            fprintf(stderr, "%s: external decoder plugins are enabled; trusted native code is not sandboxed and can inspect captured packets\n", argv[0]);
        }
    }
    if (scan.database) {
        fprintf(stderr, "%s: scan database directory %s (claimed sources, %u-day retention)\n",
                argv[0], scan.directory, (unsigned int)SN_SCAN_DB_DEFAULT_RETENTION_DAYS);
    }

    const struct sn_priority_log_limits limits = {
        .max_bytes = config.priority_log_max_bytes,
        .keep = config.priority_log_keep,
    };

    if (pcap_path != NULL) {
        return replay_pcap(pcap_path, payload_logging_enabled,
                           pcap_output_path != NULL,
                           payload_inspection_enabled,
                           config.cve_2026_142748_detection,
                           config.full_decode,
                           config.all_full_decode,
                           config.mdns_full_decode,
                           config.show_raw_flows,
                           config.tainted_extensions, config.decoder_modes,
                           config.ui_priority_ports, config.ui_priority_count,
                           config.hide_protocols, config.hide_protocol_count,
                           config.priority_log_path,
                           &limits,
                           config.cve_2026_142748_detection ?
                               config.cve_detection_log_path : NULL,
                           payload_log_path,
                           pcap_output_path, &scan);
    }
    return run_live_capture(interface_name, promiscuous,
                            payload_logging_enabled, payload_inspection_enabled,
                            config.cve_2026_142748_detection,
                            config.full_decode,
                            config.all_full_decode,
                            config.mdns_full_decode,
                            config.show_raw_flows, config.tainted_extensions,
                            config.decoder_modes,
                            config.ui_priority_ports, config.ui_priority_count,
                            config.hide_protocols, config.hide_protocol_count,
                            config.priority_log_path,
                           &limits,
                            config.cve_2026_142748_detection ?
                                config.cve_detection_log_path : NULL,
                            config.resolve_external_addr,
                            payload_log_path, pcap_output_path, &scan);
}
