#ifndef SNIFFIT_NG_UI_STARTUP_H
#define SNIFFIT_NG_UI_STARTUP_H

#include <stdbool.h>

struct sn_ui_startup_options {
    const char *program;
    unsigned int delay_ms;
    bool wait_for_space;
    bool payload_inspection;
    bool telnet_hex;
    bool all_packet_hex;
    bool mdns_hex;
    bool tainted_extensions;
    bool payload_logging;
    bool pcap_recording;
    bool priority_logging;
    bool raw_flows;
    bool external_lookup;
    bool promiscuous_capture;
    bool scan_database;
    bool scan_hex;
    bool cve_2026_142748_detection;
};

enum sn_ui_startup_result {
    SN_UI_STARTUP_SKIPPED,
    SN_UI_STARTUP_READY,
    SN_UI_STARTUP_FAILED
};

enum sn_ui_startup_result sn_ui_startup_show(const struct sn_ui_startup_options *options);

#endif