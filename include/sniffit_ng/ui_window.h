#ifndef SNIFFIT_NG_UI_WINDOW_H
#define SNIFFIT_NG_UI_WINDOW_H

#include "sniffit_ng/config.h"
#include "sniffit_ng/flow.h"

#include <stdbool.h>
#include <stddef.h>

enum sn_ui_service_profile {
    SN_UI_SERVICE_GENERAL,
    SN_UI_SERVICE_DNS,
    SN_UI_SERVICE_LAN,
    SN_UI_SERVICE_ROUTING,
    SN_UI_SERVICE_SCAN
};

struct sn_ui_flow_filter {
    enum sn_ui_service_profile service_profile;
    bool source_ip_enabled;
    bool destination_ip_enabled;
    bool source_port_enabled;
    bool destination_port_enabled;
    bool focus_enabled;
    bool protocol_enabled;
    uint8_t source_ip[4];
    uint8_t destination_ip[4];
    uint16_t source_port;
    uint16_t destination_port;
    struct sn_flow_endpoint focus_endpoints[2];
    uint8_t protocol;
    uint16_t protocol_port_first;
    uint16_t protocol_port_last;
    /* Hidden from the default view; a protocol filter or show_all_protocols overrides this. */
    bool show_all_protocols;
    uint8_t hidden_protocols[SN_CONFIG_HIDE_PROTOCOL_CAPACITY];
    size_t hidden_protocol_count;
};

size_t sn_ui_window_start(size_t item_count,
                          size_t selected,
                          size_t visible_count,
                          size_t current_start);

void sn_ui_sort_flows(const struct sn_flow **flows, size_t flow_count);
void sn_ui_format_flow_marker(bool priority, bool local, char *output, size_t capacity);
bool sn_ui_flow_is_priority(const struct sn_flow *flow,
                    const struct sn_ui_priority_port *priority_ports,
                    size_t priority_count);
void sn_ui_sort_flows_by_priority(const struct sn_flow **flows,
                        size_t flow_count,
                        const struct sn_ui_priority_port *priority_ports,
                        size_t priority_count);
void sn_ui_sort_flows_by_priority_and_recency(
                        const struct sn_flow **flows,
                        size_t flow_count,
                        const struct sn_ui_priority_port *priority_ports,
                        size_t priority_count,
                        uint64_t now_ns,
                        uint64_t recent_window_ns);
const char *sn_ui_port_service_name(uint8_t protocol, uint16_t port);
bool sn_ui_resolve_service_name(uint8_t protocol, uint16_t port, char *name, size_t capacity);
bool sn_ui_flow_matches(const struct sn_flow *flow,
                        const struct sn_ui_flow_filter *filter);
const char *sn_ui_service_profile_name(enum sn_ui_service_profile profile);
int sn_ui_detail_navigation_direction(int key, int up_key, int down_key);
bool sn_ui_is_quit_key(int key);
bool sn_ui_detail_should_dismiss(int key, int enter_key);

#endif
