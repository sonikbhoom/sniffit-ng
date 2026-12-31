/* Private to the flow UI: shared by the event loop, list screen and detail view. */
#ifndef SNIFFIT_NG_UI_INTERNAL_H
#define SNIFFIT_NG_UI_INTERNAL_H

#include "sniffit_ng/ui.h"

#include <curses.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { UI_BACKGROUND_REFRESH_INTERVAL_NS = 1000000000U };

struct ui_detail_context {
    struct sn_monitor *monitor;
    const struct sn_network_info *network_info;
    struct sn_ui_flow_filter *filter;
    const struct sn_ui_flow_filter *default_filter;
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

bool sn_ui_init_colors(void);
uint64_t sn_ui_monotonic_time_ns(void);
size_t sn_ui_collect_flows(struct sn_monitor *monitor,
                           const struct sn_ui_flow_filter *filter,
                           const struct sn_flow **flows,
                           const struct sn_ui_priority_port *priority_ports,
                           size_t priority_count);
const char *sn_ui_protocol_name(uint8_t protocol);
const char *sn_ui_format_endpoint(const struct sn_flow_endpoint *endpoint,
                                  char *output,
                                  size_t output_capacity);
const char *sn_ui_flow_port_text(const struct sn_flow *flow,
                                 size_t endpoint_index,
                                 char buffer[6]);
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
                       bool defer_refresh);

/* Handles the filter, focus and reset keys; returns false for any other key. */
bool sn_ui_apply_list_key(struct ui_detail_context *context, int key);

/* Runs until the user dismisses the detail view of the selected flow. */
void sn_ui_show_details(struct ui_detail_context *context,
                        sn_ui_poll_callback poll_capture,
                        void *poll_context);

#endif
