/* Private to the flow UI: renders captured records into the detail history pad. */
#ifndef SNIFFIT_NG_UI_HISTORY_H
#define SNIFFIT_NG_UI_HISTORY_H

#include "sniffit_ng/ui.h"

#include <curses.h>
#include <stdbool.h>
#include <stdint.h>

bool sn_ui_same_flow_identity(const struct sn_flow *left, const struct sn_flow *right);
bool sn_ui_flow_is_ssh(const struct sn_flow *flow);
bool sn_ui_full_decode_matches_flow(const struct sn_full_decode_record *record,
                                    const struct sn_flow *flow);
bool sn_ui_ssh_header_matches_flow(const struct sn_ssh_header_record *record,
                                   const struct sn_flow *flow);

void sn_ui_append_icmp_sample(WINDOW *history,
                              const struct sn_icmp_echo_sample *sample,
                              int pane_width);
void sn_ui_append_decode_record(WINDOW *history,
                                const struct sn_packet_decode_record *record);
void sn_ui_append_full_decode_record(WINDOW *history,
                                     const struct sn_full_decode_record *record,
                                     bool all_full_decode);
void sn_ui_append_ssh_header_record(WINDOW *history,
                                    const struct sn_ssh_header_record *record);

/* Append the newest matching record when it is newer than *seen_sequence. */
bool sn_ui_append_latest_full_decode(struct sn_monitor *monitor,
                                     const struct sn_flow *flow,
                                     WINDOW *history,
                                     uint64_t *seen_sequence);
bool sn_ui_append_latest_ssh_header(struct sn_monitor *monitor,
                                    const struct sn_flow *flow,
                                    WINDOW *history,
                                    uint64_t *seen_sequence);

#endif
