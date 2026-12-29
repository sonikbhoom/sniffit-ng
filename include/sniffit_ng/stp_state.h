#ifndef SNIFFIT_NG_STP_STATE_H
#define SNIFFIT_NG_STP_STATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SN_STP_STATE_CAPACITY 64U
#define SN_STP_BRIDGE_ID_SIZE 8U
#define SN_STP_STATE_IDLE_NS 30000000000ULL

struct sn_stp_bridge_observation {
    bool active;
    uint64_t last_seen_ns;
    uint8_t source_mac[6];
    uint8_t root_id[SN_STP_BRIDGE_ID_SIZE];
    uint32_t root_path_cost;
    uint8_t bridge_id[SN_STP_BRIDGE_ID_SIZE];
    uint16_t port_id;
    uint8_t bpdu_flags;
};

struct sn_stp_state {
    struct sn_stp_bridge_observation observations[SN_STP_STATE_CAPACITY];
    size_t count;
    uint8_t elected_root_id[SN_STP_BRIDGE_ID_SIZE];
    bool elected;
};

void sn_stp_state_init(struct sn_stp_state *state);
void sn_stp_state_clear(struct sn_stp_state *state);
bool sn_stp_state_observe(struct sn_stp_state *state,
                          const uint8_t source_mac[6],
                          const uint8_t *bpdu,
                          size_t bpdu_length,
                          uint64_t timestamp_ns);
void sn_stp_state_expire(struct sn_stp_state *state, uint64_t now_ns);

#endif
