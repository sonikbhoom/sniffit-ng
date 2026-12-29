#ifndef SNIFFIT_NG_LACP_STATE_H
#define SNIFFIT_NG_LACP_STATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SN_LACP_STATE_CAPACITY 64U
#define SN_LACP_STATE_IDLE_NS 30000000000ULL

struct sn_lacp_observation {
    bool active;
    uint64_t last_seen_ns;
    uint8_t actor_system[6];
    uint16_t actor_key;
    uint8_t actor_state;
    uint8_t partner_system[6];
    uint16_t partner_key;
    uint8_t partner_state;
};

struct sn_lacp_state {
    struct sn_lacp_observation observations[SN_LACP_STATE_CAPACITY];
    size_t count;
};

void sn_lacp_state_init(struct sn_lacp_state *state);
void sn_lacp_state_clear(struct sn_lacp_state *state);
bool sn_lacp_state_observe(struct sn_lacp_state *state,
                           const uint8_t *lacp,
                           size_t lacp_length,
                           uint64_t timestamp_ns);
void sn_lacp_state_expire(struct sn_lacp_state *state, uint64_t now_ns);

#endif
