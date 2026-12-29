#include "sniffit_ng/stp_state.h"

#include <string.h>

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

static uint32_t read_be32(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

static int bridge_id_compare(const uint8_t *left, const uint8_t *right)
{
    return memcmp(left, right, SN_STP_BRIDGE_ID_SIZE);
}

void sn_stp_state_init(struct sn_stp_state *state)
{
    if (state != NULL) {
        memset(state, 0, sizeof(*state));
    }
}

void sn_stp_state_clear(struct sn_stp_state *state)
{
    sn_stp_state_init(state);
}

static void reelect_root(struct sn_stp_state *state)
{
    bool found = false;

    for (size_t index = 0U; index < SN_STP_STATE_CAPACITY; ++index) {
        struct sn_stp_bridge_observation *observation = &state->observations[index];
        if (!observation->active) {
            continue;
        }
        if (!found || bridge_id_compare(observation->root_id,
                                         state->elected_root_id) < 0) {
            memcpy(state->elected_root_id, observation->root_id,
                   SN_STP_BRIDGE_ID_SIZE);
            found = true;
        }
    }
    state->elected = found;
}

bool sn_stp_state_observe(struct sn_stp_state *state,
                          const uint8_t source_mac[6],
                          const uint8_t *bpdu,
                          size_t bpdu_length,
                          uint64_t timestamp_ns)
{
    struct sn_stp_bridge_observation *observation = NULL;

    if (state == NULL || source_mac == NULL || bpdu == NULL || bpdu_length < 35U ||
        read_be16(bpdu) != 0U || bpdu[2] != 0U ||
        (bpdu[3] != 0U && bpdu[3] != 2U)) {
        return false;
    }

    for (size_t index = 0U; index < SN_STP_STATE_CAPACITY; ++index) {
        struct sn_stp_bridge_observation *candidate = &state->observations[index];
        if (candidate->active && memcmp(candidate->source_mac, source_mac, 6U) == 0) {
            observation = candidate;
            break;
        }
    }
    if (observation == NULL) {
        for (size_t index = 0U; index < SN_STP_STATE_CAPACITY; ++index) {
            if (!state->observations[index].active) {
                observation = &state->observations[index];
                ++state->count;
                break;
            }
        }
    }
    if (observation == NULL) {
        return false;
    }

    memset(observation, 0, sizeof(*observation));
    observation->active = true;
    observation->last_seen_ns = timestamp_ns;
    memcpy(observation->source_mac, source_mac, 6U);
    memcpy(observation->root_id, bpdu + 5U, SN_STP_BRIDGE_ID_SIZE);
    observation->root_path_cost = read_be32(bpdu + 13U);
    memcpy(observation->bridge_id, bpdu + 17U, SN_STP_BRIDGE_ID_SIZE);
    observation->port_id = read_be16(bpdu + 25U);
    observation->bpdu_flags = bpdu[4];

    reelect_root(state);
    return true;
}

void sn_stp_state_expire(struct sn_stp_state *state, uint64_t now_ns)
{
    if (state == NULL) {
        return;
    }
    size_t count = 0U;
    for (size_t index = 0U; index < SN_STP_STATE_CAPACITY; ++index) {
        struct sn_stp_bridge_observation *observation = &state->observations[index];
        if (observation->active && now_ns >= observation->last_seen_ns &&
            now_ns - observation->last_seen_ns <= SN_STP_STATE_IDLE_NS) {
            ++count;
        } else if (observation->active) {
            memset(observation, 0, sizeof(*observation));
        }
    }
    state->count = count;
    reelect_root(state);
}
