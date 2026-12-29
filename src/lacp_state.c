#include "sniffit_ng/lacp_state.h"

#include <string.h>

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

void sn_lacp_state_init(struct sn_lacp_state *state)
{
    if (state != NULL) {
        memset(state, 0, sizeof(*state));
    }
}

void sn_lacp_state_clear(struct sn_lacp_state *state)
{
    sn_lacp_state_init(state);
}

bool sn_lacp_state_observe(struct sn_lacp_state *state,
                           const uint8_t *lacp,
                           size_t lacp_length,
                           uint64_t timestamp_ns)
{
    if (state == NULL || lacp == NULL || lacp_length < 60U ||
        lacp[0] != 1U || lacp[1] != 1U) {
        return false;
    }

    size_t cursor = 2U;
    uint8_t actor_system[6] = {0};
    uint8_t partner_system[6] = {0};
    uint16_t actor_key = 0U;
    uint16_t partner_key = 0U;
    uint8_t actor_state = 0U;
    uint8_t partner_state = 0U;
    bool saw_actor = false;
    bool saw_partner = false;

    while (cursor < lacp_length) {
        if (lacp_length - cursor < 2U) {
            return false;
        }
        uint8_t type = lacp[cursor];
        uint8_t tlv_length = lacp[cursor + 1U];
        if (tlv_length > lacp_length - cursor) {
            return false;
        }
        if (type == 0U) {
            if (tlv_length != 0U) {
                return false;
            }
            cursor += 2U;
            break;
        }
        if (tlv_length < 2U) {
            return false;
        }
        size_t value_length = (size_t)tlv_length - 2U;
        if (type == 1U && value_length >= 18U) {
            memcpy(actor_system, lacp + cursor + 4U, 6U);
            actor_key = read_be16(lacp + cursor + 12U);
            actor_state = lacp[cursor + 17U];
            saw_actor = true;
        } else if (type == 2U && value_length >= 18U) {
            memcpy(partner_system, lacp + cursor + 4U, 6U);
            partner_key = read_be16(lacp + cursor + 12U);
            partner_state = lacp[cursor + 17U];
            saw_partner = true;
        }
        cursor += tlv_length;
    }
    if (!saw_actor || !saw_partner) {
        return false;
    }

    struct sn_lacp_observation *observation = NULL;
    for (size_t index = 0U; index < SN_LACP_STATE_CAPACITY; ++index) {
        struct sn_lacp_observation *candidate = &state->observations[index];
        if (candidate->active && memcmp(candidate->actor_system, actor_system, 6U) == 0 &&
            candidate->actor_key == actor_key) {
            observation = candidate;
            break;
        }
    }
    if (observation == NULL) {
        for (size_t index = 0U; index < SN_LACP_STATE_CAPACITY; ++index) {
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
    memcpy(observation->actor_system, actor_system, 6U);
    observation->actor_key = actor_key;
    observation->actor_state = actor_state;
    memcpy(observation->partner_system, partner_system, 6U);
    observation->partner_key = partner_key;
    observation->partner_state = partner_state;
    return true;
}

void sn_lacp_state_expire(struct sn_lacp_state *state, uint64_t now_ns)
{
    if (state == NULL) {
        return;
    }
    size_t count = 0U;
    for (size_t index = 0U; index < SN_LACP_STATE_CAPACITY; ++index) {
        struct sn_lacp_observation *observation = &state->observations[index];
        if (observation->active && now_ns >= observation->last_seen_ns &&
            now_ns - observation->last_seen_ns <= SN_LACP_STATE_IDLE_NS) {
            ++count;
        } else if (observation->active) {
            memset(observation, 0, sizeof(*observation));
        }
    }
    state->count = count;
}
