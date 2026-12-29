#include "sniffit_ng/routing_state.h"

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

void sn_rip_state_init(struct sn_rip_state *state) { if (state) memset(state, 0, sizeof(*state)); }
void sn_rip_state_clear(struct sn_rip_state *state) { sn_rip_state_init(state); }
bool sn_rip_state_observe(struct sn_rip_state *state, const uint8_t *message, size_t length, uint64_t now_ns)
{
    if (!state || !message || length < 24U || message[0] != 2U || message[1] != 2U || (length - 4U) % 20U != 0U) return false;
    size_t entry_count = (length - 4U) / 20U;
    for (size_t entry_index = 0U; entry_index < entry_count; ++entry_index) {
        const uint8_t *entry = message + 4U + entry_index * 20U;
        if (read_be16(entry) != 2U) continue;
        struct sn_rip_route *route = NULL;
        for (size_t index = 0U; index < SN_RIP_ROUTE_CAPACITY; ++index) {
            struct sn_rip_route *candidate = &state->routes[index];
            if (candidate->active && memcmp(candidate->prefix, entry + 4U, 4U) == 0) { route = candidate; break; }
        }
        if (!route) {
            for (size_t index = 0U; index < SN_RIP_ROUTE_CAPACITY; ++index) if (!state->routes[index].active) { route = &state->routes[index]; ++state->count; break; }
        }
        if (!route) break;
        memset(route, 0, sizeof(*route));
        route->active = true; route->last_seen_ns = now_ns;
        memcpy(route->prefix, entry + 4U, 4U); memcpy(route->next_hop, entry + 12U, 4U);
        route->metric = read_be32(entry + 16U);
    }
    return true;
}
void sn_rip_state_expire(struct sn_rip_state *state, uint64_t now_ns)
{
    if (!state) return;
    size_t count = 0U;
    for (size_t index = 0U; index < SN_RIP_ROUTE_CAPACITY; ++index) {
        struct sn_rip_route *route = &state->routes[index];
        if (route->active && now_ns >= route->last_seen_ns && now_ns - route->last_seen_ns <= SN_ROUTING_STATE_IDLE_NS) ++count;
        else if (route->active) memset(route, 0, sizeof(*route));
    }
    state->count = count;
}

void sn_isis_state_init(struct sn_isis_state *state) { if (state) memset(state, 0, sizeof(*state)); }
void sn_isis_state_clear(struct sn_isis_state *state) { sn_isis_state_init(state); }
bool sn_isis_state_observe(struct sn_isis_state *state, const uint8_t *pdu, size_t length, uint64_t now_ns)
{
    if (!state || !pdu || length < 17U || pdu[0] != 0x83U || pdu[4] < 15U || pdu[4] > 24U) return false;
    uint8_t system_id[6] = {0}; memcpy(system_id, pdu + 10U, 6U);
    struct sn_isis_adjacency *adjacency = NULL;
    for (size_t index = 0U; index < SN_ISIS_ADJACENCY_CAPACITY; ++index) {
        struct sn_isis_adjacency *candidate = &state->adjacencies[index];
        if (candidate->active && memcmp(candidate->system_id, system_id, 6U) == 0) { adjacency = candidate; break; }
    }
    if (!adjacency) for (size_t index = 0U; index < SN_ISIS_ADJACENCY_CAPACITY; ++index) if (!state->adjacencies[index].active) { adjacency = &state->adjacencies[index]; ++state->count; break; }
    if (!adjacency) return false;
    memset(adjacency, 0, sizeof(*adjacency)); adjacency->active = true; adjacency->last_seen_ns = now_ns; memcpy(adjacency->system_id, system_id, 6U); adjacency->pdu_type = pdu[4] & 0x1fU;
    return true;
}
void sn_isis_state_expire(struct sn_isis_state *state, uint64_t now_ns)
{
    if (!state) return;
    size_t count = 0U;
    for (size_t index = 0U; index < SN_ISIS_ADJACENCY_CAPACITY; ++index) {
        struct sn_isis_adjacency *adjacency = &state->adjacencies[index];
        if (adjacency->active && now_ns >= adjacency->last_seen_ns && now_ns - adjacency->last_seen_ns <= SN_ROUTING_STATE_IDLE_NS) ++count;
        else if (adjacency->active) memset(adjacency, 0, sizeof(*adjacency));
    }
    state->count = count;
}

void sn_hsrp_state_init(struct sn_hsrp_state *state) { if (state) memset(state, 0, sizeof(*state)); }
void sn_hsrp_state_clear(struct sn_hsrp_state *state) { sn_hsrp_state_init(state); }
bool sn_hsrp_state_observe(struct sn_hsrp_state *state, const uint8_t *message, size_t length, uint64_t now_ns)
{
    if (!state || !message || length < 20U || message[0] != 0U || message[1] > 2U) return false;
    uint8_t group_id = message[6];
    struct sn_redundancy_group *group = NULL;
    for (size_t index = 0U; index < SN_REDUNDANCY_GROUP_CAPACITY; ++index) { if (state->groups[index].active && state->groups[index].group_id == group_id) { group = &state->groups[index]; break; } }
    if (!group) for (size_t index = 0U; index < SN_REDUNDANCY_GROUP_CAPACITY; ++index) if (!state->groups[index].active) { group = &state->groups[index]; ++state->count; break; }
    if (!group) return false;
    memset(group, 0, sizeof(*group)); group->active = true; group->last_seen_ns = now_ns; group->group_id = group_id; group->priority = message[5]; group->state = message[2]; memcpy(group->virtual_ip, message + 16U, 4U);
    return true;
}
void sn_hsrp_state_expire(struct sn_hsrp_state *state, uint64_t now_ns) { if (!state) return; size_t count=0; for(size_t i=0;i<SN_REDUNDANCY_GROUP_CAPACITY;++i){struct sn_redundancy_group*g=&state->groups[i]; if(g->active&&now_ns>=g->last_seen_ns&&now_ns-g->last_seen_ns<=SN_ROUTING_STATE_IDLE_NS)++count; else if(g->active)memset(g,0,sizeof(*g));} state->count=count; }

void sn_glbp_state_init(struct sn_glbp_state *state) { if (state) memset(state, 0, sizeof(*state)); }
void sn_glbp_state_clear(struct sn_glbp_state *state) { sn_glbp_state_init(state); }
bool sn_glbp_state_observe(struct sn_glbp_state *state, const uint8_t *message, size_t length, uint64_t now_ns)
{
    if (!state || !message || length < 20U || message[0] != 1U || message[1] > 2U) return false;
    uint8_t group_id = message[2];
    struct sn_redundancy_group *group = NULL;
    for (size_t index = 0U; index < SN_REDUNDANCY_GROUP_CAPACITY; ++index) { if (state->groups[index].active && state->groups[index].group_id == group_id) { group = &state->groups[index]; break; } }
    if (!group) for (size_t index = 0U; index < SN_REDUNDANCY_GROUP_CAPACITY; ++index) if (!state->groups[index].active) { group = &state->groups[index]; ++state->count; break; }
    if (!group) return false;
    memset(group, 0, sizeof(*group)); group->active=true; group->last_seen_ns=now_ns; group->group_id=group_id; group->priority=message[4]; group->state=message[5]; if(length>=24U) memcpy(group->virtual_ip,message+20U,4U);
    return true;
}
void sn_glbp_state_expire(struct sn_glbp_state *state, uint64_t now_ns) { if (!state) return; size_t count=0; for(size_t i=0;i<SN_REDUNDANCY_GROUP_CAPACITY;++i){struct sn_redundancy_group*g=&state->groups[i]; if(g->active&&now_ns>=g->last_seen_ns&&now_ns-g->last_seen_ns<=SN_ROUTING_STATE_IDLE_NS)++count; else if(g->active)memset(g,0,sizeof(*g));} state->count=count; }
