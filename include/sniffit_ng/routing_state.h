#ifndef SNIFFIT_NG_ROUTING_STATE_H
#define SNIFFIT_NG_ROUTING_STATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SN_RIP_ROUTE_CAPACITY 256U
#define SN_ISIS_ADJACENCY_CAPACITY 64U
#define SN_REDUNDANCY_GROUP_CAPACITY 64U
#define SN_ROUTING_STATE_IDLE_NS 30000000000ULL

struct sn_rip_route { bool active; uint64_t last_seen_ns; uint8_t prefix[4]; uint8_t mask[4]; uint8_t next_hop[4]; uint32_t metric; };
struct sn_rip_state { struct sn_rip_route routes[SN_RIP_ROUTE_CAPACITY]; size_t count; };

struct sn_isis_adjacency { bool active; uint64_t last_seen_ns; uint8_t system_id[6]; uint8_t pdu_type; };
struct sn_isis_state { struct sn_isis_adjacency adjacencies[SN_ISIS_ADJACENCY_CAPACITY]; size_t count; };

struct sn_redundancy_group { bool active; uint64_t last_seen_ns; uint8_t virtual_ip[4]; uint8_t group_id; uint8_t priority; uint8_t state; };
struct sn_hsrp_state { struct sn_redundancy_group groups[SN_REDUNDANCY_GROUP_CAPACITY]; size_t count; };
struct sn_glbp_state { struct sn_redundancy_group groups[SN_REDUNDANCY_GROUP_CAPACITY]; size_t count; };

void sn_rip_state_init(struct sn_rip_state *state);
void sn_rip_state_clear(struct sn_rip_state *state);
bool sn_rip_state_observe(struct sn_rip_state *state, const uint8_t *message, size_t length, uint64_t now_ns);
void sn_rip_state_expire(struct sn_rip_state *state, uint64_t now_ns);

void sn_isis_state_init(struct sn_isis_state *state);
void sn_isis_state_clear(struct sn_isis_state *state);
bool sn_isis_state_observe(struct sn_isis_state *state, const uint8_t *pdu, size_t length, uint64_t now_ns);
void sn_isis_state_expire(struct sn_isis_state *state, uint64_t now_ns);

void sn_hsrp_state_init(struct sn_hsrp_state *state);
void sn_hsrp_state_clear(struct sn_hsrp_state *state);
bool sn_hsrp_state_observe(struct sn_hsrp_state *state, const uint8_t *message, size_t length, uint64_t now_ns);
void sn_hsrp_state_expire(struct sn_hsrp_state *state, uint64_t now_ns);

void sn_glbp_state_init(struct sn_glbp_state *state);
void sn_glbp_state_clear(struct sn_glbp_state *state);
bool sn_glbp_state_observe(struct sn_glbp_state *state, const uint8_t *message, size_t length, uint64_t now_ns);
void sn_glbp_state_expire(struct sn_glbp_state *state, uint64_t now_ns);

#endif
