#include "sniffit_ng/flow.h"
#include "sniffit_ng/scan_classify.h"
#include "protocol_decode_internal.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

struct flow_key {
    uint8_t protocol;
    bool dns_session;
    bool tls_session;
    bool icmp_echo_session;
    struct sn_flow_endpoint endpoints[2];
    unsigned int direction;
};

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

static int compare_endpoints(const struct sn_flow_endpoint *left,
                             const struct sn_flow_endpoint *right)
{
    int address_order;

    if (left->address_family != right->address_family) {
        return left->address_family < right->address_family ? -1 : 1;
    }
    if (left->address_family == SN_ADDRESS_FAMILY_IPV6) {
        address_order = memcmp(left->ipv6, right->ipv6, sizeof(left->ipv6));
    } else {
        address_order = memcmp(left->ipv4, right->ipv4, sizeof(left->ipv4));
    }

    if (address_order != 0) {
        return address_order;
    }
    if (left->port < right->port) {
        return -1;
    }
    if (left->port > right->port) {
        return 1;
    }
    return 0;
}

static bool flow_matches(const struct sn_flow *flow, const struct flow_key *key)
{
    return flow->active && flow->protocol == key->protocol &&
           flow->dns_session == key->dns_session &&
           flow->tls_session == key->tls_session &&
           flow->icmp_echo_session == key->icmp_echo_session &&
           compare_endpoints(&flow->endpoints[0], &key->endpoints[0]) == 0 &&
           compare_endpoints(&flow->endpoints[1], &key->endpoints[1]) == 0;
}

static enum sn_flow_update_result make_flow_key(
    const struct sn_flow_table *table,
    const struct sn_packet_view *packet,
    struct flow_key *key)
{
    uint16_t source_port = 0U;
    uint16_t destination_port = 0U;

    if (packet == NULL || key == NULL || packet->ipv4_total_length == 0U) {
        return SN_FLOW_INVALID;
    }
    if (packet->protocol != 6U && packet->protocol != 17U &&
        packet->protocol != 1U && packet->protocol != 2U &&
        packet->protocol != 112U) {
        if (packet->ipv4_packet == NULL ||
            packet->ipv4_packet_length != packet->ipv4_total_length) {
            return SN_FLOW_IGNORED;
        }
    } else if (!packet->transport_header_present || packet->transport == NULL ||
               packet->transport_length < 4U) {
        return SN_FLOW_INVALID;
    }

    if (packet->protocol == 6U || packet->protocol == 17U) {
        source_port = read_be16(packet->transport);
        destination_port = read_be16(packet->transport + 2U);
    }

    key->protocol = packet->protocol;
    key->endpoints[0].address_family = SN_ADDRESS_FAMILY_IPV4;
    key->endpoints[1].address_family = SN_ADDRESS_FAMILY_IPV4;
    memcpy(key->endpoints[0].ipv4, packet->source_ipv4, sizeof(key->endpoints[0].ipv4));
    memcpy(key->endpoints[1].ipv4, packet->destination_ipv4,
           sizeof(key->endpoints[1].ipv4));
    key->dns_session = packet->protocol == 17U &&
                       (source_port == 53U || destination_port == 53U);
    key->tls_session = packet->protocol == 6U &&
                       (source_port == 443U || destination_port == 443U);
    key->icmp_echo_session = table != NULL && table->local_ipv4_known &&
                             packet->protocol == 1U &&
                             ((packet->icmp_type == 8U &&
                               memcmp(packet->source_ipv4, table->local_ipv4, 4U) == 0) ||
                              (packet->icmp_type == 0U &&
                               memcmp(packet->destination_ipv4, table->local_ipv4, 4U) == 0));
    if (key->icmp_echo_session) {
        memcpy(key->endpoints[0].ipv4, table->local_ipv4, 4U);
        memset(key->endpoints[1].ipv4, 0, 4U);
        key->endpoints[0].port = 0U;
        key->endpoints[1].port = 0U;
        key->direction = packet->icmp_type == 0U ? 1U : 0U;
        return SN_FLOW_CREATED;
    }
    if (key->dns_session) {
        key->endpoints[0].port = source_port == 53U ? 53U : 0U;
        key->endpoints[1].port = destination_port == 53U ? 53U : 0U;
    } else if (key->tls_session) {
        key->endpoints[0].port = source_port == 443U ? 443U : 0U;
        key->endpoints[1].port = destination_port == 443U ? 443U : 0U;
    } else {
        key->endpoints[0].port = source_port;
        key->endpoints[1].port = destination_port;
    }
    key->direction = 0U;

    if (compare_endpoints(&key->endpoints[0], &key->endpoints[1]) > 0) {
        struct sn_flow_endpoint endpoint = key->endpoints[0];
        key->endpoints[0] = key->endpoints[1];
        key->endpoints[1] = endpoint;
        key->direction = 1U;
    }

    return SN_FLOW_CREATED;
}

static void increment_saturated(uint64_t *value, uint64_t amount)
{
    if (UINT64_MAX - *value < amount) {
        *value = UINT64_MAX;
    } else {
        *value += amount;
    }
}

static void copy_decode_summary(char *output,
                                size_t output_capacity,
                                const char *prefix,
                                const char *summary)
{
    size_t prefix_length;
    size_t summary_length;

    if (output == NULL || output_capacity == 0U) {
        return;
    }
    output[0] = '\0';
    if (prefix == NULL || summary == NULL) {
        return;
    }
    prefix_length = strlen(prefix);
    if (prefix_length >= output_capacity) {
        prefix_length = output_capacity - 1U;
    }
    memcpy(output, prefix, prefix_length);
    summary_length = strlen(summary);
    if (prefix_length + summary_length >= output_capacity) {
        summary_length = output_capacity - prefix_length - 1U;
    }
    memcpy(output + prefix_length, summary, summary_length);
    output[prefix_length + summary_length] = '\0';
}

static size_t decode_history_capacity(const struct sn_flow *flow)
{
    return (flow->dns_session || flow->tls_session || flow->icmp_echo_session) ?
               SN_FLOW_DECODE_HISTORY_CAPACITY : SN_FLOW_DEFAULT_DECODE_HISTORY_CAPACITY;
}

static bool packet_is_header_only_tcp_syn(const struct sn_packet_view *packet)
{
    const uint8_t disqualifying_flags = 0x3dU;
    uint8_t flags;

    if (packet == NULL || packet->protocol != 6U ||
        !packet->transport_header_present || packet->transport == NULL ||
        packet->transport_length < 20U || packet->payload_length != 0U) {
        return false;
    }
    flags = packet->transport[13];
    return (flags & 0x02U) != 0U && (flags & disqualifying_flags) == 0U;
}

void sn_flow_table_init(struct sn_flow_table *table, uint64_t idle_timeout_ns)
{
    if (table == NULL) {
        return;
    }
    memset(table, 0, sizeof(*table));
    table->idle_timeout_ns = idle_timeout_ns == 0U ?
        SN_FLOW_DEFAULT_IDLE_TIMEOUT_NS : idle_timeout_ns;
}

void sn_flow_table_set_local_ipv4(struct sn_flow_table *table,
                                   const uint8_t ipv4[4])
{
    if (table == NULL || ipv4 == NULL) {
        return;
    }
    table->local_ipv4_known = true;
    memcpy(table->local_ipv4, ipv4, 4U);
}

void sn_flow_table_set_payload_inspection(struct sn_flow_table *table, bool enabled)
{
    if (table == NULL) {
        return;
    }
    table->inspect_payloads = enabled;
    if (!enabled) {
        for (size_t index = 0U; index < SN_FLOW_TABLE_CAPACITY; ++index) {
            struct sn_flow *flow = &table->entries[index];
            memset(flow->icmp_history, 0, sizeof(flow->icmp_history));
            flow->icmp_history_count = 0U;
            flow->icmp_history_next = 0U;
        }
    }
}

void sn_flow_table_set_decode_options(struct sn_flow_table *table,
                                     bool show_raw_flows,
                                     bool tainted_extensions,
                                     const enum sn_decoder_mode modes[
                                         SN_DECODER_MODULE_COUNT])
{
    if (table != NULL) {
        table->show_raw_flows = show_raw_flows;
        table->tainted_extensions = tainted_extensions;
        if (modes != NULL) {
            memcpy(table->decoder_modes, modes, sizeof(table->decoder_modes));
        } else {
            memset(table->decoder_modes, 0, sizeof(table->decoder_modes));
        }
    }
}

void sn_flow_table_set_scan_decode(struct sn_flow_table *table, bool enabled)
{
    if (table != NULL) {
        table->scan_decode = enabled;
    }
}

void sn_flow_table_set_nemesiis_detection(struct sn_flow_table *table, bool enabled)
{
    if (table != NULL) {
        table->nemesiis_detection = enabled;
    }
}

static void record_nemesiis(struct sn_flow *flow, struct sn_nemesiis_result detection)
{
    if (detection.confidence == SN_NEMESIIS_NONE) {
        return;
    }
    flow->nemesiis_confidence = detection.confidence;
    flow->nemesiis_evidence = detection.evidence;
    (void)snprintf(flow->security_advisory, sizeof(flow->security_advisory),
                   "CVE-2026-142748 %s: suspicious IIS/ASP.NET request; not proof of execution",
                   sn_nemesiis_confidence_name(detection.confidence));
}

enum sn_flow_update_result sn_flow_table_update_ipv6(
    struct sn_flow_table *table,
    const struct sn_ipv6_packet_view *packet,
    uint64_t timestamp_ns,
    const struct sn_flow **flow_out)
{
    struct flow_key key = {0};
    struct sn_flow *slot = NULL;
    size_t oldest_index = 0U;
    bool creating;

    if (flow_out != NULL) {
        *flow_out = NULL;
    }
    if (table == NULL || packet == NULL || packet->ipv6_packet == NULL ||
        packet->ipv6_packet_length == 0U) {
        return SN_FLOW_INVALID;
    }

    key.protocol = packet->next_header;
    key.tls_session = packet->next_header == 6U &&
                      (packet->source_port == 443U || packet->destination_port == 443U);
    key.endpoints[0].port = key.tls_session && packet->source_port != 443U ?
                            0U : packet->source_port;
    key.endpoints[1].port = key.tls_session && packet->destination_port != 443U ?
                            0U : packet->destination_port;
    key.endpoints[0].address_family = SN_ADDRESS_FAMILY_IPV6;
    key.endpoints[1].address_family = SN_ADDRESS_FAMILY_IPV6;
    memcpy(key.endpoints[0].ipv6, packet->source_ipv6,
           sizeof(key.endpoints[0].ipv6));
    memcpy(key.endpoints[1].ipv6, packet->destination_ipv6,
           sizeof(key.endpoints[1].ipv6));

    if (compare_endpoints(&key.endpoints[0], &key.endpoints[1]) > 0) {
        struct sn_flow_endpoint endpoint = key.endpoints[0];
        key.endpoints[0] = key.endpoints[1];
        key.endpoints[1] = endpoint;
        key.direction = 1U;
    }

    for (size_t index = 0U; index < SN_FLOW_TABLE_CAPACITY; ++index) {
        struct sn_flow *entry = &table->entries[index];

        uint64_t idle_timeout_ns = table->idle_timeout_ns;
        if ((entry->dns_session || entry->tls_session || entry->icmp_echo_session) &&
            idle_timeout_ns < SN_FLOW_DNS_IDLE_TIMEOUT_NS) {
            idle_timeout_ns = SN_FLOW_DNS_IDLE_TIMEOUT_NS;
        }
        if (entry->active && timestamp_ns >= entry->last_seen_ns &&
            timestamp_ns - entry->last_seen_ns >= idle_timeout_ns) {
            entry->active = false;
        }
        if (flow_matches(entry, &key)) {
            if (timestamp_ns < entry->last_seen_ns) {
                return SN_FLOW_INVALID;
            }
            slot = entry;
            break;
        }
        if (!entry->active && slot == NULL) {
            slot = entry;
        } else if (slot == NULL && entry->last_seen_ns < table->entries[oldest_index].last_seen_ns) {
            oldest_index = index;
        }
    }

    if (slot == NULL) {
        slot = &table->entries[oldest_index];
    }

    creating = !slot->active || !flow_matches(slot, &key);
    if (creating) {
        *slot = (struct sn_flow){0};
        slot->active = true;
        slot->dns_session = key.dns_session;
        slot->tls_session = key.tls_session;
        slot->protocol = key.protocol;
        slot->endpoints[0] = key.endpoints[0];
        slot->endpoints[1] = key.endpoints[1];
    }

    increment_saturated(&slot->packets[key.direction], 1U);
    increment_saturated(&slot->bytes[key.direction], packet->ipv6_packet_length);
    slot->last_seen_ns = timestamp_ns;
    if (table->nemesiis_detection && packet->next_header == 6U &&
        packet->transport_header_present) {
        record_nemesiis(slot, sn_nemesiis_detect_tcp(packet->source_port,
                                                     packet->destination_port,
                                                     packet->payload,
                                                     packet->payload_length));
    }

    {
        struct sn_packet_decode_record *record =
            &slot->decode_history[slot->decode_history_next];
        if (packet->next_header == 17U && packet->payload != NULL &&
            (packet->source_port == 521U || packet->destination_port == 521U)) {
            char ripng_summary[SN_PACKET_DECODE_TEXT_CAPACITY];

            if (sn_decode_ripng(packet->payload, packet->payload_length,
                                ripng_summary, sizeof(ripng_summary))) {
                copy_decode_summary(record->text, sizeof(record->text),
                                    "", ripng_summary);
            } else {
                (void)snprintf(record->text, sizeof(record->text),
                               "IPv6 UDP RIPng payload=%zu",
                               packet->payload_length);
            }
        } else if (packet->next_header == 89U && packet->payload != NULL) {
            char ospfv3_summary[SN_PACKET_DECODE_TEXT_CAPACITY];

            if (sn_decode_ospf3(packet->payload, packet->payload_length,
                                ospfv3_summary, sizeof(ospfv3_summary))) {
                copy_decode_summary(record->text, sizeof(record->text),
                                    "", ospfv3_summary);
            } else {
                (void)snprintf(record->text, sizeof(record->text),
                               "IPv6 next_header=89 payload=%zu",
                               packet->payload_length);
            }
        } else if (packet->next_header == 17U && packet->payload != NULL &&
            (packet->source_port == 546U || packet->source_port == 547U ||
             packet->destination_port == 546U || packet->destination_port == 547U)) {
            char dhcp6_summary[SN_PACKET_DECODE_TEXT_CAPACITY];

            if (sn_decode_dhcp6(packet->payload, packet->payload_length,
                                dhcp6_summary, sizeof(dhcp6_summary))) {
                copy_decode_summary(record->text, sizeof(record->text),
                                    "", dhcp6_summary);
            } else {
                (void)snprintf(record->text, sizeof(record->text),
                                "IPv6 UDP DHCPv6 payload=%zu",
                                packet->payload_length);
            }
        } else if (packet->next_header == 58U && packet->payload != NULL) {
            char icmpv6_summary[SN_PACKET_DECODE_TEXT_CAPACITY];

            if (sn_decode_icmpv6(packet->payload, packet->payload_length,
                                 icmpv6_summary, sizeof(icmpv6_summary))) {
                copy_decode_summary(record->text, sizeof(record->text),
                                    "ICMPv6 ", icmpv6_summary);
            } else {
                (void)snprintf(record->text, sizeof(record->text),
                                "IPv6 next_header=58 payload=%zu",
                                packet->payload_length);
            }
            if (packet->payload_length >= 4U &&
                packet->payload[0] >= 133U && packet->payload[0] <= 137U) {
                char ndp_summary[SN_PACKET_DECODE_TEXT_CAPACITY];

                if (sn_decode_ndp(packet->payload, packet->payload_length,
                                  ndp_summary, sizeof(ndp_summary))) {
                    copy_decode_summary(record->text, sizeof(record->text),
                                        "ICMPv6 ", ndp_summary);
                }
            }
        } else {
            (void)snprintf(record->text, sizeof(record->text),
                           "IPv6 next_header=%u payload=%zu",
                           packet->next_header, packet->payload_length);
        }
        size_t history_capacity = decode_history_capacity(slot);
        slot->decode_history_next = (slot->decode_history_next + 1U) % history_capacity;
        if (slot->decode_history_count < history_capacity) {
            ++slot->decode_history_count;
        }
    }

    if (flow_out != NULL) {
        *flow_out = slot;
    }
    return creating ? SN_FLOW_CREATED : SN_FLOW_UPDATED;
}

enum sn_flow_update_result sn_flow_table_update(
    struct sn_flow_table *table,
    const struct sn_packet_view *packet,
    uint64_t timestamp_ns,
    const struct sn_flow **flow_out)
{
    struct sn_scan_observation scan;
    bool scan_classified;
    struct flow_key key;
    struct sn_flow *slot = NULL;
    enum sn_flow_update_result key_result;
    size_t oldest_index = 0U;
    bool evicting = true;
    bool creating;

    if (flow_out != NULL) {
        *flow_out = NULL;
    }
    if (table == NULL) {
        return SN_FLOW_INVALID;
    }

    key_result = make_flow_key(table, packet, &key);
    if (key_result != SN_FLOW_CREATED) {
        return key_result;
    }

    for (size_t index = 0U; index < SN_FLOW_TABLE_CAPACITY; ++index) {
        struct sn_flow *entry = &table->entries[index];
        uint64_t idle_timeout_ns = table->idle_timeout_ns;

        if ((entry->dns_session || entry->tls_session || entry->icmp_echo_session) &&
            idle_timeout_ns < SN_FLOW_DNS_IDLE_TIMEOUT_NS) {
            idle_timeout_ns = SN_FLOW_DNS_IDLE_TIMEOUT_NS;
        }
        if (entry->active && timestamp_ns >= entry->last_seen_ns &&
            timestamp_ns - entry->last_seen_ns >= idle_timeout_ns) {
            entry->active = false;
        }
        if (flow_matches(entry, &key)) {
            if (timestamp_ns < entry->last_seen_ns) {
                return SN_FLOW_INVALID;
            }
            slot = entry;
            evicting = false;
            break;
        }
        if (!entry->active && slot == NULL) {
            slot = entry;
            evicting = false;
        } else if (slot == NULL && entry->last_seen_ns <
                   table->entries[oldest_index].last_seen_ns) {
            oldest_index = index;
        }
    }

    if (slot == NULL) {
        slot = &table->entries[oldest_index];
    }

    creating = !slot->active || !flow_matches(slot, &key);
    if (creating) {
        *slot = (struct sn_flow){0};
        slot->active = true;
        slot->dns_session = key.dns_session;
        slot->tls_session = key.tls_session;
        slot->icmp_echo_session = key.icmp_echo_session;
        slot->tcp_syn_only_no_payload = packet_is_header_only_tcp_syn(packet);
        slot->protocol = key.protocol;
        slot->endpoints[0] = key.endpoints[0];
        slot->endpoints[1] = key.endpoints[1];
    } else if (slot->tcp_syn_only_no_payload &&
               !packet_is_header_only_tcp_syn(packet)) {
        slot->tcp_syn_only_no_payload = false;
    }

    scan_classified = sn_scan_classify(packet, &scan);
    if (scan_classified) {
        slot->scan_kinds |= sn_scan_kind_bit(scan.kind);
    }
    if (packet->protocol == 6U && packet->payload_length > 0U) {
        slot->tcp_payload_seen = true;
    }
    increment_saturated(&slot->packets[key.direction], 1U);
    increment_saturated(&slot->bytes[key.direction], packet->ipv4_total_length);
    slot->last_seen_ns = timestamp_ns;
    if (slot->security_advisory[0] == '\0') {
        const char *advisory = sn_protocol_security_advisory(packet);

        if (advisory[0] != '\0') {
            (void)snprintf(slot->security_advisory,
                           sizeof(slot->security_advisory), "%s", advisory);
        }
    }
    if (table->nemesiis_detection) {
        record_nemesiis(slot, sn_nemesiis_detect(packet));
    }
    {
        char decoded[SN_PACKET_DECODE_TEXT_CAPACITY];
        bool have_text;

        if (table->scan_decode && scan_classified) {
            /* Truncated detail is still bounded and NUL-terminated. */
            (void)sn_scan_format_detail(&scan, decoded, sizeof(decoded));
            have_text = true;
        } else {
            have_text = sn_protocol_decode_with_modes(packet, decoded, sizeof(decoded),
                                                      table->show_raw_flows,
                                                      table->tainted_extensions,
                                                      table->decoder_modes);
        }
        if (have_text) {
            struct sn_packet_decode_record *record =
                &slot->decode_history[slot->decode_history_next];
            size_t history_capacity = decode_history_capacity(slot);

            if (slot->icmp_echo_session) {
                (void)snprintf(record->text, sizeof(record->text),
                               "%u.%u.%u.%u -> %u.%u.%u.%u; %.200s",
                               packet->source_ipv4[0], packet->source_ipv4[1],
                               packet->source_ipv4[2], packet->source_ipv4[3],
                               packet->destination_ipv4[0], packet->destination_ipv4[1],
                               packet->destination_ipv4[2], packet->destination_ipv4[3],
                               decoded);
            } else {
                (void)snprintf(record->text, sizeof(record->text), "%s", decoded);
            }
            slot->decode_history_next =
                (slot->decode_history_next + 1U) % history_capacity;
            if (slot->decode_history_count < history_capacity) {
                ++slot->decode_history_count;
            }
        }
    }
    if (table->inspect_payloads && packet->protocol == 1U &&
        (packet->icmp_type == 0U || packet->icmp_type == 8U)) {
        size_t sample_length = packet->payload_length;
        struct sn_icmp_echo_sample *sample =
            &slot->icmp_history[slot->icmp_history_next];

        if (sample_length > SN_FLOW_ICMP_SAMPLE_CAPACITY) {
            sample_length = SN_FLOW_ICMP_SAMPLE_CAPACITY;
        }
        *sample = (struct sn_icmp_echo_sample){0};
        sample->type = packet->icmp_type;
        sample->direction = (uint8_t)key.direction;
        sample->identifier = packet->icmp_identifier;
        sample->sequence = packet->icmp_sequence;
        sample->original_payload_length = packet->payload_length;
        sample->payload_length = sample_length;
        sample->payload_truncated = packet->payload_length > sample_length;
        if (sample_length > 0U && packet->payload != NULL) {
            memcpy(sample->payload, packet->payload, sample_length);
        }
        slot->icmp_history_next =
            (slot->icmp_history_next + 1U) % SN_FLOW_ICMP_HISTORY_CAPACITY;
        if (slot->icmp_history_count < SN_FLOW_ICMP_HISTORY_CAPACITY) {
            ++slot->icmp_history_count;
        }
    }

    if (flow_out != NULL) {
        *flow_out = slot;
    }
    if (evicting) {
        return SN_FLOW_EVICTED;
    }
    return creating ? SN_FLOW_CREATED : SN_FLOW_UPDATED;
}

size_t sn_flow_table_count(const struct sn_flow_table *table)
{
    size_t count = 0U;

    if (table == NULL) {
        return 0U;
    }
    for (size_t index = 0U; index < SN_FLOW_TABLE_CAPACITY; ++index) {
        if (table->entries[index].active) {
            ++count;
        }
    }
    return count;
}

const struct sn_icmp_echo_sample *sn_flow_icmp_history_at(
    const struct sn_flow *flow,
    size_t chronological_index)
{
    size_t oldest_index;

    if (flow == NULL || chronological_index >= flow->icmp_history_count) {
        return NULL;
    }
    oldest_index = (flow->icmp_history_next + SN_FLOW_ICMP_HISTORY_CAPACITY -
                    flow->icmp_history_count) % SN_FLOW_ICMP_HISTORY_CAPACITY;
    return &flow->icmp_history[(oldest_index + chronological_index) %
                               SN_FLOW_ICMP_HISTORY_CAPACITY];
}

const struct sn_packet_decode_record *sn_flow_decode_history_at(
    const struct sn_flow *flow,
    size_t chronological_index)
{
    size_t oldest_index;
    size_t history_capacity;

    if (flow == NULL || chronological_index >= flow->decode_history_count) {
        return NULL;
    }
    history_capacity = decode_history_capacity(flow);
    oldest_index = (flow->decode_history_next + history_capacity -
                    flow->decode_history_count) % history_capacity;
    return &flow->decode_history[(oldest_index + chronological_index) %
                                 history_capacity];
}
