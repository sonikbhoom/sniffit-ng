#include "sniffit_ng/monitor.h"

#include "protocol_decode_internal.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define NANOSECONDS_PER_SECOND 1000000000ULL
#define NANOSECONDS_PER_MICROSECOND 1000ULL

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

static void increment_saturated(uint64_t *value)
{
    if (*value < UINT64_MAX) {
        ++*value;
    }
}

static void add_saturated(uint64_t *value, uint64_t amount)
{
    if (UINT64_MAX - *value < amount) {
        *value = UINT64_MAX;
    } else {
        *value += amount;
    }
}

static uint64_t counter_delta(uint64_t current, uint64_t previous)
{
    return current >= previous ? current - previous : current;
}

static bool timestamp_to_nanoseconds(const struct timeval *timestamp, uint64_t *value)
{
    uint64_t seconds;
    uint64_t microseconds;

    if (timestamp == NULL || value == NULL || timestamp->tv_sec < 0 ||
        timestamp->tv_usec < 0 || timestamp->tv_usec >= 1000000) {
        return false;
    }
    seconds = (uint64_t)timestamp->tv_sec;
    microseconds = (uint64_t)timestamp->tv_usec;
    if (seconds > (UINT64_MAX - microseconds * NANOSECONDS_PER_MICROSECOND) /
                  NANOSECONDS_PER_SECOND) {
        return false;
    }
    *value = seconds * NANOSECONDS_PER_SECOND +
             microseconds * NANOSECONDS_PER_MICROSECOND;
    return true;
}

static bool enqueue_event(struct sn_monitor *monitor,
                          enum sn_monitor_event_kind kind,
                          const struct sn_flow *flow)
{
    size_t tail;

    if (monitor->event_count == SN_MONITOR_EVENT_CAPACITY) {
        increment_saturated(&monitor->stats.dropped_events);
        return false;
    }
    tail = (monitor->event_head + monitor->event_count) % SN_MONITOR_EVENT_CAPACITY;
    monitor->events[tail].kind = kind;
    monitor->events[tail].flow = *flow;
    ++monitor->event_count;
    return true;
}

void sn_monitor_init(struct sn_monitor *monitor, uint64_t idle_timeout_ns)
{
    if (monitor == NULL) {
        return;
    }
    memset(monitor, 0, sizeof(*monitor));
    sn_flow_table_init(&monitor->flows, idle_timeout_ns);
    sn_ipv6_reassembly_init(&monitor->ipv6_reassembly);
    sn_stp_state_init(&monitor->stp_state);
    sn_lacp_state_init(&monitor->lacp_state);
    sn_rip_state_init(&monitor->rip_state);
    sn_isis_state_init(&monitor->isis_state);
    sn_hsrp_state_init(&monitor->hsrp_state);
    sn_glbp_state_init(&monitor->glbp_state);
}

bool sn_monitor_set_full_decode(struct sn_monitor *monitor, bool enabled)
{
    return sn_monitor_set_hex_views(monitor, enabled, false);
}

static bool apply_hex_views(struct sn_monitor *monitor, bool telnet, bool mdns,
                            bool scan, bool all)
{
    if (telnet || mdns || scan || all) {
        if (monitor->full_decode_records == NULL) {
            monitor->full_decode_records = calloc(
                SN_MONITOR_FULL_DECODE_HISTORY_CAPACITY,
                sizeof(*monitor->full_decode_records));
            if (monitor->full_decode_records == NULL) {
                return false;
            }
        }
        if (monitor->full_decode_enabled != telnet || monitor->mdns_full_decode_enabled != mdns ||
            monitor->scan_full_decode_enabled != scan ||
            monitor->all_full_decode_enabled != all) {
            sn_monitor_clear_full_decode(monitor);
        }
        monitor->full_decode_enabled = telnet;
        monitor->mdns_full_decode_enabled = mdns;
        monitor->scan_full_decode_enabled = scan;
        monitor->all_full_decode_enabled = all;
        return true;
    }
    sn_monitor_clear_full_decode(monitor);
    free(monitor->full_decode_records);
    monitor->full_decode_records = NULL;
    monitor->full_decode_enabled = false;
    monitor->mdns_full_decode_enabled = false;
    monitor->scan_full_decode_enabled = false;
    monitor->all_full_decode_enabled = false;
    return true;
}

bool sn_monitor_set_hex_views(struct sn_monitor *monitor, bool telnet, bool mdns)
{
    if (monitor == NULL) {
        return false;
    }
    return apply_hex_views(monitor, telnet, mdns, monitor->scan_full_decode_enabled,
                           monitor->all_full_decode_enabled);
}

bool sn_monitor_set_scan_hex_view(struct sn_monitor *monitor, bool enabled)
{
    if (monitor == NULL) {
        return false;
    }
    return apply_hex_views(monitor, monitor->full_decode_enabled,
                           monitor->mdns_full_decode_enabled, enabled,
                           monitor->all_full_decode_enabled);
}

bool sn_monitor_set_all_full_decode(struct sn_monitor *monitor, bool enabled)
{
    if (monitor == NULL) {
        return false;
    }
    return apply_hex_views(monitor, monitor->full_decode_enabled,
                           monitor->mdns_full_decode_enabled,
                           monitor->scan_full_decode_enabled, enabled);
}

void sn_monitor_set_scan_decode(struct sn_monitor *monitor, bool enabled)
{
    if (monitor != NULL) {
        sn_flow_table_set_scan_decode(&monitor->flows, enabled);
    }
}

static bool legacy_flow_has_hex_view(const struct sn_monitor *monitor,
                                     const struct sn_flow *flow)
{
    return (monitor->full_decode_enabled && flow->protocol == 6U &&
            (flow->endpoints[0].port == 23U || flow->endpoints[1].port == 23U)) ||
           (monitor->mdns_full_decode_enabled && flow->protocol == 17U && !flow->dns_session &&
            (flow->endpoints[0].port == 5353U || flow->endpoints[1].port == 5353U)) ||
           (monitor->scan_full_decode_enabled && flow->scan_kinds != 0U);
}

bool sn_monitor_flow_has_hex_view(const struct sn_monitor *monitor, const struct sn_flow *flow)
{
    if (monitor == NULL || flow == NULL) {
        return false;
    }
    return monitor->all_full_decode_enabled || legacy_flow_has_hex_view(monitor, flow);
}

void sn_monitor_clear_full_decode(struct sn_monitor *monitor)
{
    if (monitor == NULL) {
        return;
    }
    if (monitor->full_decode_records != NULL) {
        memset(monitor->full_decode_records, 0,
               SN_MONITOR_FULL_DECODE_HISTORY_CAPACITY *
                   sizeof(*monitor->full_decode_records));
    }
    monitor->full_decode_next = 0U;
    monitor->full_decode_count = 0U;
    monitor->full_decode_sequence = 0U;
}

void sn_monitor_clear_ssh_header_view(struct sn_monitor *monitor)
{
    if (monitor == NULL) {
        return;
    }
    memset(monitor->ssh_header_records, 0,
           sizeof(monitor->ssh_header_records));
    memset(monitor->ssh_banner_streams, 0,
           sizeof(monitor->ssh_banner_streams));
    monitor->ssh_header_next = 0U;
    monitor->ssh_header_count = 0U;
    monitor->ssh_header_sequence = 0U;
}

void sn_monitor_destroy(struct sn_monitor *monitor)
{
    if (monitor == NULL) {
        return;
    }
    sn_ipv6_reassembly_clear(&monitor->ipv6_reassembly);
    sn_stp_state_clear(&monitor->stp_state);
    sn_lacp_state_clear(&monitor->lacp_state);
    sn_rip_state_clear(&monitor->rip_state);
    sn_isis_state_clear(&monitor->isis_state);
    sn_hsrp_state_clear(&monitor->hsrp_state);
    sn_glbp_state_clear(&monitor->glbp_state);
    sn_monitor_clear_full_decode(monitor);
    sn_monitor_clear_ssh_header_view(monitor);
    free(monitor->full_decode_records);
    monitor->full_decode_records = NULL;
    monitor->full_decode_enabled = false;
    monitor->mdns_full_decode_enabled = false;
    monitor->scan_full_decode_enabled = false;
    monitor->all_full_decode_enabled = false;
    monitor->ssh_header_view_enabled = false;
}

size_t sn_monitor_full_decode_count(const struct sn_monitor *monitor)
{
    return monitor == NULL ? 0U : monitor->full_decode_count;
}

const struct sn_full_decode_record *sn_monitor_full_decode_at(
    const struct sn_monitor *monitor,
    size_t chronological_index)
{
    size_t oldest;

    if (monitor == NULL || chronological_index >= monitor->full_decode_count ||
        monitor->full_decode_records == NULL) {
        return NULL;
    }
    oldest = (monitor->full_decode_next +
              SN_MONITOR_FULL_DECODE_HISTORY_CAPACITY -
              monitor->full_decode_count) % SN_MONITOR_FULL_DECODE_HISTORY_CAPACITY;
    return &monitor->full_decode_records[
        (oldest + chronological_index) % SN_MONITOR_FULL_DECODE_HISTORY_CAPACITY];
}

size_t sn_monitor_ssh_header_count(const struct sn_monitor *monitor)
{
    return monitor == NULL ? 0U : monitor->ssh_header_count;
}

void sn_monitor_clear_stp_state(struct sn_monitor *monitor)
{
    if (monitor != NULL) {
        sn_stp_state_clear(&monitor->stp_state);
    }
}

const struct sn_rip_state *sn_monitor_rip_state(const struct sn_monitor *monitor)
{ return monitor == NULL ? NULL : &monitor->rip_state; }
const struct sn_isis_state *sn_monitor_isis_state(const struct sn_monitor *monitor)
{ return monitor == NULL ? NULL : &monitor->isis_state; }
const struct sn_hsrp_state *sn_monitor_hsrp_state(const struct sn_monitor *monitor)
{ return monitor == NULL ? NULL : &monitor->hsrp_state; }
const struct sn_glbp_state *sn_monitor_glbp_state(const struct sn_monitor *monitor)
{ return monitor == NULL ? NULL : &monitor->glbp_state; }

const struct sn_lacp_state *sn_monitor_lacp_state(const struct sn_monitor *monitor)
{
    return monitor == NULL ? NULL : &monitor->lacp_state;
}

void sn_monitor_clear_lacp_state(struct sn_monitor *monitor)
{
    if (monitor != NULL) {
        sn_lacp_state_clear(&monitor->lacp_state);
    }
}

const struct sn_stp_state *sn_monitor_stp_state(const struct sn_monitor *monitor)
{
    return monitor == NULL ? NULL : &monitor->stp_state;
}

const struct sn_ssh_header_record *sn_monitor_ssh_header_at(
    const struct sn_monitor *monitor,
    size_t chronological_index)
{
    size_t oldest;

    if (monitor == NULL ||
        chronological_index >= monitor->ssh_header_count) {
        return NULL;
    }
    oldest = (monitor->ssh_header_next +
              SN_MONITOR_SSH_HEADER_HISTORY_CAPACITY -
              monitor->ssh_header_count) % SN_MONITOR_SSH_HEADER_HISTORY_CAPACITY;
    return &monitor->ssh_header_records[
        (oldest + chronological_index) % SN_MONITOR_SSH_HEADER_HISTORY_CAPACITY];
}

static void store_full_decode_record(struct sn_monitor *monitor,
                                     const struct sn_capture_packet *packet,
                                     const struct sn_packet_view *view,
                                     const struct sn_flow *flow)
{
    struct sn_full_decode_record *record;
    size_t stored_length;
    bool all_packet = monitor->all_full_decode_enabled &&
                      packet->captured_length >= packet->wire_length &&
                      view->fragment_offset == 0U && !view->more_fragments;
    bool legacy_packet = legacy_flow_has_hex_view(monitor, flow) &&
                         view->transport_header_present && view->transport_length >= 4U &&
                         !(view->protocol == 17U && view->more_fragments);

    if (monitor->full_decode_records == NULL || (!all_packet && !legacy_packet)) {
        return;
    }

    record = &monitor->full_decode_records[monitor->full_decode_next];
    memset(record, 0, sizeof(*record));
    record->active = true;
    record->protocol = flow->protocol;
    record->endpoints[0] = flow->endpoints[0];
    record->endpoints[1] = flow->endpoints[1];
    if (monitor->full_decode_sequence < UINT64_MAX) {
        ++monitor->full_decode_sequence;
    }
    record->sequence = monitor->full_decode_sequence;
    record->timestamp = packet->timestamp;
    record->link_type = packet->link_type;
    record->captured_length = packet->captured_length;
    record->wire_length = packet->wire_length;
    stored_length = packet->captured_length;
    if (stored_length > SN_MONITOR_FULL_DECODE_PACKET_CAPACITY) {
        stored_length = SN_MONITOR_FULL_DECODE_PACKET_CAPACITY;
    }
    record->stored_length = stored_length;
    if (stored_length > 0U) {
        memcpy(record->bytes, packet->data, stored_length);
    }
    monitor->full_decode_next =
        (monitor->full_decode_next + 1U) % SN_MONITOR_FULL_DECODE_HISTORY_CAPACITY;
    if (monitor->full_decode_count < SN_MONITOR_FULL_DECODE_HISTORY_CAPACITY) {
        ++monitor->full_decode_count;
    }
}

static bool ssh_stream_endpoints_match(const struct sn_ssh_banner_stream *stream,
                                       const struct sn_flow *flow)
{
    return stream != NULL && flow != NULL && stream->active &&
           stream->endpoints[0].port == flow->endpoints[0].port &&
           stream->endpoints[1].port == flow->endpoints[1].port &&
           memcmp(stream->endpoints[0].ipv4, flow->endpoints[0].ipv4, 4U) == 0 &&
           memcmp(stream->endpoints[1].ipv4, flow->endpoints[1].ipv4, 4U) == 0;
}

static void assemble_ssh_banner(struct sn_monitor *monitor,
                                const struct sn_capture_packet *packet,
                                const struct sn_packet_view *view,
                                const struct sn_flow *flow)
{
    uint16_t source_port;
    struct sn_ssh_banner_stream *stream = NULL;

    if (view->transport == NULL || view->transport_length < 4U) {
        return;
    }
    source_port = (uint16_t)(((uint16_t)view->transport[0] << 8) |
                             view->transport[1]);
    if (source_port != 22U || view->payload == NULL || view->payload_length == 0U) {
        return;
    }

    for (size_t index = 0U; index < SN_MONITOR_SSH_BANNER_STREAM_COUNT; ++index) {
        struct sn_ssh_banner_stream *candidate = &monitor->ssh_banner_streams[index];
        if (candidate->active && packet->timestamp.tv_sec >= candidate->timestamp.tv_sec &&
            packet->timestamp.tv_sec - candidate->timestamp.tv_sec > 30) {
            memset(candidate, 0, sizeof(*candidate));
        }
        if (ssh_stream_endpoints_match(candidate, flow)) {
            stream = candidate;
            break;
        }
    }
    if (stream == NULL) {
        for (size_t index = 0U; index < SN_MONITOR_SSH_BANNER_STREAM_COUNT; ++index) {
            if (!monitor->ssh_banner_streams[index].active) {
                stream = &monitor->ssh_banner_streams[index];
                stream->active = true;
                stream->endpoints[0] = flow->endpoints[0];
                stream->endpoints[1] = flow->endpoints[1];
                stream->length = 0U;
                break;
            }
        }
    }
    if (stream == NULL) {
        return;
    }

    stream->timestamp = packet->timestamp;
    for (size_t index = 0U; index < view->payload_length && stream->length <
         SN_MONITOR_SSH_BANNER_STREAM_CAPACITY; ++index) {
        unsigned char character = view->payload[index];
        if (character < 0x20U && character != '\r' && character != '\n') {
            break;
        }
        if (character > 0x7eU) {
            break;
        }
        stream->bytes[stream->length++] = (uint8_t)character;
    }
}

static void store_ssh_header_record(struct sn_monitor *monitor,
                                    const struct sn_capture_packet *packet,
                                    const struct sn_packet_view *view,
                                    const struct sn_flow *flow)
{
    struct sn_ssh_header_record *record;
    size_t ipv4_offset;
    size_t tcp_header_length;
    size_t stored_length;
    uint16_t source_port;
    uint16_t destination_port;

    if (!monitor->ssh_header_view_enabled || view->protocol != 6U ||
        !view->transport_header_present || view->transport == NULL ||
        view->transport_length < 20U || view->ipv4_packet == NULL || flow == NULL) {
        return;
    }
    source_port = (uint16_t)(((uint16_t)view->transport[0] << 8) |
                             view->transport[1]);
    destination_port = (uint16_t)(((uint16_t)view->transport[2] << 8) |
                                  view->transport[3]);
    if (source_port != 22U && destination_port != 22U) {
        return;
    }

    tcp_header_length = (size_t)(view->transport[12] >> 4) * 4U;
    if (tcp_header_length < 20U || tcp_header_length > 60U ||
        tcp_header_length > view->transport_length) {
        return;
    }
    ipv4_offset = (size_t)(view->ipv4_packet - packet->data);
    if (ipv4_offset > 24U || ipv4_offset > packet->captured_length ||
        view->ipv4_header_length > packet->captured_length - ipv4_offset ||
        tcp_header_length > packet->captured_length - ipv4_offset -
                                view->ipv4_header_length) {
        return;
    }
    stored_length = ipv4_offset + view->ipv4_header_length + tcp_header_length;
    if (stored_length > SN_MONITOR_SSH_HEADER_PACKET_CAPACITY) {
        return;
    }

    record = &monitor->ssh_header_records[monitor->ssh_header_next];
    memset(record, 0, sizeof(*record));
    record->active = true;
    record->endpoints[0] = flow->endpoints[0];
    record->endpoints[1] = flow->endpoints[1];
    if (monitor->ssh_header_sequence < UINT64_MAX) {
        ++monitor->ssh_header_sequence;
    }
    record->sequence = monitor->ssh_header_sequence;
    record->timestamp = packet->timestamp;
    record->link_type = packet->link_type;
    record->captured_length = packet->captured_length;
    record->wire_length = packet->wire_length;
    record->stored_length = stored_length;
    record->ipv4_offset = ipv4_offset;
    record->ipv4_header_length = view->ipv4_header_length;
    record->tcp_header_length = tcp_header_length;
    assemble_ssh_banner(monitor, packet, view, flow);
    bool banner_parsed = false;
    for (size_t index = 0U; index < SN_MONITOR_SSH_BANNER_STREAM_COUNT; ++index) {
        struct sn_ssh_banner_stream *stream = &monitor->ssh_banner_streams[index];
        if (ssh_stream_endpoints_match(stream, flow)) {
            banner_parsed = sn_decode_ssh_metadata(stream->bytes, stream->length,
                                                   record->ssh_identification,
                                                   sizeof(record->ssh_identification));
            break;
        }
    }
    if (!banner_parsed) {
        (void)sn_decode_ssh_metadata(view->payload, view->payload_length,
                                     record->ssh_identification,
                                     sizeof(record->ssh_identification));
    }
    memcpy(record->bytes, packet->data, stored_length);

    monitor->ssh_header_next =
        (monitor->ssh_header_next + 1U) % SN_MONITOR_SSH_HEADER_HISTORY_CAPACITY;
    if (monitor->ssh_header_count < SN_MONITOR_SSH_HEADER_HISTORY_CAPACITY) {
        ++monitor->ssh_header_count;
    }
}

void sn_monitor_set_payload_inspection(struct sn_monitor *monitor, bool enabled)
{
    if (monitor != NULL) {
        sn_flow_table_set_payload_inspection(&monitor->flows, enabled);
    }
}

void sn_monitor_set_decode_options(struct sn_monitor *monitor,
                                   bool show_raw_flows,
                                   bool tainted_extensions,
                                   const enum sn_decoder_mode modes[
                                       SN_DECODER_MODULE_COUNT])
{
    if (monitor != NULL) {
        sn_flow_table_set_decode_options(&monitor->flows, show_raw_flows,
                                         tainted_extensions, modes);
        if (modes != NULL && modes[SN_DECODER_SSH] == SN_DECODER_RAW) {
            monitor->ssh_header_view_enabled = true;
        } else {
            sn_monitor_clear_ssh_header_view(monitor);
            monitor->ssh_header_view_enabled = false;
        }
    }
}

void sn_monitor_rate_sampler_init(struct sn_monitor_rate_sampler *sampler)
{
    if (sampler != NULL) {
        *sampler = (struct sn_monitor_rate_sampler){0};
    }
}

bool sn_monitor_rate_sample(
    struct sn_monitor_rate_sampler *sampler,
    const struct sn_monitor_stats *stats,
    uint64_t now_ns,
    struct sn_monitor_rates *rates)
{
    uint64_t elapsed_seconds;

    if (sampler == NULL || stats == NULL || rates == NULL) {
        return false;
    }
    if (!sampler->initialized || now_ns < sampler->sampled_at_ns) {
        sampler->previous = *stats;
        sampler->sampled_at_ns = now_ns;
        sampler->initialized = true;
        *rates = (struct sn_monitor_rates){0};
        return false;
    }
    if (now_ns - sampler->sampled_at_ns < SN_MONITOR_RATE_INTERVAL_NS) {
        return false;
    }

    elapsed_seconds = (now_ns - sampler->sampled_at_ns) / 1000000000ULL;
    if (elapsed_seconds == 0U) {
        return false;
    }
    rates->ipv4_packets_per_second =
        counter_delta(stats->ipv4_packets, sampler->previous.ipv4_packets) / elapsed_seconds;
    rates->tcp_packets_per_second =
        counter_delta(stats->tcp_packets, sampler->previous.tcp_packets) / elapsed_seconds;
    rates->udp_packets_per_second =
        counter_delta(stats->udp_packets, sampler->previous.udp_packets) / elapsed_seconds;
    rates->icmp_packets_per_second =
        counter_delta(stats->icmp_packets, sampler->previous.icmp_packets) / elapsed_seconds;
    rates->igmp_packets_per_second =
        counter_delta(stats->igmp_packets, sampler->previous.igmp_packets) / elapsed_seconds;
    rates->vrrp_packets_per_second =
        counter_delta(stats->vrrp_packets, sampler->previous.vrrp_packets) / elapsed_seconds;
    rates->tcp_bytes_per_second =
        counter_delta(stats->tcp_bytes, sampler->previous.tcp_bytes) / elapsed_seconds;
    rates->udp_bytes_per_second =
        counter_delta(stats->udp_bytes, sampler->previous.udp_bytes) / elapsed_seconds;

    sampler->previous = *stats;
    sampler->sampled_at_ns = now_ns;
    return true;
}

enum sn_monitor_result sn_monitor_process(
    struct sn_monitor *monitor,
    const struct sn_capture_packet *packet)
{
    struct sn_packet_view view;
    struct sn_ipv6_packet_view ipv6_view;
    const struct sn_flow *flow = NULL;
    uint64_t timestamp_ns;
    enum sn_packet_result parse_result;
    enum sn_flow_update_result flow_result;
    enum sn_monitor_event_kind event_kind;

    if (monitor == NULL || packet == NULL || packet->data == NULL) {
        if (monitor != NULL) {
            increment_saturated(&monitor->stats.invalid_packets);
        }
        return SN_MONITOR_INVALID;
    }
    increment_saturated(&monitor->stats.captured_packets);
    if (!timestamp_to_nanoseconds(&packet->timestamp, &timestamp_ns)) {
        increment_saturated(&monitor->stats.invalid_packets);
        return SN_MONITOR_INVALID;
    }

    parse_result = sn_packet_parse_link_ipv4(packet->data, packet->captured_length,
                                              packet->link_type, &view);
    if (parse_result == SN_PACKET_TRUNCATED) {
        increment_saturated(&monitor->stats.truncated_packets);
        return SN_MONITOR_TRUNCATED;
    }
    if (parse_result == SN_PACKET_MALFORMED) {
        increment_saturated(&monitor->stats.malformed_packets);
        return SN_MONITOR_MALFORMED;
    }
    if (view.ipv4_total_length != 0U) {
        increment_saturated(&monitor->stats.ipv4_packets);
        if (!view.ipv4_checksum_valid) {
            increment_saturated(&monitor->stats.bad_ipv4_checksums);
        }
    }
    if (parse_result == SN_PACKET_UNSUPPORTED) {
        parse_result = sn_packet_parse_link_ipv6(packet->data, packet->captured_length,
                                                  packet->link_type, &ipv6_view);
        if (parse_result == SN_PACKET_OK) {
            enum sn_flow_update_result ipv6_flow_result;

            increment_saturated(&monitor->stats.ipv6_packets);
            if (ipv6_view.fragmented) {
                struct sn_ipv6_reassembled_packet completed;
                enum sn_ipv6_reassembly_result reassembly_result =
                    sn_ipv6_reassembly_add(&monitor->ipv6_reassembly,
                                           ipv6_view.source_ipv6,
                                           ipv6_view.destination_ipv6,
                                           ipv6_view.fragment_identification,
                                           ipv6_view.next_header,
                                           ipv6_view.fragment_offset,
                                           ipv6_view.fragment_more,
                                           ipv6_view.transport,
                                           ipv6_view.transport_length,
                                           timestamp_ns,
                                           &completed);
                if (reassembly_result == SN_IPV6_REASSEMBLY_PENDING) {
                    return SN_MONITOR_PROCESSED;
                }
                if (reassembly_result == SN_IPV6_REASSEMBLY_INVALID) {
                    increment_saturated(&monitor->stats.invalid_packets);
                    return SN_MONITOR_INVALID;
                }
                if (reassembly_result != SN_IPV6_REASSEMBLY_COMPLETE) {
                    return SN_MONITOR_PROCESSED;
                }

                memset(&ipv6_view, 0, sizeof(ipv6_view));
                memcpy(ipv6_view.source_ipv6, completed.source, sizeof(ipv6_view.source_ipv6));
                memcpy(ipv6_view.destination_ipv6, completed.destination,
                       sizeof(ipv6_view.destination_ipv6));
                ipv6_view.next_header = completed.terminal_next_header;
                ipv6_view.transport = completed.payload;
                ipv6_view.transport_length = completed.payload_length;
                ipv6_view.payload = completed.payload;
                ipv6_view.payload_length = completed.payload_length;
                ipv6_view.ipv6_packet = completed.payload;
                ipv6_view.ipv6_packet_length = completed.payload_length;

                if (ipv6_view.next_header == 6U && ipv6_view.transport_length >= 20U) {
                    size_t tcp_header_length =
                        (size_t)(ipv6_view.transport[12] >> 4) * 4U;
                    if (tcp_header_length >= 20U &&
                        tcp_header_length <= ipv6_view.transport_length) {
                        ipv6_view.source_port = read_be16(ipv6_view.transport);
                        ipv6_view.destination_port = read_be16(ipv6_view.transport + 2U);
                        ipv6_view.transport_header_present = true;
                        ipv6_view.payload = ipv6_view.transport + tcp_header_length;
                        ipv6_view.payload_length = ipv6_view.transport_length - tcp_header_length;
                        ipv6_view.transport_length = tcp_header_length;
                    }
                } else if (ipv6_view.next_header == 17U && ipv6_view.transport_length >= 8U) {
                    uint16_t udp_length = read_be16(ipv6_view.transport + 4U);
                    if (udp_length >= 8U && udp_length <= ipv6_view.transport_length) {
                        ipv6_view.source_port = read_be16(ipv6_view.transport);
                        ipv6_view.destination_port = read_be16(ipv6_view.transport + 2U);
                        ipv6_view.transport_header_present = true;
                        ipv6_view.transport_length = udp_length;
                        ipv6_view.payload = ipv6_view.transport + 8U;
                        ipv6_view.payload_length = udp_length - 8U;
                    }
                } else if (ipv6_view.next_header == 58U && ipv6_view.transport_length >= 4U) {
                    ipv6_view.icmpv6_type = ipv6_view.transport[0];
                    ipv6_view.icmpv6_code = ipv6_view.transport[1];
                    ipv6_view.transport_header_present = true;
                    if ((ipv6_view.icmpv6_type == 128U || ipv6_view.icmpv6_type == 129U) &&
                        ipv6_view.transport_length >= 8U) {
                        ipv6_view.icmpv6_identifier = read_be16(ipv6_view.transport + 4U);
                        ipv6_view.icmpv6_sequence = read_be16(ipv6_view.transport + 6U);
                        ipv6_view.payload = ipv6_view.transport + 8U;
                        ipv6_view.payload_length = ipv6_view.transport_length - 8U;
                    } else {
                        ipv6_view.payload = ipv6_view.transport + 4U;
                        ipv6_view.payload_length = ipv6_view.transport_length - 4U;
                    }
                }
            }

            if (ipv6_view.next_header == 6U) {
                increment_saturated(&monitor->stats.tcp_packets);
            } else if (ipv6_view.next_header == 17U) {
                increment_saturated(&monitor->stats.udp_packets);
            }
            ipv6_flow_result = sn_flow_table_update_ipv6(&monitor->flows, &ipv6_view,
                                                          timestamp_ns, &flow);
            if (ipv6_flow_result == SN_FLOW_INVALID) {
                increment_saturated(&monitor->stats.invalid_packets);
                return SN_MONITOR_INVALID;
            }
            if (flow != NULL) {
                store_full_decode_record(monitor, packet,
                    &(struct sn_packet_view){.fragment_offset = 0U,
                                             .more_fragments = false},
                    flow);
            }
            if (!enqueue_event(monitor,
                               ipv6_flow_result == SN_FLOW_CREATED ?
                                   SN_MONITOR_FLOW_CREATED : SN_MONITOR_FLOW_UPDATED,
                               flow)) {
                return SN_MONITOR_EVENT_DROPPED;
            }
            return SN_MONITOR_PROCESSED;
        }
        if (parse_result == SN_PACKET_TRUNCATED) {
            increment_saturated(&monitor->stats.truncated_packets);
            return SN_MONITOR_TRUNCATED;
        }
        if (parse_result == SN_PACKET_MALFORMED) {
            increment_saturated(&monitor->stats.malformed_packets);
            return SN_MONITOR_MALFORMED;
        }
        {
            struct sn_ethernet_packet_view non_ip_view;
            enum sn_packet_result non_ip_result = sn_packet_parse_link_non_ip(
                packet->data, packet->captured_length, packet->link_type,
                &non_ip_view);
            if (non_ip_result == SN_PACKET_OK &&
                non_ip_view.protocol == SN_NON_IP_ISIS) {
                (void)sn_isis_state_observe(&monitor->isis_state,
                                            non_ip_view.payload,
                                            non_ip_view.payload_length,
                                            timestamp_ns);
                sn_isis_state_expire(&monitor->isis_state, timestamp_ns);
                return SN_MONITOR_PROCESSED;
            }
            if (non_ip_result == SN_PACKET_OK &&
                non_ip_view.protocol == SN_NON_IP_LACP) {
                (void)sn_lacp_state_observe(&monitor->lacp_state,
                                            non_ip_view.payload,
                                            non_ip_view.payload_length,
                                            timestamp_ns);
                sn_lacp_state_expire(&monitor->lacp_state, timestamp_ns);
                return SN_MONITOR_PROCESSED;
            }
            if (non_ip_result == SN_PACKET_OK && non_ip_view.payload_length >= 3U &&
                (non_ip_view.protocol == SN_NON_IP_STP ||
                 non_ip_view.protocol == SN_NON_IP_RSTP)) {
                (void)sn_stp_state_observe(&monitor->stp_state,
                                           non_ip_view.source_mac,
                                           non_ip_view.payload + 3U,
                                           non_ip_view.payload_length - 3U,
                                           timestamp_ns);
                sn_stp_state_expire(&monitor->stp_state, timestamp_ns);
                return SN_MONITOR_PROCESSED;
            }
        }
        increment_saturated(&monitor->stats.unsupported_packets);
        if (!monitor->flows.show_raw_flows &&
            !monitor->flows.tainted_extensions) {
            return SN_MONITOR_UNSUPPORTED;
        }
    }

    switch (view.protocol) {
    case 6U:
        increment_saturated(&monitor->stats.tcp_packets);
        add_saturated(&monitor->stats.tcp_bytes, view.ipv4_total_length);
        break;
    case 17U:
        increment_saturated(&monitor->stats.udp_packets);
        add_saturated(&monitor->stats.udp_bytes, view.ipv4_total_length);
        if (view.transport != NULL && view.transport_length >= 8U) {
            uint16_t source_port = (uint16_t)(((uint16_t)view.transport[0] << 8) | view.transport[1]);
            uint16_t destination_port = (uint16_t)(((uint16_t)view.transport[2] << 8) | view.transport[3]);
            if (source_port == 520U || destination_port == 520U) {
                (void)sn_rip_state_observe(&monitor->rip_state, view.payload, view.payload_length, timestamp_ns);
                sn_rip_state_expire(&monitor->rip_state, timestamp_ns);
            } else if (source_port == 1985U || destination_port == 1985U) {
                (void)sn_hsrp_state_observe(&monitor->hsrp_state, view.payload, view.payload_length, timestamp_ns);
                sn_hsrp_state_expire(&monitor->hsrp_state, timestamp_ns);
            } else if (source_port == 3222U || destination_port == 3222U) {
                (void)sn_glbp_state_observe(&monitor->glbp_state, view.payload, view.payload_length, timestamp_ns);
                sn_glbp_state_expire(&monitor->glbp_state, timestamp_ns);
            }
        }
        break;
    case 1U:
        increment_saturated(&monitor->stats.icmp_packets);
        break;
    case 2U:
        increment_saturated(&monitor->stats.igmp_packets);
        break;
    case 112U:
        increment_saturated(&monitor->stats.vrrp_packets);
        break;
    case 47U:
    case 89U:
        break;
    default:
        if (parse_result != SN_PACKET_UNSUPPORTED) {
            increment_saturated(&monitor->stats.unsupported_packets);
        }
        if (!monitor->flows.show_raw_flows &&
            !monitor->flows.tainted_extensions) {
            return SN_MONITOR_UNSUPPORTED;
        }
        break;
    }

    flow_result = sn_flow_table_update(&monitor->flows, &view, timestamp_ns, &flow);
    if (flow_result == SN_FLOW_IGNORED) {
        return SN_MONITOR_PROCESSED;
    }
    if (flow_result == SN_FLOW_INVALID || flow == NULL) {
        increment_saturated(&monitor->stats.invalid_packets);
        return SN_MONITOR_INVALID;
    }

    store_full_decode_record(monitor, packet, &view, flow);
    store_ssh_header_record(monitor, packet, &view, flow);

    switch (flow_result) {
    case SN_FLOW_CREATED:
        event_kind = SN_MONITOR_FLOW_CREATED;
        break;
    case SN_FLOW_EVICTED:
        event_kind = SN_MONITOR_FLOW_EVICTED;
        break;
    case SN_FLOW_UPDATED:
        event_kind = SN_MONITOR_FLOW_UPDATED;
        break;
    default:
        increment_saturated(&monitor->stats.invalid_packets);
        return SN_MONITOR_INVALID;
    }

    if (!enqueue_event(monitor, event_kind, flow)) {
        return SN_MONITOR_EVENT_DROPPED;
    }
    return SN_MONITOR_PROCESSED;
}

bool sn_monitor_next_event(struct sn_monitor *monitor, struct sn_monitor_event *event)
{
    if (monitor == NULL || event == NULL || monitor->event_count == 0U) {
        return false;
    }
    *event = monitor->events[monitor->event_head];
    monitor->events[monitor->event_head] = (struct sn_monitor_event){0};
    monitor->event_head = (monitor->event_head + 1U) % SN_MONITOR_EVENT_CAPACITY;
    --monitor->event_count;
    return true;
}
