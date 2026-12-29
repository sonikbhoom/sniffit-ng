#include "sniffit_ng/monitor.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct sn_monitor test_monitors[16];
static size_t test_monitor_index = 0U;

#define ETHERNET_LENGTH 14U
#define IPV4_LENGTH 20U
#define TCP_LENGTH 20U
#define FRAME_LENGTH (ETHERNET_LENGTH + IPV4_LENGTH + TCP_LENGTH)

static void write_be16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)(value & 0xffU);
}

static void write_be32(uint8_t *bytes, uint32_t value)
{
    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)value;
}

static void make_tcp_frame(uint8_t *frame,
                           uint8_t source_last,
                           uint16_t source_port,
                           uint8_t destination_last,
                           uint16_t destination_port)
{
    uint8_t *ip = frame + ETHERNET_LENGTH;
    uint8_t *tcp = ip + IPV4_LENGTH;

    memset(frame, 0, FRAME_LENGTH);
    write_be16(frame + 12U, 0x0800U);
    ip[0] = 0x45U;
    write_be16(ip + 2U, IPV4_LENGTH + TCP_LENGTH);
    ip[8] = 64U;
    ip[9] = 6U;
    ip[12] = 192U;
    ip[14] = 2U;
    ip[15] = source_last;
    ip[16] = 192U;
    ip[18] = 2U;
    ip[19] = destination_last;
    write_be16(tcp, source_port);
    write_be16(tcp + 2U, destination_port);
    tcp[12] = 0x50U;
}

static size_t make_group_protocol_frame(uint8_t *frame, uint8_t protocol)
{
    uint8_t *ip = frame + ETHERNET_LENGTH;
    size_t transport_length = protocol == 2U ? 8U : 12U;
    uint8_t *transport = ip + IPV4_LENGTH;

    memset(frame, 0, FRAME_LENGTH);
    write_be16(frame + 12U, 0x0800U);
    ip[0] = 0x45U;
    write_be16(ip + 2U, (uint16_t)(IPV4_LENGTH + transport_length));
    ip[8] = 64U;
    ip[9] = protocol;
    ip[12] = 192U;
    ip[15] = 1U;
    ip[16] = 224U;
    ip[19] = 1U;
    if (protocol == 2U) {
        transport[0] = 0x16U;
        transport[4] = 239U;
        transport[5] = 1U;
        transport[6] = 2U;
        transport[7] = 3U;
    } else {
        transport[0] = 0x21U;
        transport[1] = 7U;
        transport[2] = 100U;
        transport[3] = 1U;
        transport[5] = 1U;
        transport[8] = 192U;
        transport[10] = 2U;
        transport[11] = 1U;
    }
    return ETHERNET_LENGTH + IPV4_LENGTH + transport_length;
}

static size_t make_unknown_protocol_frame(uint8_t *frame, uint8_t protocol)
{
    uint8_t *ip = frame + ETHERNET_LENGTH;
    uint8_t *payload = ip + IPV4_LENGTH;
    size_t payload_length = 4U;

    memset(frame, 0, FRAME_LENGTH);
    write_be16(frame + 12U, 0x0800U);
    ip[0] = 0x45U;
    write_be16(ip + 2U, IPV4_LENGTH + (uint16_t)payload_length);
    ip[8] = 64U;
    ip[9] = protocol;
    ip[12] = 192U;
    ip[15] = 1U;
    ip[16] = 192U;
    ip[19] = 2U;
    payload[0] = 0xdeU;
    payload[1] = 0xadU;
    payload[2] = 0xbeU;
    payload[3] = 0xefU;
    return ETHERNET_LENGTH + IPV4_LENGTH + payload_length;
}

static size_t make_ipv6_frame(uint8_t *frame, uint8_t next_header)
{
    uint8_t *ip = frame + ETHERNET_LENGTH;
    uint8_t *transport = ip + 40U;

    memset(frame, 0, next_header == 17U ?
           ETHERNET_LENGTH + 40U + 8U : ETHERNET_LENGTH + 40U + 20U);
    write_be16(frame + 12U, 0x86ddU);
    ip[0] = 0x60U;
    ip[6] = next_header;
    ip[7] = 64U;
    ip[8] = 0x20U;
    ip[23] = 1U;
    ip[24] = 0x20U;
    ip[39] = 2U;

    if (next_header == 17U) {
        write_be16(ip + 4U, 8U);
        write_be16(transport, 53000U);
        write_be16(transport + 2U, 53U);
        write_be16(transport + 4U, 8U);
        return ETHERNET_LENGTH + 40U + 8U;
    }

    write_be16(ip + 4U, 20U);
    write_be16(transport, 40000U);
    write_be16(transport + 2U, 80U);
    transport[12] = 0x50U;
    return ETHERNET_LENGTH + 40U + 20U;
}

static struct sn_capture_packet capture_packet(uint8_t *frame, size_t length, long seconds)
{
    struct sn_capture_packet packet = {0};

    packet.data = frame;
    packet.captured_length = length;
    packet.wire_length = length;
    packet.timestamp.tv_sec = seconds;
    packet.timestamp.tv_usec = 0;
    return packet;
}

static void test_ipv6_fragment_reassembly_defers_flow(void)
{
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    struct sn_monitor_event event;
    uint8_t frame[ETHERNET_LENGTH + 40U + 16U] = {0};
    uint8_t *ip = frame + ETHERNET_LENGTH;
    struct sn_capture_packet packet;

    sn_monitor_init(monitor, UINT64_MAX);
    write_be16(frame + 12U, 0x86ddU);
    ip[0] = 0x60U;
    ip[6] = 44U;
    ip[8] = 0x20U;
    ip[23] = 1U;
    ip[24] = 0x20U;
    ip[39] = 2U;

    write_be16(ip + 4U, 16U);
    ip[40] = 17U;
    write_be16(ip + 42U, 0x0008U);
    write_be32(ip + 44U, 1234U);
    write_be16(ip + 48U, 53000U);
    write_be16(ip + 50U, 53U);
    write_be16(ip + 52U, 8U);
    write_be16(ip + 54U, 0U);

    packet = capture_packet(frame, sizeof(frame), 100L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(!sn_monitor_next_event(monitor, &event));

    ip[40] = 17U;
    write_be16(ip + 42U, 0x0000U);
    write_be32(ip + 44U, 1234U);
    write_be16(ip + 48U, 53000U);
    write_be16(ip + 50U, 53U);
    write_be16(ip + 52U, 8U);
    write_be16(ip + 54U, 0U);
    write_be16(ip + 4U, 16U);

    packet = capture_packet(frame, sizeof(frame), 101L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_next_event(monitor, &event));
    assert(event.kind == SN_MONITOR_FLOW_CREATED);
    assert(event.flow.protocol == 17U);
    assert(!sn_monitor_next_event(monitor, &event));

    sn_monitor_destroy(monitor);
}

static void test_capture_to_flow_events(void)
{
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    struct sn_monitor_event event;
    uint8_t frame[FRAME_LENGTH];
    struct sn_capture_packet packet;

    sn_monitor_init(monitor, 10000000000ULL);
    make_tcp_frame(frame, 1U, 12345U, 2U, 443U);
    packet = capture_packet(frame, sizeof(frame), 100L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(monitor->stats.captured_packets == 1U);
    assert(monitor->stats.ipv4_packets == 1U);
    assert(monitor->stats.tcp_packets == 1U);
    assert(sn_monitor_next_event(monitor, &event));
    assert(event.kind == SN_MONITOR_FLOW_CREATED);
    assert(event.flow.packets[0] == 1U);

    make_tcp_frame(frame, 2U, 443U, 1U, 12345U);
    packet = capture_packet(frame, sizeof(frame), 101L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_next_event(monitor, &event));
    assert(event.kind == SN_MONITOR_FLOW_UPDATED);
    assert(event.flow.packets[0] == 1U && event.flow.packets[1] == 1U);
    assert(!sn_monitor_next_event(monitor, &event));
}

static void test_ssh_raw_history_stores_headers_but_not_payload(void)
{
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    struct sn_ssh_header_record const *record;
    enum sn_decoder_mode modes[SN_DECODER_MODULE_COUNT] = {0};
    static const uint8_t banner[] = "SSH-2.0-OpenSSH_9.6\r\n";
    static const char first_fragment[] = "SSH-2.0-Open";
    static const char second_fragment[] = "SSH_9.6\r\n";
    uint8_t frame[FRAME_LENGTH + sizeof(banner)];
    struct sn_capture_packet packet;
    uint8_t *ip;

    make_tcp_frame(frame, 2U, 22U, 1U, 40000U);
    ip = frame + ETHERNET_LENGTH;
    write_be16(ip + 2U,
               (uint16_t)(IPV4_LENGTH + TCP_LENGTH + sizeof(first_fragment) - 1U));
    memcpy(frame + FRAME_LENGTH, first_fragment, sizeof(first_fragment) - 1U);
    packet = capture_packet(frame, FRAME_LENGTH + sizeof(first_fragment) - 1U, 100L);

    modes[SN_DECODER_SSH] = SN_DECODER_RAW;
    sn_monitor_init(monitor, UINT64_MAX);
    sn_monitor_set_decode_options(monitor, false, false, modes);
    assert(monitor->ssh_header_view_enabled);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    write_be16(ip + 2U,
               (uint16_t)(IPV4_LENGTH + TCP_LENGTH + sizeof(second_fragment) - 1U));
    memcpy(frame + FRAME_LENGTH, second_fragment, sizeof(second_fragment) - 1U);
    packet = capture_packet(frame, FRAME_LENGTH + sizeof(second_fragment) - 1U, 101L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);

    record = sn_monitor_ssh_header_at(monitor, 1U);
    assert(record != NULL);
    assert(record->captured_length == FRAME_LENGTH + sizeof(second_fragment) - 1U);
    assert(record->stored_length == FRAME_LENGTH);
    assert(record->stored_length == ETHERNET_LENGTH + IPV4_LENGTH + TCP_LENGTH);
    assert(memcmp(record->bytes, frame, record->stored_length) == 0);
    assert(strstr(record->ssh_identification,
                  "SSH identification=SSH-2.0-OpenSSH_9.6") != NULL);
    sn_monitor_destroy(monitor);
}

static void test_stp_monitor_topology_observation(void)
{
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    uint8_t frame[ETHERNET_LENGTH + 3U + 36U] = {0};
    struct sn_capture_packet packet;
    uint8_t *bpdu = frame + ETHERNET_LENGTH + 3U;

    write_be16(frame + 12U, 0x0026U);
    frame[ETHERNET_LENGTH] = 0x42U;
    frame[ETHERNET_LENGTH + 1U] = 0x42U;
    frame[ETHERNET_LENGTH + 2U] = 0x03U;
    bpdu[0] = 0; bpdu[1] = 0; bpdu[2] = 0; bpdu[3] = 0;
    bpdu[5] = 0x80; bpdu[7] = 0; bpdu[8] = 0x11;
    bpdu[9] = 0x22; bpdu[10] = 0x33; bpdu[11] = 0x44; bpdu[12] = 0x55;
    bpdu[13] = 0; bpdu[14] = 0; bpdu[15] = 0; bpdu[16] = 100;
    bpdu[17] = 0x80; bpdu[23] = 1;
    bpdu[25] = 0x80; bpdu[26] = 1;

    sn_monitor_init(monitor, UINT64_MAX);
    packet = capture_packet(frame, sizeof(frame), 100L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_stp_state(monitor) != NULL);
    assert(sn_monitor_stp_state(monitor)->count == 1U);
    assert(sn_monitor_stp_state(monitor)->elected);
    sn_monitor_destroy(monitor);
}

static void test_all_full_decode_is_bounded_and_opt_in(void)
{
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    uint8_t frame[FRAME_LENGTH + 4U];
    uint8_t dns_frame[ETHERNET_LENGTH + IPV4_LENGTH + 8U + 12U] = {0};
    struct sn_capture_packet packet;
    const struct sn_full_decode_record *record;
    size_t frame_length;

    sn_monitor_init(monitor, UINT64_MAX);
    make_tcp_frame(frame, 1U, 40000U, 2U, 80U);
    write_be16(frame + ETHERNET_LENGTH + 2U, IPV4_LENGTH + TCP_LENGTH + 4U);
    memcpy(frame + FRAME_LENGTH, "test", 4U);
    packet = capture_packet(frame, sizeof(frame), 100L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_full_decode_count(monitor) == 0U);

    assert(sn_monitor_set_all_full_decode(monitor, true));
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_full_decode_count(monitor) == 1U);
    record = sn_monitor_full_decode_at(monitor, 0U);
    assert(record != NULL && record->stored_length == sizeof(frame));
    assert(memcmp(record->bytes + FRAME_LENGTH, "test", 4U) == 0);

    packet.wire_length = sizeof(frame) + 4U;
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_full_decode_count(monitor) == 1U);
    packet.wire_length = sizeof(frame);

    packet.captured_length = sizeof(frame) - 1U;
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_TRUNCATED);
    assert(sn_monitor_full_decode_count(monitor) == 1U);
    packet.captured_length = sizeof(frame);
    frame[ETHERNET_LENGTH + IPV4_LENGTH + 12U] = 0x40U;
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_MALFORMED);
    assert(sn_monitor_full_decode_count(monitor) == 1U);

    frame[ETHERNET_LENGTH + IPV4_LENGTH + 12U] = 0x50U;
    write_be16(frame + ETHERNET_LENGTH + 6U, 0x2000U);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_full_decode_count(monitor) == 1U);

    frame_length = make_group_protocol_frame(frame, 2U);
    packet = capture_packet(frame, frame_length, 101L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_full_decode_count(monitor) == 2U);
    assert(sn_monitor_full_decode_at(monitor, 1U)->protocol == 2U);

    write_be16(dns_frame + 12U, 0x0800U);
    dns_frame[ETHERNET_LENGTH] = 0x45U;
    write_be16(dns_frame + ETHERNET_LENGTH + 2U, IPV4_LENGTH + 8U + 12U);
    dns_frame[ETHERNET_LENGTH + 8U] = 64U;
    dns_frame[ETHERNET_LENGTH + 9U] = 17U;
    dns_frame[ETHERNET_LENGTH + 12U] = 192U;
    dns_frame[ETHERNET_LENGTH + 15U] = 1U;
    dns_frame[ETHERNET_LENGTH + 16U] = 192U;
    dns_frame[ETHERNET_LENGTH + 19U] = 2U;
    write_be16(dns_frame + ETHERNET_LENGTH + IPV4_LENGTH, 53001U);
    write_be16(dns_frame + ETHERNET_LENGTH + IPV4_LENGTH + 2U, 53U);
    write_be16(dns_frame + ETHERNET_LENGTH + IPV4_LENGTH + 4U, 20U);
    packet = capture_packet(dns_frame, sizeof(dns_frame), 102L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    write_be16(dns_frame + ETHERNET_LENGTH + IPV4_LENGTH, 53002U);
    packet.timestamp.tv_sec = 103L;
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_full_decode_count(monitor) == 4U);
    assert(sn_flow_table_count(&monitor->flows) == 3U);
    assert(sn_monitor_full_decode_at(monitor, 2U)->endpoints[0].port == 0U);
    assert(sn_monitor_full_decode_at(monitor, 3U)->endpoints[0].port == 0U);
    assert(sn_monitor_full_decode_at(monitor, 2U)->endpoints[1].port == 53U);
    assert(sn_monitor_full_decode_at(monitor, 3U)->endpoints[1].port == 53U);

    for (size_t index = 0U; index < 10U; ++index) {
        packet.timestamp.tv_sec = (long)index + 104L;
        assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    }
    assert(sn_monitor_full_decode_count(monitor) == SN_MONITOR_FULL_DECODE_HISTORY_CAPACITY);
    assert(sn_monitor_full_decode_at(monitor, 0U)->sequence == 7U);
    assert(sn_monitor_full_decode_at(monitor,
           SN_MONITOR_FULL_DECODE_HISTORY_CAPACITY - 1U)->sequence == 14U);

    assert(sn_monitor_set_hex_views(monitor, true, false));
    assert(monitor->all_full_decode_enabled && monitor->full_decode_enabled);
    assert(sn_monitor_full_decode_count(monitor) == 0U);
    assert(sn_monitor_set_all_full_decode(monitor, false));
    assert(!monitor->all_full_decode_enabled && monitor->full_decode_enabled);
    assert(monitor->full_decode_records != NULL);
    assert(sn_monitor_set_hex_views(monitor, false, false));

    assert(sn_monitor_full_decode_count(monitor) == 0U);
    assert(monitor->full_decode_records == NULL);
    sn_monitor_destroy(monitor);
}

static void test_all_full_decode_caps_large_frames(void)
{
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    size_t frame_length = ETHERNET_LENGTH + UINT16_MAX;
    uint8_t *frame = calloc(frame_length, 1U);
    struct sn_capture_packet packet;
    const struct sn_full_decode_record *record;

    assert(frame != NULL);
    make_tcp_frame(frame, 1U, 40000U, 2U, 80U);
    write_be16(frame + ETHERNET_LENGTH + 2U, UINT16_MAX);
    frame[SN_MONITOR_FULL_DECODE_PACKET_CAPACITY - 1U] = 'Z';
    packet = capture_packet(frame, frame_length, 100L);
    sn_monitor_init(monitor, UINT64_MAX);
    assert(sn_monitor_set_all_full_decode(monitor, true));
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    record = sn_monitor_full_decode_at(monitor, 0U);
    assert(record != NULL && record->captured_length == frame_length);
    assert(record->stored_length == SN_MONITOR_FULL_DECODE_PACKET_CAPACITY);
    assert(record->bytes[SN_MONITOR_FULL_DECODE_PACKET_CAPACITY - 1U] == 'Z');
    sn_monitor_destroy(monitor);
    free(frame);
}

static void test_reject_bad_frames_without_flow_events(void)
{
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    struct sn_monitor_event event;
    uint8_t frame[FRAME_LENGTH];
    struct sn_capture_packet packet;

    sn_monitor_init(monitor, 10000000000ULL);
    make_tcp_frame(frame, 1U, 12345U, 2U, 443U);
    packet = capture_packet(frame, ETHERNET_LENGTH - 1U, 100L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_TRUNCATED);
    assert(monitor->stats.truncated_packets == 1U);
    assert(sn_flow_table_count(&monitor->flows) == 0U);
    assert(!sn_monitor_next_event(monitor, &event));

    packet = capture_packet(frame, sizeof(frame), -1L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_INVALID);
    assert(monitor->stats.invalid_packets == 1U);
}

static void test_igmp_and_vrrp_capture_to_decoded_flows(void)
{
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    struct sn_monitor_event event;
    uint8_t frame[FRAME_LENGTH];
    struct sn_capture_packet packet;

    sn_monitor_init(monitor, UINT64_MAX);
    size_t frame_length = make_group_protocol_frame(frame, 2U);
    packet = capture_packet(frame, frame_length, 100L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(monitor->stats.igmp_packets == 1U);
    assert(sn_monitor_next_event(monitor, &event));
    assert(event.flow.protocol == 2U);
    assert(strstr(event.flow.decode_history[0].text, "IGMP v2 report") != NULL);

    frame_length = make_group_protocol_frame(frame, 112U);
    packet = capture_packet(frame, frame_length, 101L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(monitor->stats.vrrp_packets == 1U);
    assert(sn_monitor_next_event(monitor, &event));
    assert(event.flow.protocol == 112U);
    assert(strstr(event.flow.decode_history[0].text, "VRRPv2 advert") != NULL);
}

static void test_unknown_protocol_raw_flow_is_opt_in_and_metadata_only(void)
{
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    struct sn_monitor_event event;
    uint8_t frame[FRAME_LENGTH];
    struct sn_capture_packet packet;
    size_t frame_length = make_unknown_protocol_frame(frame, 253U);

    sn_monitor_init(monitor, UINT64_MAX);
    packet = capture_packet(frame, frame_length, 100L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_UNSUPPORTED);
    assert(sn_flow_table_count(&monitor->flows) == 0U);

    sn_monitor_set_decode_options(monitor, true, false, NULL);
    packet = capture_packet(frame, frame_length, 101L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_next_event(monitor, &event));
    assert(event.flow.protocol == 253U);
    assert(event.flow.decode_history_count == 1U);
    assert(strstr(event.flow.decode_history[0].text, "IPv4 protocol=253") != NULL);
    assert(strstr(event.flow.decode_history[0].text, "deadbeef") == NULL);

    sn_monitor_init(monitor, UINT64_MAX);
    sn_monitor_set_decode_options(monitor, false, true, NULL);
    packet = capture_packet(frame, frame_length, 102L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_next_event(monitor, &event));
    assert(event.flow.decode_history_count == 1U);
    assert(strstr(event.flow.decode_history[0].text, "IPv4 protocol=253") != NULL);
}

static void test_ipv6_capture_groups_family_aware_flows(void)
{
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    struct sn_monitor_event event;
    uint8_t frame[62U];
    struct sn_capture_packet packet;

    sn_monitor_init(monitor, UINT64_MAX);
    assert(sn_monitor_set_all_full_decode(monitor, true));
    make_ipv6_frame(frame, 17U);
    packet = capture_packet(frame, ETHERNET_LENGTH + 40U + 8U, 100L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(monitor->stats.ipv6_packets == 1U);
    assert(monitor->stats.captured_packets == 1U);
    assert(sn_monitor_next_event(monitor, &event));
    assert(event.kind == SN_MONITOR_FLOW_CREATED);
    assert(event.flow.endpoints[0].address_family == SN_ADDRESS_FAMILY_IPV6);
    assert(event.flow.endpoints[1].address_family == SN_ADDRESS_FAMILY_IPV6);
    assert(sn_monitor_full_decode_count(monitor) == 1U);

    frame[ETHERNET_LENGTH + 8U] ^= 0x01U;
    frame[ETHERNET_LENGTH + 24U] ^= 0x01U;
    packet = capture_packet(frame, ETHERNET_LENGTH + 40U + 8U, 101L);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(sn_monitor_next_event(monitor, &event));
    assert(event.kind == SN_MONITOR_FLOW_CREATED);

    sn_monitor_destroy(monitor);
}

static void test_sll_ntp_reply_reaches_flow_decoder(void)
{
    uint8_t frame[16U + IPV4_LENGTH + 8U + 48U] = {0};
    uint8_t *ip = frame + 16U;
    uint8_t *udp = ip + IPV4_LENGTH;
    uint8_t *ntp = udp + 8U;
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    struct sn_monitor_event event;
    struct sn_capture_packet packet;

    write_be16(frame + 14U, 0x0800U);
    ip[0] = 0x45U;
    write_be16(ip + 2U, IPV4_LENGTH + 8U + 48U);
    ip[8] = 48U;
    ip[9] = 17U;
    ip[12] = 132U;
    ip[13] = 246U;
    ip[14] = 11U;
    ip[15] = 237U;
    ip[16] = 174U;
    ip[17] = 88U;
    ip[18] = 220U;
    ip[19] = 62U;
    write_be16(udp, 123U);
    write_be16(udp + 2U, 44136U);
    write_be16(udp + 4U, 56U);
    ntp[0] = 0x24U;
    ntp[1] = 2U;
    ntp[2] = 0U;
    ntp[3] = 231U;
    ntp[12] = 0x84U;
    ntp[13] = 0xf6U;
    ntp[14] = 0x0bU;
    ntp[15] = 0xe7U;

    packet = capture_packet(frame, sizeof(frame), 100L);
    packet.link_type = SN_PACKET_LINK_LINUX_SLL;
    sn_monitor_init(monitor, UINT64_MAX);
    assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
    assert(monitor->stats.udp_packets == 1U);
    assert(sn_monitor_next_event(monitor, &event));
    assert(event.flow.protocol == 17U);
    assert(event.flow.decode_history_count == 1U);
    assert(strstr(event.flow.decode_history[0].text,
                  "NTP SERVER RESPONSE v4") != NULL);
    assert(strstr(event.flow.decode_history[0].text,
                  "Status: leap=no-warning stratum=2 (secondary)") != NULL);
    assert(strstr(event.flow.decode_history[0].text,
                  "precision=-25 refid=84f60be7") != NULL);
}

static void test_bounded_event_queue_drops_newest(void)
{
    struct sn_monitor *monitor = &test_monitors[test_monitor_index++];
    uint8_t frame[FRAME_LENGTH];
    struct sn_capture_packet packet;

    sn_monitor_init(monitor, UINT64_MAX);
    for (size_t index = 0U; index < SN_MONITOR_EVENT_CAPACITY + 1U; ++index) {
        make_tcp_frame(frame, (uint8_t)(index & 0xffU),
                       (uint16_t)(1000U + index), 250U, 443U);
        frame[ETHERNET_LENGTH + 13U] = (uint8_t)(index >> 8);
        packet = capture_packet(frame, sizeof(frame), (long)index + 1L);
        if (index < SN_MONITOR_EVENT_CAPACITY) {
            assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_PROCESSED);
        } else {
            assert(sn_monitor_process(monitor, &packet) == SN_MONITOR_EVENT_DROPPED);
        }
    }
    assert(monitor->event_count == SN_MONITOR_EVENT_CAPACITY);
    assert(monitor->stats.dropped_events == 1U);
}

static void test_three_second_rate_sampling_and_reset(void)
{
    struct sn_monitor_rate_sampler sampler;
    struct sn_monitor_stats stats = {0};
    struct sn_monitor_rates rates = {0};

    sn_monitor_rate_sampler_init(&sampler);
    stats.ipv4_packets = 10U;
    stats.tcp_packets = 3U;
    stats.udp_packets = 4U;
    stats.icmp_packets = 2U;
    stats.igmp_packets = 1U;
    stats.vrrp_packets = 2U;
    stats.tcp_bytes = 300U;
    stats.udp_bytes = 400U;
    assert(!sn_monitor_rate_sample(&sampler, &stats, 1000000000ULL, &rates));

    stats.ipv4_packets = 40U;
    stats.tcp_packets = 9U;
    stats.udp_packets = 10U;
    stats.icmp_packets = 8U;
    stats.igmp_packets = 7U;
    stats.vrrp_packets = 8U;
    stats.tcp_bytes = 1500U;
    stats.udp_bytes = 2800U;
    assert(!sn_monitor_rate_sample(&sampler, &stats, 3999999999ULL, &rates));
    assert(sn_monitor_rate_sample(&sampler, &stats, 4000000000ULL, &rates));
    assert(rates.ipv4_packets_per_second == 10U);
    assert(rates.tcp_packets_per_second == 2U);
    assert(rates.udp_packets_per_second == 2U);
    assert(rates.icmp_packets_per_second == 2U);
    assert(rates.igmp_packets_per_second == 2U);
    assert(rates.vrrp_packets_per_second == 2U);
    assert(rates.tcp_bytes_per_second == 400U);
    assert(rates.udp_bytes_per_second == 800U);

    stats.ipv4_packets = 9U;
    stats.tcp_packets = 2U;
    stats.udp_packets = 1U;
    stats.icmp_packets = 1U;
    stats.igmp_packets = 0U;
    stats.vrrp_packets = 1U;
    stats.tcp_bytes = 600U;
    stats.udp_bytes = 200U;
    assert(sn_monitor_rate_sample(&sampler, &stats, 7000000000ULL, &rates));
    assert(rates.ipv4_packets_per_second == 3U);
    assert(rates.tcp_packets_per_second == 0U);
    assert(rates.udp_packets_per_second == 0U);
    assert(rates.icmp_packets_per_second == 0U);
    assert(rates.igmp_packets_per_second == 0U);
    assert(rates.vrrp_packets_per_second == 0U);
    assert(rates.tcp_bytes_per_second == 200U);
}

int main(void)
{
    test_capture_to_flow_events();
    test_ssh_raw_history_stores_headers_but_not_payload();
    test_stp_monitor_topology_observation();
    test_all_full_decode_is_bounded_and_opt_in();
    test_all_full_decode_caps_large_frames();
    test_reject_bad_frames_without_flow_events();
    test_igmp_and_vrrp_capture_to_decoded_flows();
    test_unknown_protocol_raw_flow_is_opt_in_and_metadata_only();
    test_ipv6_capture_groups_family_aware_flows();
    test_ipv6_fragment_reassembly_defers_flow();
    test_ipv6_fragment_reassembly_defers_flow();
    test_sll_ntp_reply_reaches_flow_decoder();
    test_bounded_event_queue_drops_newest();
    test_three_second_rate_sampling_and_reset();
    puts("monitor tests passed");
    return 0;
}
