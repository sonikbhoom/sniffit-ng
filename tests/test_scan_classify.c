#include "sniffit_ng/capture.h"
#include "sniffit_ng/monitor.h"
#include "sniffit_ng/scan_classify.h"
#include "test_scan_frames.h"
#include "test_temp.h"

#include <assert.h>
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const struct scan_ip_spec remote = {
    .source = {198U, 51U, 100U, 7U},
    .destination = {192U, 0U, 2U, 10U},
    .ttl = 52U,
    .ip_id = 0x1a2bU,
    .dont_fragment = true,
};

static bool classify_frame(const uint8_t *frame, size_t length,
                           struct sn_scan_observation *observation)
{
    struct sn_packet_view view;

    assert(sn_packet_parse_ethernet_ipv4(frame, length, &view) == SN_PACKET_OK);
    return sn_scan_classify(&view, observation);
}

static bool classify_tcp_flags(uint8_t flags, struct sn_scan_observation *observation)
{
    uint8_t frame[SCAN_FRAME_CAPACITY];
    uint8_t tcp[64];
    size_t tcp_length = scan_build_tcp(tcp, 40000U, 22U, flags, 1024U, NULL, 0U, 0U);

    return classify_frame(frame, scan_build_frame(frame, &remote, 6U, tcp, tcp_length),
                          observation);
}

static void test_tcp_kinds(void)
{
    struct sn_scan_observation observation;
    uint8_t frame[SCAN_FRAME_CAPACITY];
    uint8_t tcp[64];
    size_t tcp_length;
    char detail[256];

    tcp_length = scan_build_tcp(tcp, 40000U, 22U, 0x02U, 64240U, scan_linux_syn_options,
                                sizeof(scan_linux_syn_options), 0U);
    assert(classify_frame(frame, scan_build_frame(frame, &remote, 6U, tcp, tcp_length),
                          &observation));
    assert(observation.kind == SN_SCAN_TCP_SYN);
    assert(observation.initial_ttl == 64U && observation.hop_distance == 12U);
    assert(observation.ip_id == 0x1a2bU && observation.dont_fragment);
    assert(observation.source_port == 40000U && observation.destination_port == 22U);
    assert(observation.tcp_sequence == 0x12345678U);
    assert(strcmp(observation.tcp_options, "M1460,S,T,N,W7") == 0);
    assert(strcmp(observation.fingerprint, "tcp:t64:df1:w64240:o=M1460,S,T,N,W7") == 0);
    assert(strcmp(observation.fingerprint_class, "tcp") == 0);
    assert(sn_scan_format_detail(&observation, detail, sizeof(detail)));
    assert(strncmp(detail, "SCAN syn | ttl=52 init~64 hops~12", 33U) == 0);
    assert(strstr(detail, "[SYN]") != NULL);
    assert(strstr(detail, "FP tcp:t64:df1:w64240:o=M1460,S,T,N,W7") != NULL);

    assert(!sn_scan_format_detail(&observation, detail, 40U));
    assert(strlen(detail) < 40U);

    assert(classify_tcp_flags(0x01U, &observation) && observation.kind == SN_SCAN_TCP_FIN);
    assert(strcmp(observation.fingerprint, "tcp:t64:df1:w1024:o=") == 0);
    assert(classify_tcp_flags(0x00U, &observation) && observation.kind == SN_SCAN_TCP_NULL);
    assert(classify_tcp_flags(0x29U, &observation) && observation.kind == SN_SCAN_TCP_XMAS);
    assert(classify_tcp_flags(0x03U, &observation) &&
           observation.kind == SN_SCAN_TCP_ODD_FLAGS);
    assert(classify_tcp_flags(0x06U, &observation) &&
           observation.kind == SN_SCAN_TCP_ODD_FLAGS);
    assert(classify_tcp_flags(0xc2U, &observation) && observation.kind == SN_SCAN_TCP_SYN);
    assert(!classify_tcp_flags(0x12U, &observation));
    assert(observation.kind == SN_SCAN_NONE);
    assert(!classify_tcp_flags(0x10U, &observation));
    assert(!classify_tcp_flags(0x11U, &observation));
    assert(!classify_tcp_flags(0x04U, &observation));
}

static void test_tcp_options_are_bounded(void)
{
    static const uint8_t zero_length[4] = {0x02U, 0x00U, 0x05U, 0xb4U};
    static const uint8_t overrun[4] = {0x01U, 0x01U, 0x08U, 0x0aU};
    static const uint8_t wrong_mss_length[8] = {0x02U, 0x06U, 0x05U, 0xb4U, 0, 0, 0x01U, 0x00U};
    static const uint8_t end_of_list[4] = {0x02U, 0x04U, 0x05U, 0xb4U};
    static const uint8_t many_nops[40] = {
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    };
    const struct {
        const uint8_t *options;
        size_t length;
        bool malformed;
    } cases[] = {
        {zero_length, sizeof(zero_length), true},
        {overrun, sizeof(overrun), true},
        {wrong_mss_length, sizeof(wrong_mss_length), true},
        {end_of_list, sizeof(end_of_list), false},
        {many_nops, sizeof(many_nops), false},
    };
    struct sn_scan_observation observation;
    uint8_t frame[SCAN_FRAME_CAPACITY];
    uint8_t tcp[64];

    for (size_t index = 0U; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        size_t tcp_length = scan_build_tcp(tcp, 40000U, 80U, 0x02U, 1024U,
                                           cases[index].options, cases[index].length, 0U);

        assert(classify_frame(frame, scan_build_frame(frame, &remote, 6U, tcp, tcp_length),
                              &observation));
        assert(observation.tcp_options_malformed == cases[index].malformed);
        assert(strlen(observation.tcp_options) < sizeof(observation.tcp_options));
        if (cases[index].malformed) {
            assert(strstr(observation.fingerprint, ":bad") != NULL);
        }
        assert(observation.tcp_options_truncated == (cases[index].options == many_nops));
    }
    {
        uint8_t eol_tail[8] = {0x02U, 0x04U, 0x05U, 0xb4U, 0x00U, 0x00U, 0x00U, 0x00U};
        size_t tcp_length = scan_build_tcp(tcp, 1U, 2U, 0x02U, 1U, eol_tail, sizeof(eol_tail), 0U);

        assert(classify_frame(frame, scan_build_frame(frame, &remote, 6U, tcp, tcp_length),
                              &observation));
        assert(strcmp(observation.tcp_options, "M1460,E") == 0);
    }
}

static void test_icmp_and_udp_kinds(void)
{
    struct sn_scan_observation observation;
    struct scan_ip_spec router = remote;
    uint8_t frame[SCAN_FRAME_CAPACITY];
    uint8_t transport[128];
    size_t length;

    router.ttl = 64U;
    router.dont_fragment = false;
    length = scan_build_icmp_echo(transport, 8U, 0x1234U, 1U, 56U);
    assert(classify_frame(frame, scan_build_frame(frame, &router, 1U, transport, length),
                          &observation));
    assert(observation.kind == SN_SCAN_ICMP_ECHO_REQUEST);
    assert(observation.icmp_identifier == 0x1234U && observation.icmp_sequence == 1U);
    assert(strcmp(observation.fingerprint, "icmp8:t64:df0:p56") == 0);

    length = scan_build_icmp_echo(transport, 0U, 7U, 9U, 32U);
    assert(classify_frame(frame, scan_build_frame(frame, &router, 1U, transport, length),
                          &observation));
    assert(observation.kind == SN_SCAN_ICMP_ECHO_REPLY);

    length = scan_build_icmp_echo(transport, 13U, 7U, 9U, 12U);
    assert(classify_frame(frame, scan_build_frame(frame, &router, 1U, transport, length),
                          &observation));
    assert(observation.kind == SN_SCAN_ICMP_TIMESTAMP);

    length = scan_build_icmp_echo(transport, 5U, 0U, 0U, 28U);
    assert(!classify_frame(frame, scan_build_frame(frame, &router, 1U, transport, length),
                           &observation));

    {
        struct scan_ip_spec inner = {
            .source = {192U, 0U, 2U, 10U},
            .destination = {203U, 0U, 113U, 9U},
            .ttl = 1U,
        };
        uint8_t inner_frame[SCAN_FRAME_CAPACITY];
        uint8_t udp[16];
        size_t udp_length = scan_build_udp(udp, 45000U, 33434U, 0U);
        size_t inner_length = scan_build_frame(inner_frame, &inner, 17U, udp, udp_length) -
                              SCAN_ETHERNET_LENGTH;

        router.ttl = 250U;
        memset(transport, 0, 8U);
        transport[0] = 11U;
        memcpy(transport + 8U, inner_frame + SCAN_ETHERNET_LENGTH, inner_length);
        assert(classify_frame(frame, scan_build_frame(frame, &router, 1U, transport,
                                                      8U + inner_length), &observation));
        assert(observation.kind == SN_SCAN_ICMP_TIME_EXCEEDED);
        assert(observation.quoted.present && observation.quoted.ports_present);
        assert(observation.quoted.protocol == 17U && observation.quoted.ttl == 1U);
        assert(observation.quoted.destination_port == 33434U);
        assert(memcmp(observation.quoted.destination_ipv4, inner.destination, 4U) == 0);
        assert(strcmp(observation.fingerprint, "icmp11:t255:df0:q28") == 0);

        transport[0] = 3U;
        transport[1] = 3U;
        assert(classify_frame(frame, scan_build_frame(frame, &router, 1U, transport, 18U),
                              &observation));
        assert(observation.kind == SN_SCAN_ICMP_UNREACHABLE);
        assert(!observation.quoted.present);
        memcpy(transport + 8U, inner_frame + SCAN_ETHERNET_LENGTH, inner_length);
        transport[8] = 0x4fU;
        assert(classify_frame(frame, scan_build_frame(frame, &router, 1U, transport,
                                                      8U + inner_length), &observation));
        assert(!observation.quoted.present);
    }

    length = scan_build_udp(transport, 45000U, 33435U, 32U);
    assert(classify_frame(frame, scan_build_frame(frame, &remote, 17U, transport, length),
                          &observation));
    assert(observation.kind == SN_SCAN_UDP_TRACEROUTE);
    assert(strcmp(observation.fingerprint, "udp:t64:df1:p32") == 0);
    length = scan_build_udp(transport, 45000U, 53U, 32U);
    assert(!classify_frame(frame, scan_build_frame(frame, &remote, 17U, transport, length),
                           &observation));
}

static void test_fragments_and_helpers(void)
{
    struct sn_scan_observation observation;
    struct scan_ip_spec fragment = remote;
    uint8_t frame[SCAN_FRAME_CAPACITY];
    uint8_t tcp[64];
    size_t tcp_length = scan_build_tcp(tcp, 1U, 2U, 0x02U, 1U, NULL, 0U, 0U);
    char kinds[64];

    fragment.fragment_offset = 3U;
    assert(!classify_frame(frame, scan_build_frame(frame, &fragment, 6U, tcp, tcp_length),
                           &observation));
    assert(!sn_scan_classify(NULL, &observation));
    assert(sn_scan_kind_bit(SN_SCAN_NONE) == 0U);
    assert(sn_scan_kind_bit(SN_SCAN_KIND_COUNT) == 0U);
    assert(sn_scan_format_kinds(sn_scan_kind_bit(SN_SCAN_TCP_SYN) |
                                sn_scan_kind_bit(SN_SCAN_TCP_XMAS), kinds, sizeof(kinds)));
    assert(strcmp(kinds, "syn+xmas") == 0);
    assert(!sn_scan_format_kinds(UINT32_MAX, kinds, 8U));
    assert(strcmp(sn_scan_kind_name((enum sn_scan_kind)99), "invalid") == 0);
}

static void dump(pcap_dumper_t *dumper, const uint8_t *frame, size_t captured, size_t wire,
                 long seconds)
{
    struct pcap_pkthdr header = {0};

    header.ts.tv_sec = seconds;
    header.caplen = (bpf_u_int32)captured;
    header.len = (bpf_u_int32)wire;
    pcap_dump((u_char *)dumper, &header, frame);
}

static const struct sn_flow *find_flow(const struct sn_monitor *monitor, uint8_t protocol,
                                       uint16_t port)
{
    for (size_t index = 0U; index < SN_FLOW_TABLE_CAPACITY; ++index) {
        const struct sn_flow *flow = &monitor->flows.entries[index];

        if (flow->active && flow->protocol == protocol &&
            (flow->endpoints[0].port == port || flow->endpoints[1].port == port)) {
            return flow;
        }
    }
    return NULL;
}

static void test_offline_pcap_pipeline(void)
{
    char path[4096];
    char error[256] = {0};
    uint8_t frame[SCAN_FRAME_CAPACITY];
    uint8_t transport[128];
    size_t length;
    pcap_t *dead;
    pcap_dumper_t *dumper;
    struct sn_capture *capture;
    struct sn_capture_packet packet;
    enum sn_capture_result result;
    struct sn_monitor monitor;
    const struct sn_flow *flow;
    const struct sn_packet_decode_record *decoded;
    size_t packets = 0U;
    int descriptor;

    assert(sn_test_temp_template(path, sizeof(path), "sniffit-ng-scan"));
    descriptor = mkstemp(path);
    assert(descriptor >= 0 && close(descriptor) == 0);
    dead = pcap_open_dead(DLT_EN10MB, SCAN_FRAME_CAPACITY);
    assert(dead != NULL);
    dumper = pcap_dump_open(dead, path);
    assert(dumper != NULL);

    length = scan_build_frame(frame, &remote, 6U, transport,
                              scan_build_tcp(transport, 40000U, 22U, 0x02U, 1024U,
                                             scan_mss_only_options,
                                             sizeof(scan_mss_only_options), 0U));
    dump(dumper, frame, length, length, 1L);
    length = scan_build_frame(frame, &remote, 6U, transport,
                              scan_build_tcp(transport, 40000U, 23U, 0x29U, 1024U, NULL, 0U, 0U));
    dump(dumper, frame, length, length, 2L);
    length = scan_build_frame(frame, &remote, 1U, transport,
                              scan_build_icmp_echo(transport, 8U, 1U, 1U, 56U));
    dump(dumper, frame, length, length, 3L);
    length = scan_build_frame(frame, &remote, 6U, transport,
                              scan_build_tcp(transport, 40001U, 443U, 0x02U, 1024U, NULL, 0U, 0U));
    dump(dumper, frame, length, length, 4L);
    length = scan_build_frame(frame, &remote, 6U, transport,
                              scan_build_tcp(transport, 40001U, 443U, 0x18U, 1024U, NULL, 0U, 12U));
    dump(dumper, frame, length, length, 5L);
    dump(dumper, frame, length - 4U, length, 6L);
    frame[SCAN_ETHERNET_LENGTH] = 0x44U;
    dump(dumper, frame, length, length, 7L);
    pcap_dump_close(dumper);
    pcap_close(dead);

    capture = sn_capture_open_offline(path, error, sizeof(error));
    assert(capture != NULL);
    sn_monitor_init(&monitor, SN_FLOW_DEFAULT_IDLE_TIMEOUT_NS);
    sn_monitor_set_scan_decode(&monitor, true);
    assert(sn_monitor_set_scan_hex_view(&monitor, true));
    while ((result = sn_capture_next(capture, &packet, error, sizeof(error))) ==
           SN_CAPTURE_PACKET) {
        struct sn_monitor_event event;

        (void)sn_monitor_process(&monitor, &packet);
        while (sn_monitor_next_event(&monitor, &event)) {
        }
        ++packets;
    }
    assert(result == SN_CAPTURE_EOF);
    assert(packets == 7U);
    assert(monitor.stats.truncated_packets == 1U);
    assert(monitor.stats.malformed_packets == 1U);

    flow = find_flow(&monitor, 6U, 22U);
    assert(flow != NULL && flow->scan_kinds == sn_scan_kind_bit(SN_SCAN_TCP_SYN));
    assert(!flow->tcp_payload_seen);
    decoded = sn_flow_decode_history_at(flow, 0U);
    assert(decoded != NULL && strncmp(decoded->text, "SCAN syn", 8U) == 0);
    assert(strstr(decoded->text, "FP tcp:t64:df1:w1024:o=M1460") != NULL);
    assert(sn_monitor_flow_has_hex_view(&monitor, flow));

    flow = find_flow(&monitor, 6U, 23U);
    assert(flow != NULL && flow->scan_kinds == sn_scan_kind_bit(SN_SCAN_TCP_XMAS));
    flow = find_flow(&monitor, 1U, 0U);
    assert(flow != NULL && flow->scan_kinds == sn_scan_kind_bit(SN_SCAN_ICMP_ECHO_REQUEST));
    flow = find_flow(&monitor, 6U, 443U);
    assert(flow != NULL && flow->tcp_payload_seen);
    assert(flow->scan_kinds == sn_scan_kind_bit(SN_SCAN_TCP_SYN));
    assert(sn_monitor_full_decode_count(&monitor) == 5U);

    assert(sn_monitor_set_scan_hex_view(&monitor, false));
    assert(monitor.full_decode_records == NULL);
    sn_monitor_destroy(&monitor);
    sn_capture_close(capture);
    assert(unlink(path) == 0);
}

int main(void)
{
    test_tcp_kinds();
    test_tcp_options_are_bounded();
    test_icmp_and_udp_kinds();
    test_fragments_and_helpers();
    test_offline_pcap_pipeline();
    puts("scan classify tests passed");
    return 0;
}
