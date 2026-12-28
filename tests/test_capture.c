#define _POSIX_C_SOURCE 200809L

#include "sniffit_ng/capture.h"
#include "test_temp.h"

#include <assert.h>
#include <pcap/pcap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void write_be16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)(value & 0xffU);
}

static void create_test_pcap(char *path, size_t path_capacity, int link_type)
{
    char path_template[4096];
    uint8_t frame[16] = {0};
    size_t frame_length = link_type == DLT_LINUX_SLL ? 16U : 14U;
    size_t protocol_offset = link_type == DLT_LINUX_SLL ? 14U : 12U;
    struct pcap_pkthdr header = {0};
    pcap_t *dead_capture;
    pcap_dumper_t *dumper;
    int fd;

    assert(sn_test_temp_template(path_template, sizeof(path_template), "sniffit-ng-capture"));
    fd = mkstemp(path_template);
    assert(fd >= 0);
    assert(close(fd) == 0);
    assert(snprintf(path, path_capacity, "%s", path_template) > 0);

    dead_capture = pcap_open_dead(link_type, 256);
    assert(dead_capture != NULL);
    dumper = pcap_dump_open(dead_capture, path);
    assert(dumper != NULL);

    write_be16(frame + protocol_offset, 0x0800U);
    header.ts.tv_sec = 123;
    header.ts.tv_usec = 456789;
    header.caplen = (bpf_u_int32)frame_length;
    header.len = (bpf_u_int32)frame_length + 4U;
    pcap_dump((u_char *)dumper, &header, frame);
    assert(pcap_dump_flush(dumper) == 0);

    pcap_dump_close(dumper);
    pcap_close(dead_capture);
}

static void test_offline_packet_lifetime_and_eof(void)
{
    char path[4096];
    char error[256] = {0};
    struct sn_capture_packet packet;
    struct sn_capture *capture;
    enum sn_packet_link_type link_type = SN_PACKET_LINK_LINUX_SLL;

    create_test_pcap(path, sizeof(path), DLT_EN10MB);
    capture = sn_capture_open_offline(path, error, sizeof(error));
    assert(capture != NULL);
    assert(sn_capture_get_link_type(capture, &link_type));
    assert(link_type == SN_PACKET_LINK_ETHERNET);
    assert(sn_capture_next(capture, &packet, error, sizeof(error)) == SN_CAPTURE_PACKET);
    assert(packet.data != NULL);
    assert(packet.captured_length == 14U);
    assert(packet.wire_length == 18U);
    assert(packet.timestamp.tv_sec == 123);
    assert(packet.timestamp.tv_usec == 456789);
    assert(sn_capture_next(capture, &packet, error, sizeof(error)) == SN_CAPTURE_EOF);
    assert(packet.data == NULL);
    sn_capture_close(capture);
    assert(unlink(path) == 0);
}

static void test_offline_sll_preserves_link_type(void)
{
    char path[4096];
    char error[256] = {0};
    struct sn_capture_packet packet;
    struct sn_capture *capture;
    enum sn_packet_link_type link_type = SN_PACKET_LINK_ETHERNET;

    create_test_pcap(path, sizeof(path), DLT_LINUX_SLL);
    capture = sn_capture_open_offline(path, error, sizeof(error));
    assert(capture != NULL);
    assert(sn_capture_get_link_type(capture, &link_type));
    assert(link_type == SN_PACKET_LINK_LINUX_SLL);
    assert(sn_capture_next(capture, &packet, error, sizeof(error)) == SN_CAPTURE_PACKET);
    assert(packet.link_type == SN_PACKET_LINK_LINUX_SLL);
    assert(packet.captured_length == 16U);
    assert(packet.wire_length == 20U);
    sn_capture_close(capture);
    assert(unlink(path) == 0);
}

static void test_offline_ipv6_parser_and_eof(void)
{
    char path[4096];
    char error[256] = {0};
    uint8_t frame[62U] = {0};
    struct pcap_pkthdr header = {0};
    struct sn_capture_packet packet;
    struct sn_ipv6_packet_view view;
    struct sn_capture *capture;
    pcap_t *dead_capture;
    pcap_dumper_t *dumper;
    int fd;

    assert(sn_test_temp_template(path, sizeof(path), "sniffit-ng-ipv6"));
    fd = mkstemp(path);
    assert(fd >= 0);
    assert(close(fd) == 0);
    dead_capture = pcap_open_dead(DLT_EN10MB, 256);
    assert(dead_capture != NULL);
    dumper = pcap_dump_open(dead_capture, path);
    assert(dumper != NULL);

    write_be16(frame + 12U, 0x86ddU);
    frame[14] = 0x60U;
    write_be16(frame + 18U, 8U);
    frame[20] = 17U;
    frame[21] = 64U;
    frame[22] = 0x20U;
    frame[53] = 2U;
    write_be16(frame + 54U, 53000U);
    write_be16(frame + 56U, 53U);
    write_be16(frame + 58U, 8U);
    header.caplen = sizeof(frame);
    header.len = sizeof(frame);
    pcap_dump((u_char *)dumper, &header, frame);
    header.caplen = sizeof(frame) - 1U;
    pcap_dump((u_char *)dumper, &header, frame);
    header.caplen = sizeof(frame);
    frame[14] = 0x40U;
    pcap_dump((u_char *)dumper, &header, frame);
    assert(pcap_dump_flush(dumper) == 0);
    pcap_dump_close(dumper);
    pcap_close(dead_capture);

    capture = sn_capture_open_offline(path, error, sizeof(error));
    assert(capture != NULL);
    assert(sn_capture_next(capture, &packet, error, sizeof(error)) == SN_CAPTURE_PACKET);
    assert(sn_packet_parse_link_ipv6(packet.data, packet.captured_length,
                                     packet.link_type, &view) == SN_PACKET_OK);
    assert(view.source_ipv6[0] == 0x20U && view.destination_ipv6[15] == 2U);
    assert(view.next_header == 17U && view.payload_length == 0U);
    assert(view.transport_header_present);
    assert(view.source_port == 53000U && view.destination_port == 53U);
    assert(sn_capture_next(capture, &packet, error, sizeof(error)) == SN_CAPTURE_PACKET);
    assert(sn_packet_parse_link_ipv6(packet.data, packet.captured_length,
                                     packet.link_type, &view) == SN_PACKET_TRUNCATED);
    assert(sn_capture_next(capture, &packet, error, sizeof(error)) == SN_CAPTURE_PACKET);
    assert(sn_packet_parse_link_ipv6(packet.data, packet.captured_length,
                                     packet.link_type, &view) == SN_PACKET_MALFORMED);
    assert(sn_capture_next(capture, &packet, error, sizeof(error)) == SN_CAPTURE_EOF);
    sn_capture_close(capture);
    assert(unlink(path) == 0);
}

static void test_unsupported_link_type_is_rejected(void)
{
    char path[4096];
    char error[256] = {0};

    create_test_pcap(path, sizeof(path), DLT_RAW);
    assert(sn_capture_open_offline(path, error, sizeof(error)) == NULL);
    assert(strstr(error, "unsupported link type") != NULL);
    assert(unlink(path) == 0);
}

static void test_invalid_sources_and_arguments(void)
{
    char error[256] = {0};
    struct sn_capture_packet packet;

    assert(sn_capture_open_offline(NULL, error, sizeof(error)) == NULL);
    assert(sn_capture_open_offline("", error, sizeof(error)) == NULL);
    assert(sn_capture_open_live("", 65535, false, 1000, error, sizeof(error)) == NULL);
    assert(sn_capture_open_live("eth0", 0, false, 1000, error, sizeof(error)) == NULL);
    assert(sn_capture_next(NULL, &packet, error, sizeof(error)) == SN_CAPTURE_ERROR);
}

int main(void)
{
    test_offline_packet_lifetime_and_eof();
    test_offline_sll_preserves_link_type();
    test_offline_ipv6_parser_and_eof();
    test_unsupported_link_type_is_rejected();
    test_invalid_sources_and_arguments();
    puts("capture tests passed");
    return 0;
}
