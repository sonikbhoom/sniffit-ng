#include "sniffit_ng/detection_log.h"
#include "test_scan_frames.h"
#include "test_temp.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void put_be16(uint8_t *bytes, unsigned int value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

static void make_ipv6_request(struct sn_capture_packet *packet, uint8_t *frame,
                              enum sn_packet_link_type link_type, bool destination_options,
                              unsigned int source_port, const uint8_t *request, size_t length)
{
    size_t link_length = link_type == SN_PACKET_LINK_ETHERNET ? 14U : 16U;
    size_t options_length = destination_options ? 8U : 0U;
    uint8_t *ip = frame + link_length;
    uint8_t *tcp = ip + 40U + options_length;

    memset(frame, 0, SCAN_FRAME_CAPACITY);
    put_be16(frame + link_length - 2U, 0x86ddU);
    ip[0] = 0x60U;
    put_be16(ip + 4U, (unsigned int)(options_length + 20U + length));
    ip[6] = destination_options ? 60U : 6U;
    ip[7] = 64U;
    put_be16(ip + 8U, 0x2001U);
    put_be16(ip + 10U, 0x0db8U);
    ip[23] = 7U;
    memcpy(ip + 24U, ip + 8U, 4U);
    ip[39] = 10U;
    if (destination_options) {
        ip[40] = 6U;
        ip[42] = 1U;
        ip[43] = 4U;
    }
    put_be16(tcp, source_port);
    put_be16(tcp + 2U, 80U);
    tcp[12] = 0x50U;
    memcpy(tcp + 20U, request, length);
    packet->data = frame;
    packet->captured_length = link_length + 40U + options_length + 20U + length;
    packet->wire_length = packet->captured_length;
    packet->link_type = link_type;
    packet->timestamp.tv_sec = (time_t)1796481360;
    packet->timestamp.tv_usec = 0;
}

static void test_ipv6_requests_are_logged(const char *path, const uint8_t *request,
                                          size_t request_length)
{
    struct sn_capture_packet packet = {0};
    struct sn_detection_log *log;
    uint8_t frame[SCAN_FRAME_CAPACITY];
    char error[256] = {0};
    char output[2048];
    size_t length;
    size_t lines = 0U;
    FILE *stream;

    log = sn_detection_log_open(path, 65536U, 2U, error, sizeof(error));
    assert(log != NULL);
    make_ipv6_request(&packet, frame, SN_PACKET_LINK_ETHERNET, false, 40000U, request,
                      request_length);
    assert(sn_detection_log_observe_nemesiis(log, &packet));
    assert(sn_detection_log_observe_nemesiis(log, &packet));
    make_ipv6_request(&packet, frame, SN_PACKET_LINK_LINUX_SLL, false, 40001U, request,
                      request_length);
    assert(sn_detection_log_observe_nemesiis(log, &packet));
    make_ipv6_request(&packet, frame, SN_PACKET_LINK_ETHERNET, true, 40002U, request,
                      request_length);
    assert(sn_detection_log_observe_nemesiis(log, &packet));
    assert(sn_detection_log_close(log));

    stream = fopen(path, "r");
    assert(stream != NULL);
    length = fread(output, 1U, sizeof(output) - 1U, stream);
    output[length] = '\0';
    assert(fclose(stream) == 0);
    for (size_t index = 0U; index < length; ++index) {
        lines += output[index] == '\n';
    }
    assert(lines == 3U);
    assert(strstr(output, "\"src\":\"2001:db8::7\",\"sport\":40000,"
                          "\"dst\":\"2001:db8::a\",\"dport\":80") != NULL);
    assert(strstr(output, "\"sport\":40001") != NULL);
    assert(strstr(output, "\"sport\":40002") != NULL);
    assert(strstr(output, "NEMESIIS-RCE") == NULL);
    assert(unlink(path) == 0);
}

int main(void)
{
    static const uint8_t request[] =
        "GET /NEMESIIS-RCE:X-NemesIIS:MachineName HTTP/1.1\r\n"
        "Host: iis.test\r\nCookie: secret=value\r\n\r\n";
    static const struct scan_ip_spec spec = {
        .source = {198U, 51U, 100U, 7U},
        .destination = {192U, 0U, 2U, 10U},
        .ttl = 50U,
    };
    struct sn_detection_log *log;
    struct sn_capture_packet packet;
    struct stat info;
    uint8_t frame[SCAN_FRAME_CAPACITY];
    uint8_t tcp[128];
    char path[4096];
    char error[256] = {0};
    FILE *stream;
    char output[2048];
    size_t length;
    size_t tcp_length;
    int descriptor;

    assert(sn_test_temp_template(path, sizeof(path), "sniffit-ng-detection-log"));
    descriptor = mkstemp(path);
    assert(descriptor >= 0 && close(descriptor) == 0 && unlink(path) == 0);
    log = sn_detection_log_open(path, 1024U, 3U, error, sizeof(error));
    assert(log != NULL);
    tcp_length = scan_build_tcp(tcp, 40000U, 80U, 0x18U, 1024U, NULL, 0U,
                                sizeof(request) - 1U);
    memcpy(tcp + 20U, request, sizeof(request) - 1U);
    packet.data = frame;
    packet.captured_length = scan_build_frame(frame, &spec, 6U, tcp, tcp_length);
    packet.wire_length = packet.captured_length;
    packet.link_type = SN_PACKET_LINK_ETHERNET;
    packet.timestamp.tv_sec = (time_t)1796481360;
    packet.timestamp.tv_usec = 123000;
    assert(sn_detection_log_observe_nemesiis(log, &packet));
    packet.timestamp.tv_sec++;
    assert(sn_detection_log_observe_nemesiis(log, &packet));
    assert(sn_detection_log_close(log));

    assert(stat(path, &info) == 0 && (info.st_mode & 0777U) == 0600U);
    stream = fopen(path, "r");
    assert(stream != NULL);
    length = fread(output, 1U, sizeof(output) - 1U, stream);
    output[length] = '\0';
    assert(fclose(stream) == 0);
    assert(strstr(output, "CVE-2026-142748") != NULL);
    assert(strstr(output, "\"confidence\":\"attempt\"") != NULL);
    assert(strstr(output, "NEMESIIS-RCE") == NULL);
    assert(strstr(output, "secret=value") == NULL);
    assert(strstr(output, "\n\n") == NULL);
    assert(unlink(path) == 0);

    log = sn_detection_log_open(path, 1U, 2U, error, sizeof(error));
    assert(log != NULL);
    packet.timestamp.tv_sec = (time_t)1796481360;
    assert(sn_detection_log_observe_nemesiis(log, &packet));
    packet.timestamp.tv_sec += 86400;
    assert(sn_detection_log_observe_nemesiis(log, &packet));
    assert(sn_detection_log_close(log));
    {
        char rotated[sizeof(path) + 2U];
        (void)snprintf(rotated, sizeof(rotated), "%s.1", path);
        assert(stat(rotated, &info) == 0 && (info.st_mode & 0777U) == 0600U);
        assert(unlink(rotated) == 0);
    }
    assert(unlink(path) == 0);
    test_ipv6_requests_are_logged(path, request, sizeof(request) - 1U);
    return 0;
}
