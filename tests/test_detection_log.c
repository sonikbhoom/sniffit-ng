#include "sniffit_ng/detection_log.h"
#include "test_scan_frames.h"
#include "test_temp.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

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
    return 0;
}
