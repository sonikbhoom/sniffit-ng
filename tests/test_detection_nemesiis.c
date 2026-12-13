#include "sniffit_ng/detection_nemesiis.h"

#include <assert.h>
#include <stdint.h>
#include <string.h>

static void make_packet(const uint8_t *payload, size_t payload_length,
                        uint16_t source_port, uint16_t destination_port,
                        struct sn_packet_view *view, uint8_t *transport)
{
    memset(view, 0, sizeof(*view));
    memset(transport, 0, 20U);
    transport[0] = (uint8_t)(source_port >> 8);
    transport[1] = (uint8_t)source_port;
    transport[2] = (uint8_t)(destination_port >> 8);
    transport[3] = (uint8_t)destination_port;
    transport[12] = 0x50U;
    view->protocol = 6U;
    view->transport_header_present = true;
    view->transport = transport;
    view->transport_length = 20U + payload_length;
    view->payload = payload;
    view->payload_length = payload_length;
}

static struct sn_nemesiis_result detect(const char *request, uint16_t destination_port)
{
    struct sn_packet_view packet;
    uint8_t transport[20];

    make_packet((const uint8_t *)request, strlen(request), 40000U,
                destination_port, &packet, transport);
    return sn_nemesiis_detect(&packet);
}

int main(void)
{
    struct sn_nemesiis_result result;
    static const char ordinary[] = "GET /account/login.aspx?return=home HTTP/1.1\r\nHost: iis.test\r\n\r\n";
    static const char public_poc[] =
        "GET /test/NEMESIIS-RCE:X-NemesIIS:MachineName HTTP/1.1\r\nHost: iis.test\r\n\r\n";
    static const char encoded_breakout[] =
        "GET /%3A%e2%80%9d%e2%80%a8/%2e%2e%2e/Windows/WinSxS/aspnet_webadmin/default.aspx HTTP/1.1\r\nHost: iis.test\r\n\r\n";
    static const char traversal[] =
        "GET /x/%2e%2e%2f../../files HTTP/1.1\r\nHost: iis.test\r\n\r\n";
    static const char response[] = "HTTP/1.1 200 OK\r\nServer: IIS\r\n\r\n";

    result = detect(ordinary, 80U);
    assert(result.confidence == SN_NEMESIIS_NONE && result.evidence == 0U &&
           !result.tls_opaque);

    result = detect(public_poc, 80U);
    assert(result.confidence == SN_NEMESIIS_ATTEMPT);
    assert((result.evidence & SN_NEMESIIS_EVIDENCE_PUBLIC_POC) != 0U);
    assert(strcmp(sn_nemesiis_confidence_name(result.confidence), "attempt") == 0);

    result = detect(encoded_breakout, 80U);
    assert(result.confidence == SN_NEMESIIS_ATTEMPT);
    assert((result.evidence & SN_NEMESIIS_EVIDENCE_UNICODE_BREAKOUT) != 0U);
    assert((result.evidence & SN_NEMESIIS_EVIDENCE_TRAVERSAL) != 0U);
    assert((result.evidence & SN_NEMESIIS_EVIDENCE_CARRIER) != 0U);

    result = detect(traversal, 80U);
    assert(result.confidence == SN_NEMESIIS_SUSPICIOUS);
    assert((result.evidence & SN_NEMESIIS_EVIDENCE_TRAVERSAL) != 0U);

    result = detect(response, 80U);
    assert(result.confidence == SN_NEMESIIS_NONE);

    result = detect(public_poc, 443U);
    assert(result.confidence == SN_NEMESIIS_ATTEMPT);
    result = detect("\x16\x03\x01\x00\x20", 443U);
    assert(result.confidence == SN_NEMESIIS_NONE && result.tls_opaque);

    result = detect(public_poc, 8080U);
    assert(result.confidence == SN_NEMESIIS_NONE);

    return 0;
}
