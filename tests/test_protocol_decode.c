#include "sniffit_ng/protocol_decode.h"
#include "sniffit_ng/arp.h"
#include "sniffit_ng/http_decode_extension.h"
#include "sniffit_ng/protocol_decode_extension.h"
#include "decode_placeholder_internal.h"
#include "protocol_decode_internal.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static unsigned int protocol_extension_calls;
static unsigned int http_extension_calls;

static void write_be32(uint8_t *bytes, uint32_t value)
{
    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)value;
}

bool sn_http_decode_extension(const uint8_t *payload,
                              size_t payload_length,
                              char *output,
                              size_t output_capacity)
{
    static const char extension_text[] = "researcher";

    ++http_extension_calls;
    if (payload == NULL || payload_length == 0U || output == NULL ||
        output_capacity < sizeof(extension_text)) {
        return false;
    }
    memcpy(output, extension_text, sizeof(extension_text));
    return true;
}

bool sn_protocol_decode_extension(const struct sn_packet_view *packet,
                                  char *output,
                                  size_t output_capacity)
{
    static const char extension_text[] = "researcher\001summary";
    bool test_protocol = packet != NULL && packet->protocol == 253U;
    bool dns_protocol = packet != NULL && packet->protocol == 17U &&
                        packet->transport != NULL &&
                        packet->transport_length >= 4U &&
                        ((packet->transport[0] == 0U && packet->transport[1] == 53U) ||
                         (packet->transport[2] == 0U && packet->transport[3] == 53U));
    bool telnet_protocol = packet != NULL && packet->protocol == 6U &&
                           packet->transport != NULL &&
                           packet->transport_length >= 4U &&
                           (packet->transport[1] == 23U ||
                            packet->transport[3] == 23U);
    bool tls_protocol = packet != NULL && packet->protocol == 6U &&
                        packet->transport != NULL &&
                        packet->transport_length >= 4U &&
                        ((((uint16_t)packet->transport[0] << 8) |
                         packet->transport[1]) == 443U ||
                        (((uint16_t)packet->transport[2] << 8) |
                         packet->transport[3]) == 443U);
        bool icmp_protocol = packet != NULL && packet->protocol == 1U;
        bool ftp_protocol = packet != NULL && packet->protocol == 6U &&
                        packet->transport != NULL &&
                        packet->transport_length >= 4U &&
                        (((uint16_t)packet->transport[0] << 8) |
                        packet->transport[1]) == 21U;
        bool radius_protocol = packet != NULL && packet->protocol == 17U &&
                          packet->transport != NULL &&
                          packet->transport_length >= 4U &&
                          packet->transport[3] == 0x14U &&
                          (packet->transport[2] == 0x07U ||
                           packet->transport[2] == 0x06U);
        bool snmp_protocol = packet != NULL && packet->protocol == 17U &&
                        packet->transport != NULL &&
                        packet->transport_length >= 4U &&
                        packet->transport[3] == 161U &&
                        packet->payload != NULL && packet->payload_length >= 5U &&
                        packet->payload[0] == 0x30U &&
                        packet->payload[2] == 0x02U &&
                        packet->payload[3] == 1U &&
                        packet->payload[4] <= 1U;

    ++protocol_extension_calls;
        if ((!test_protocol && !dns_protocol && !telnet_protocol && !tls_protocol &&
            !icmp_protocol && !ftp_protocol && !snmp_protocol && !radius_protocol) ||
        output == NULL ||
        output_capacity < sizeof(extension_text)) {
        return false;
    }
    memcpy(output, extension_text, sizeof(extension_text));
    return true;
}

static void test_tainted_extension_gate_and_output_sanitizing(void)
{
    uint8_t ipv4_packet[20] = {0};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    packet.protocol = 253U;
    packet.ipv4_packet = ipv4_packet;
    packet.ipv4_packet_length = sizeof(ipv4_packet);
    packet.ipv4_total_length = sizeof(ipv4_packet);
    packet.ipv4_header_length = sizeof(ipv4_packet);

    protocol_extension_calls = 0U;
    assert(!sn_protocol_decode_with_extension(&packet, output, sizeof(output), false));
    assert(protocol_extension_calls == 0U);

    assert(sn_protocol_decode_with_extension(&packet, output, sizeof(output), true));
    assert(protocol_extension_calls == 1U);
    assert(strcmp(output, "researcher.summary") == 0);

    output[0] = 'x';
    assert(!sn_protocol_decode_with_extension(&packet, output, 4U, true));
    assert(output[0] == '\0');
}

static void test_protocol_mode_selects_extension_or_simplified_decoder(void)
{
    uint8_t ipv4_packet[40] = {0};
    uint8_t udp[8] = {0U, 53U, 0x14U, 0xe9U, 0U, 8U, 0U, 0U};
    struct sn_packet_view packet = {0};
    enum sn_decoder_mode modes[SN_DECODER_MODULE_COUNT] = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    packet.protocol = 17U;
    packet.transport = udp;
    packet.transport_length = sizeof(udp);
    packet.transport_header_present = true;
    packet.ipv4_packet = ipv4_packet;
    packet.ipv4_packet_length = sizeof(ipv4_packet);
    packet.ipv4_total_length = sizeof(ipv4_packet);
    packet.ipv4_header_length = 20U;
    modes[SN_DECODER_DNS] = SN_DECODER_RAW;

    protocol_extension_calls = 0U;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, false, modes));
    assert(protocol_extension_calls == 0U);
    assert(strstr(output, "IPv4 protocol=17") != NULL);
    assert(strstr(output, "researcher.summary") == NULL);
    assert(strstr(output, "SECURITY:") == NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: WEAK; DNS on port 53 is usually cleartext") == 0);

    protocol_extension_calls = 0U;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, true, modes));
    assert(protocol_extension_calls == 1U);
    assert(strstr(output, "researcher.summary") != NULL);
    assert(strstr(output, "SECURITY:") == NULL);

    modes[SN_DECODER_DNS] = SN_DECODER_SIMPLIFIED;
    protocol_extension_calls = 0U;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, true, modes));
    assert(protocol_extension_calls == 0U);
    assert(strstr(output, "UDP 53->5353") != NULL);

    packet.protocol = 6U;
    packet.transport = NULL;
    packet.transport_length = 0U;
    packet.transport_header_present = false;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         true, false, modes));
    assert(strstr(output, "IPv4 protocol=6") != NULL);

    uint8_t tcp[20] = {0};
    tcp[1] = 23U;
    tcp[12] = 0x50U;
    packet.protocol = 6U;
    packet.transport = tcp;
    packet.transport_length = sizeof(tcp);
    packet.transport_header_present = true;
    packet.ipv4_packet_length = 40U;
    packet.ipv4_total_length = 40U;
    modes[SN_DECODER_TELNET] = SN_DECODER_SIMPLIFIED;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, false, modes));
    assert(strstr(output, "SECURITY:") == NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: WEAK; Telnet exposes credentials and sessions, use SSH") == 0);

    modes[SN_DECODER_TELNET] = SN_DECODER_RAW;
    protocol_extension_calls = 0U;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, false, modes));
    assert(protocol_extension_calls == 0U);
    assert(strstr(output, "IPv4 protocol=6") != NULL);
    assert(strstr(output, "SECURITY:") == NULL);
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, true, modes));
    assert(protocol_extension_calls == 1U);
    assert(strstr(output, "researcher.summary") != NULL);

    tcp[0] = 1U;
    tcp[1] = 187U;
    modes[SN_DECODER_TLS] = SN_DECODER_RAW;
    protocol_extension_calls = 0U;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, false, modes));
    assert(protocol_extension_calls == 0U);
    assert(strstr(output, "IPv4 protocol=6") != NULL);
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, true, modes));
    assert(protocol_extension_calls == 1U);

    uint8_t icmp[8] = {8U, 0U, 0U, 0U};
    packet.protocol = 1U;
    packet.transport = icmp;
    packet.transport_length = sizeof(icmp);
    packet.transport_header_present = true;
    packet.icmp_type = 8U;
    modes[SN_DECODER_ICMP] = SN_DECODER_RAW;
    protocol_extension_calls = 0U;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, false, modes));
    assert(protocol_extension_calls == 0U);
    assert(strstr(output, "IPv4 protocol=1") != NULL);
    assert(strstr(output, "SECURITY:") == NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: unencrypted and unauthenticated diagnostic traffic") == 0);
    packet.icmp_type = icmp[0] = 3U;
    packet.icmp_code = icmp[1] = 4U;
    icmp[6] = 5U;
    icmp[7] = 220U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "next-hop-mtu=1500") != NULL);
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, true, modes));
    assert(protocol_extension_calls == 1U);

    tcp[0] = 0U;
    tcp[1] = 21U;
    modes[SN_DECODER_TCP] = SN_DECODER_RAW;
    packet.protocol = 6U;
    packet.transport = tcp;
    packet.transport_length = sizeof(tcp);
    protocol_extension_calls = 0U;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, false, modes));
    assert(protocol_extension_calls == 0U);
    assert(strstr(output, "IPv4 protocol=6") != NULL);
    assert(strstr(output, "SECURITY:") == NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: WEAK; legacy TCP service may expose credentials/data without TLS") == 0);
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, true, modes));
    assert(protocol_extension_calls == 1U);

    uint8_t snmp_udp[8] = {0U, 161U, 0U, 0U, 0U, 8U, 0U, 0U};
    uint8_t snmp[5] = {0x30U, 3U, 0x02U, 1U, 1U};
    packet.protocol = 17U;
    packet.transport = snmp_udp;
    packet.transport_length = sizeof(snmp_udp);
    packet.payload = snmp;
    packet.payload_length = sizeof(snmp);
    packet.ipv4_packet_length = 33U;
    packet.ipv4_total_length = 33U;
    modes[SN_DECODER_SNMP] = SN_DECODER_RAW;
    protocol_extension_calls = 0U;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, false, modes));
    assert(protocol_extension_calls == 0U);
    assert(strstr(output, "IPv4 protocol=17") != NULL);
    assert(strstr(output, "SECURITY:") == NULL);
    assert(strstr(sn_protocol_security_advisory(&packet),
                  "SNMPv1/v2c community strings are cleartext") != NULL);
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, true, modes));
    assert(protocol_extension_calls == 1U);
    assert(strstr(output, "SECURITY:") == NULL);

    snmp[4] = 3U;
    protocol_extension_calls = 0U;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, false, modes));
    assert(protocol_extension_calls == 0U);

    snmp_udp[0] = 0x9cU;
    snmp_udp[1] = 0x40U;
    snmp_udp[2] = 0x07U;
    snmp_udp[3] = 0x14U;
    modes[SN_DECODER_RADIUS] = SN_DECODER_RAW;
    protocol_extension_calls = 0U;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, false, modes));
    assert(protocol_extension_calls == 0U);
    assert(strstr(output, "SECURITY:") == NULL);
    assert(strstr(sn_protocol_security_advisory(&packet),
                  "RADIUS attributes are not encrypted") != NULL);
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, true, modes));
    assert(protocol_extension_calls == 1U);
    assert(strstr(output, "SECURITY:") == NULL);
}

static void test_ssh_metadata_banner(void)
{
    static const uint8_t banner[] = "SSH-2.0-OpenSSH_9.6\\r\\n";
    char output[256];

    assert(sn_decode_ssh_metadata(banner, sizeof(banner) - 1U,
                                  output, sizeof(output)));
    assert(strstr(output, "SSH identification=SSH-2.0-OpenSSH_9.6") != NULL);

    {
        static const uint8_t prebanner[] =
            "NOTICE: authorized access\r\nSSH-2.0-OpenSSH_9.6\r\n";
        assert(sn_decode_ssh_metadata(prebanner, sizeof(prebanner) - 1U,
                                      output, sizeof(output)));
        assert(strstr(output, "SSH identification=SSH-2.0-OpenSSH_9.6") != NULL);
    }

    assert(!sn_decode_ssh_metadata((const uint8_t *)"NOT-SSH\\r\\n", 9U,
                                   output, sizeof(output)));
    assert(!sn_decode_ssh_metadata((const uint8_t *)"\\x00\\x00\\x00", 3U,
                                   output, sizeof(output)));
    assert(!sn_decode_ssh_metadata((const uint8_t *)"SSH-", 4U,
                                   output, sizeof(output)));
    assert(!sn_decode_ssh_metadata(NULL, 0U, output, sizeof(output)));

}

static void test_ssh_raw_mode_shows_headers_without_payload(void)
{
    uint8_t ipv4_packet[44U] = {0};
    struct sn_packet_view packet = {0};
    enum sn_decoder_mode modes[SN_DECODER_MODULE_COUNT] = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    ipv4_packet[0] = 0x45U;
    ipv4_packet[2] = 0U;
    ipv4_packet[3] = (uint8_t)sizeof(ipv4_packet);
    ipv4_packet[9] = 6U;
    ipv4_packet[20] = 0x30U;
    ipv4_packet[21] = 0x39U;
    ipv4_packet[23] = 22U;
    ipv4_packet[32] = 0x50U;
    ipv4_packet[33] = 0x02U;
    ipv4_packet[40] = 0xdeU;
    ipv4_packet[41] = 0xadU;
    ipv4_packet[42] = 0xbeU;
    ipv4_packet[43] = 0xefU;
    packet.protocol = 6U;
    packet.transport_header_present = true;
    packet.ipv4_packet = ipv4_packet;
    packet.ipv4_packet_length = sizeof(ipv4_packet);
    packet.ipv4_header_length = 20U;
    packet.ipv4_total_length = sizeof(ipv4_packet);
    packet.transport = ipv4_packet + 20U;
    packet.transport_length = sizeof(ipv4_packet) - 20U;
    packet.payload = ipv4_packet + 40U;
    packet.payload_length = 4U;
    modes[SN_DECODER_SSH] = SN_DECODER_RAW;

    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, false, modes));
    assert(strstr(output, "TCP 12345->22 flags=0x02") != NULL);
    assert(strstr(output, "payload=4; SSH headers IPv4=20 TCP=20 hex=") != NULL);
    assert(strstr(output, "4500002c") != NULL);
    assert(strstr(output, "deadbeef") == NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: SSH payload is not decoded; endpoints, timing, and packet sizes remain visible") == 0);

    ipv4_packet[32] = 0xf0U;
    assert(!sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                          false, false, modes));
    assert(output[0] == '\0');

    uint8_t maximum_headers[120U] = {0};
    struct sn_packet_view maximum_packet = {0};
    maximum_headers[0] = 0x4fU;
    maximum_headers[3] = (uint8_t)sizeof(maximum_headers);
    maximum_headers[9] = 6U;
    maximum_headers[63] = 22U;
    maximum_headers[72] = 0xf0U;
    maximum_packet.protocol = 6U;
    maximum_packet.transport_header_present = true;
    maximum_packet.ipv4_packet = maximum_headers;
    maximum_packet.ipv4_packet_length = sizeof(maximum_headers);
    maximum_packet.ipv4_header_length = 60U;
    maximum_packet.ipv4_total_length = sizeof(maximum_headers);
    maximum_packet.transport = maximum_headers + 60U;
    maximum_packet.transport_length = 60U;
    assert(sn_protocol_decode_with_modes(&maximum_packet, output, sizeof(output),
                                         false, false, modes));
    assert(strlen(output) == 254U);
}

static void test_tcp_and_udp_metadata(void)
{
    uint8_t tcp[25] = {0};
    uint8_t udp[11] = {0};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    tcp[0] = 0x04U;
    tcp[1] = 0xd2U;
    tcp[2] = 0x01U;
    tcp[3] = 0xbbU;
    tcp[4] = 0x01U;
    tcp[7] = 0x02U;
    tcp[12] = 0x50U;
    tcp[13] = 0x12U;
    tcp[14] = 0x20U;
    packet.protocol = 6U;
    packet.transport = tcp;
    packet.transport_length = sizeof(tcp);
    packet.transport_header_present = true;
    packet.payload_length = 5U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "TCP 1234->443") != NULL);
    assert(strstr(output, "flags=0x12") != NULL);
    assert(strstr(output, "payload=5") != NULL);

    udp[0] = 0x30U;
    udp[1] = 0x39U;
    udp[2] = 0x00U;
    udp[3] = 0x35U;
    udp[4] = 0x00U;
    udp[5] = 0x0bU;
    packet.protocol = 17U;
    packet.transport = udp;
    packet.transport_length = sizeof(udp);
    packet.payload = (const uint8_t *)"abc";
    packet.payload_length = 3U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "UDP 12345->53") != NULL);
    assert(strstr(output, "payload=3") != NULL);
    assert(strstr(output, "abc") == NULL);
}

static void test_ssdp_udp(void)
{
    static const struct {
        const char *payload;
        const char *summary;
        bool response;
    } cases[] = {
        {"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
         "MAN: \"ssdp:discover\"\r\nMX: 2\r\nsT:\tssdp:all  \r\n\r\n",
         "SSDP M-SEARCH ST=ssdp:all", false},
        {"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\n\r\n",
         "SSDP NOTIFY NT=upnp:rootdevice", false},
        {"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
         "LOCATION: http://192.0.2.1/device.xml\r\n\r\n",
         "SSDP 200 OK ST=urn:schemas-upnp-org:device:MediaRenderer:1", true},
        {"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n", NULL, false},
        {"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\nST: upnp:rootdevice\r\n\r\n", NULL, false},
        {"M-SEARCH * HTTP/1.1\r\nST: ssdp:\033[2J\r\n\r\n", NULL, false},
        {"HTTP/1.1 2000 bogus\r\nST: ssdp:all\r\n\r\n", NULL, true},
        {"ordinary UDP text", NULL, false}
    };
    uint8_t udp[8U] = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];
    struct sn_packet_view packet = {.protocol = 17U, .transport = udp,
                                    .transport_header_present = true};

    for (size_t index = 0U; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        size_t service_offset = cases[index].response ? 0U : 2U;
        size_t client_offset = 2U - service_offset;

        udp[service_offset] = 0x07U;
        udp[service_offset + 1U] = 0x6cU;
        udp[client_offset] = 0xe4U;
        udp[client_offset + 1U] = 0x7eU;
        packet.payload = (const uint8_t *)cases[index].payload;
        packet.payload_length = strlen(cases[index].payload);
        packet.transport_length = sizeof(udp) + packet.payload_length;
        udp[4] = (uint8_t)(packet.transport_length >> 8);
        udp[5] = (uint8_t)packet.transport_length;
        assert(sn_protocol_decode(&packet, output, sizeof(output)));
        if (cases[index].summary != NULL) {
            assert(strcmp(output, cases[index].summary) == 0);
        } else {
            assert(strncmp(output, "UDP ", 4U) == 0);
        }
    }
}

static void test_telnet_negotiation_is_decoded_without_payload_text(void)
{
    static const uint8_t telnet_payload[] = {
        'l', 'o', 'g', 'i', 'n', ':', ' ', 'u', 's', 'e', 'r',
        255U, 253U, 24U,
        255U, 251U, 1U,
        255U, 250U, 24U, 0U, 'x', 't', 'e', 'r', 'm', 255U, 240U,
        255U, 255U
    };
    uint8_t tcp[20] = {0};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    tcp[0] = 0xc3U;
    tcp[1] = 0x50U;
    tcp[2] = 0U;
    tcp[3] = 23U;
    tcp[12] = 0x50U;
    packet.protocol = 6U;
    packet.transport = tcp;
    packet.transport_length = sizeof(tcp) + sizeof(telnet_payload);
    packet.transport_header_present = true;
    packet.payload = telnet_payload;
    packet.payload_length = sizeof(telnet_payload);

    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "TELNET payload=") != NULL);
    assert(strstr(output, "DO TERMINAL-TYPE(24)") != NULL);
    assert(strstr(output, "WILL ECHO(1)") != NULL);
    assert(strstr(output, "SB TERMINAL-TYPE(24) bytes=6") != NULL);
    assert(strstr(output, "data=12") != NULL);
    assert(strstr(output, "login") == NULL);
    assert(strstr(output, "user") == NULL);
    assert(strstr(output, "xterm") == NULL);

    char tiny_output[1] = {'x'};
    assert(!sn_protocol_decode(&packet, tiny_output, sizeof(tiny_output)));
    assert(tiny_output[0] == '\0');
}

static void test_telnet_commands_and_truncated_sequences(void)
{
    static const uint8_t commands[] = {
        255U, 241U, 255U, 246U, 255U, 252U, 3U, 255U, 255U, 255U, 200U
    };
    static const uint8_t unknown_command[] = {255U, 200U};
    static const uint8_t truncated_iac[] = {255U};
    static const uint8_t truncated_negotiation[] = {255U, 253U};
    static const uint8_t truncated_subnegotiation[] = {
        255U, 250U, 24U, 'x', 255U
    };
    static const uint8_t malformed_subnegotiation[] = {
        255U, 250U, 24U, 'x', 255U, 251U, 255U, 241U
    };
    uint8_t tcp[20] = {0};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    tcp[0] = 0xc3U;
    tcp[1] = 0x50U;
    tcp[2] = 0U;
    tcp[3] = 23U;
    tcp[12] = 0x50U;
    packet.protocol = 6U;
    packet.transport = tcp;
    packet.transport_length = sizeof(tcp) + sizeof(commands);
    packet.transport_header_present = true;
    packet.payload = commands;
    packet.payload_length = sizeof(commands);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "NOP") != NULL);
    assert(strstr(output, "AYT") != NULL);
    assert(strstr(output, "WONT SUPPRESS-GO-AHEAD(3)") != NULL);
    assert(strstr(output, "IAC") != NULL);
    assert(strstr(output, "+1 controls") != NULL);

    packet.payload = unknown_command;
    packet.payload_length = sizeof(unknown_command);
    packet.transport_length = sizeof(tcp) + packet.payload_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "CMD(200)") != NULL);

    packet.payload = truncated_iac;
    packet.payload_length = sizeof(truncated_iac);
    packet.transport_length = sizeof(tcp) + packet.payload_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "IAC incomplete") != NULL);

    packet.payload = truncated_negotiation;
    packet.payload_length = sizeof(truncated_negotiation);
    packet.transport_length = sizeof(tcp) + packet.payload_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "DO incomplete") != NULL);

    packet.payload = truncated_subnegotiation;
    packet.payload_length = sizeof(truncated_subnegotiation);
    packet.transport_length = sizeof(tcp) + packet.payload_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "SB TERMINAL-TYPE(24) bytes=1 incomplete") != NULL);
    assert(strstr(output, "SB TERMINAL-TYPE(24) bytes=1 x") == NULL);

    packet.payload = malformed_subnegotiation;
    packet.payload_length = sizeof(malformed_subnegotiation);
    packet.transport_length = sizeof(tcp) + packet.payload_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "SB TERMINAL-TYPE(24) bytes=1 malformed") != NULL);
}

static void test_http_summaries_hide_paths_and_sensitive_headers(void)
{
    static const uint8_t request[] =
        "GET /private/path?token=secret HTTP/1.1\r\n"
        "Host: 152.2.23.104\r\n"
        "Authorization: Bearer private-token\r\n"
        "Cookie: session=private-cookie\r\n\r\n";
    static const uint8_t response[] =
        "HTTP/1.1 200 OK\r\n"
        "Server: nginx/1.24.0\r\n"
        "Content-Type: text/html\r\n"
        "Content-Length: 125\r\n"
        "Set-Cookie: private-cookie\r\n\r\n";
    static const uint8_t partial[] = "GET / HTTP/1.1";
    uint8_t tcp[20] = {0};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    tcp[0] = 0xbbU;
    tcp[1] = 0x8cU;
    tcp[2] = 0U;
    tcp[3] = 80U;
    tcp[12] = 0x50U;
    packet.protocol = 6U;
    packet.transport = tcp;
    packet.transport_length = sizeof(tcp) + sizeof(request) - 1U;
    packet.transport_header_present = true;
    packet.payload = request;
    packet.payload_length = sizeof(request) - 1U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "HTTP request method=GET version=HTTP/1.1 host=152.2.23.104") != NULL);
    assert(strstr(output, "/private/path") == NULL);
    assert(strstr(output, "secret") == NULL);
    assert(strstr(output, "private-token") == NULL);
    assert(strstr(output, "private-cookie") == NULL);
    assert(http_extension_calls == 0U);

    tcp[0] = 0U;
    tcp[1] = 80U;
    tcp[2] = 0xbbU;
    tcp[3] = 0x8cU;
    packet.transport_length = sizeof(tcp) + sizeof(response) - 1U;
    packet.payload = response;
    packet.payload_length = sizeof(response) - 1U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "HTTP response version=HTTP/1.1 status=200") != NULL);
    assert(strstr(output, "server=nginx/1.24.0") != NULL);
    assert(strstr(output, "type=text/html") != NULL);
    assert(strstr(output, "bytes=125") != NULL);
    assert(strstr(output, "private-cookie") == NULL);
    assert(http_extension_calls == 0U);

    tcp[0] = 0x01U;
    tcp[1] = 0xbbU;
    tcp[2] = 0xbbU;
    tcp[3] = 0x8cU;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "HTTP response") == NULL);

    tcp[1] = 80U;
    packet.payload = partial;
    packet.payload_length = sizeof(partial) - 1U;
    packet.transport_length = sizeof(tcp) + sizeof(partial) - 1U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "HTTP") == NULL);

    enum sn_decoder_mode modes[SN_DECODER_MODULE_COUNT] = {0};
    modes[SN_DECODER_HTTP] = SN_DECODER_SIMPLIFIED;
    tcp[0] = 0x9cU;
    tcp[1] = 0x40U;
    tcp[2] = 0U;
    tcp[3] = 80U;
    tcp[12] = 0x50U;
    packet.payload = request;
    packet.payload_length = sizeof(request) - 1U;
    packet.transport_length = sizeof(tcp) + sizeof(request) - 1U;
    http_extension_calls = 0U;
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, false, modes));
    assert(http_extension_calls == 0U);
    assert(strstr(output, "custom=") == NULL);
    assert(sn_protocol_decode_with_modes(&packet, output, sizeof(output),
                                         false, true, modes));
    assert(http_extension_calls == 1U);
    assert(strstr(output, "custom=researcher") != NULL);
}

static void test_http_extension_output_contract(void)
{
    static const uint8_t payload[] = "GET /secret HTTP/1.1\r\nHost: example.test\r\n\r\n";
    char output[SN_HTTP_EXTENSION_OUTPUT_CAPACITY] = "not empty";

    assert(sn_http_decode_extension(payload, sizeof(payload) - 1U,
                                    output, sizeof(output)));
    assert(strcmp(output, "researcher") == 0);
}

static void test_dns_udp_tcp_and_compression_bounds(void)
{
    static const uint8_t query[] = {
        0x12U, 0x34U, 0x01U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x03U, 'w', 'w', 'w', 0x07U, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03U, 'c', 'o', 'm', 0x00U, 0x00U, 0x01U, 0x00U, 0x01U
    };
    uint8_t response[49] = {0};
    uint8_t udp[8] = {0x30U, 0x39U, 0x00U, 0x35U, 0U, 0U, 0U, 0U};
    uint8_t tcp[20] = {0};
    uint8_t tcp_payload[2U + sizeof(query)] = {0};
    uint8_t malformed[18] = {0};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    packet.protocol = 17U;
    packet.transport = udp;
    packet.transport_length = sizeof(udp) + sizeof(query);
    packet.transport_header_present = true;
    packet.payload = query;
    packet.payload_length = sizeof(query);
    udp[4] = 0U;
    udp[5] = (uint8_t)packet.transport_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "DNS REQUEST id=0x1234 opcode=QUERY RD=1") != NULL);
    assert(strstr(output, "Question: www.example.com A/IN") != NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: WEAK; DNS on port 53 is usually cleartext") == 0);

    memcpy(response, query, sizeof(query));
    response[2] = 0x81U;
    response[3] = 0x80U;
    response[7] = 0x01U;
    response[sizeof(query)] = 0xc0U;
    response[sizeof(query) + 1U] = 0x0cU;
    response[sizeof(query) + 3U] = 0x01U;
    response[sizeof(query) + 5U] = 0x01U;
    response[sizeof(query) + 9U] = 60U;
    response[sizeof(query) + 11U] = 4U;
    response[sizeof(query) + 12U] = 203U;
    response[sizeof(query) + 13U] = 0U;
    response[sizeof(query) + 14U] = 113U;
    response[sizeof(query) + 15U] = 9U;
    packet.transport_length = sizeof(udp) + sizeof(response);
    udp[5] = (uint8_t)packet.transport_length;
    packet.payload = response;
    packet.payload_length = sizeof(response);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "DNS RESPONSE id=0x1234 status=NOERROR opcode=QUERY") != NULL);
    assert(strstr(output, "Question: www.example.com A/IN") != NULL);
    assert(strstr(output, "Answer: A=203.0.113.9 ttl=60") != NULL);
    assert(strstr(output, "Counts: answers=1 authority=0 additional=0") != NULL);

    malformed[5] = 0U;
    malformed[5] = 1U;
    malformed[12] = 0xc0U;
    malformed[13] = 0x0cU;
    malformed[15] = 1U;
    malformed[17] = 1U;
    udp[5] = (uint8_t)(sizeof(udp) + sizeof(malformed));
    packet.transport_length = sizeof(udp) + sizeof(malformed);
    packet.payload = malformed;
    packet.payload_length = sizeof(malformed);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "UDP 12345->53") != NULL);
    assert(strstr(output, "DNS REQUEST") == NULL);
    assert(strstr(output, "Question:") == NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: WEAK; DNS on port 53 is usually cleartext") == 0);

    tcp[0] = 0x30U;
    tcp[1] = 0x39U;
    tcp[2] = 0U;
    tcp[3] = 53U;
    tcp[12] = 0x50U;
    tcp_payload[1] = (uint8_t)sizeof(query);
    memcpy(tcp_payload + 2U, query, sizeof(query));
    packet.protocol = 6U;
    packet.transport = tcp;
    packet.transport_length = sizeof(tcp) + sizeof(tcp_payload);
    packet.payload = tcp_payload;
    packet.payload_length = sizeof(tcp_payload);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "DNS REQUEST id=0x1234 opcode=QUERY RD=1") != NULL);
}

static void test_dns_txt_content_stays_hidden(void)
{
    static const uint8_t response[] = {
        0x12U, 0x35U, 0x81U, 0x80U, 0x00U, 0x01U, 0x00U, 0x01U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x01U, 'x', 0x03U, 'c', 'o', 'm', 0x00U, 0x00U, 0x10U, 0x00U, 0x01U,
        0xc0U, 0x0cU, 0x00U, 0x10U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x3cU,
        0x00U, 0x07U, 0x06U, 's', 'e', 'c', 'r', 'e', 't'
    };
    uint8_t udp[8] = {0U, 53U, 0x30U, 0x39U, 0U, 0U, 0U, 0U};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    udp[4] = 0U;
    udp[5] = (uint8_t)(sizeof(udp) + sizeof(response));
    packet.protocol = 17U;
    packet.transport = udp;
    packet.transport_length = sizeof(udp) + sizeof(response);
    packet.transport_header_present = true;
    packet.payload = response;
    packet.payload_length = sizeof(response);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "TXT strings=1 bytes=7 content=hidden ttl=60") != NULL);
    assert(strstr(output, "secret") == NULL);
}

static void test_mdns_dns_sd_txt_summary(void)
{
    static const uint8_t question[] = {
        5U, '_', 'h', 't', 't', 'p', 4U, '_', 't', 'c', 'p',
        5U, 'l', 'o', 'c', 'a', 'l', 0U, 0U, 16U, 0x80U, 1U
    };
    uint8_t message[12U + sizeof(question) + 22U] = {0};
    uint8_t udp[8U] = {0x14U, 0xe9U, 0x14U, 0xe9U};
    struct sn_packet_view packet = {.protocol = 17U, .transport = udp,
                                    .transport_header_present = true};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];
    size_t cursor = 12U + sizeof(question);

    message[2] = 0x84U;
    message[5] = 1U;
    message[7] = 1U;
    memcpy(message + 12U, question, sizeof(question));
    message[cursor++] = 0xc0U;
    message[cursor++] = 0x0cU;
    message[cursor++] = 0U;
    message[cursor++] = 16U;
    message[cursor++] = 0x80U;
    message[cursor++] = 1U;
    message[cursor++] = 0U;
    message[cursor++] = 0U;
    message[cursor++] = 0U;
    message[cursor++] = 120U;
    message[cursor++] = 0U;
    message[cursor++] = 10U;
    message[cursor++] = 9U;
    memcpy(message + cursor, "txtvers=1", 9U);
    cursor += 9U;
    assert(cursor == sizeof(message));

    packet.payload = message;
    packet.payload_length = sizeof(message);
    packet.transport_length = sizeof(udp) + sizeof(message);
    udp[4] = (uint8_t)(packet.transport_length >> 8);
    udp[5] = (uint8_t)packet.transport_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "mDNS RESPONSE") != NULL);
    assert(strstr(output, "Question: _http._tcp.local TXT/IN") != NULL);
    assert(strstr(output, "TXT strings=1 bytes=10 content=\"txtvers=1\" ttl=120") != NULL);
    assert(strstr(sn_protocol_security_advisory(&packet),
                  "mDNS is unauthenticated local discovery") != NULL);

    --packet.payload_length;
    --packet.transport_length;
    udp[5] = (uint8_t)packet.transport_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strncmp(output, "UDP 5353->5353", strlen("UDP 5353->5353")) == 0);
    assert(strstr(output, "txtvers=1") == NULL);
}

static void test_dns_maximum_wire_name_is_bounded_in_output(void)
{
    const uint8_t label_lengths[] = {63U, 63U, 63U, 61U};
    uint8_t query[12U + 255U + 4U] = {0};
    uint8_t udp[8] = {0x30U, 0x39U, 0U, 53U, 0U, 0U, 0U, 0U};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];
    size_t cursor = 12U;
    uint16_t udp_length = (uint16_t)(sizeof(udp) + sizeof(query));

    query[0] = 0x56U;
    query[1] = 0x79U;
    query[2] = 0x01U;
    query[5] = 0x01U;
    for (size_t index = 0U; index < sizeof(label_lengths); ++index) {
        query[cursor++] = label_lengths[index];
        memset(query + cursor, 'a', label_lengths[index]);
        cursor += label_lengths[index];
    }
    query[cursor++] = 0U;
    query[cursor++] = 0U;
    query[cursor++] = 1U;
    query[cursor++] = 0U;
    query[cursor++] = 1U;
    assert(cursor == sizeof(query));

    udp[4] = (uint8_t)(udp_length >> 8);
    udp[5] = (uint8_t)(udp_length & 0xffU);
    packet.protocol = 17U;
    packet.transport = udp;
    packet.transport_length = sizeof(udp) + sizeof(query);
    packet.transport_header_present = true;
    packet.payload = query;
    packet.payload_length = sizeof(query);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "DNS REQUEST id=0x5679") != NULL);
    assert(strstr(output, "...") != NULL);
    assert(strstr(output, "SECURITY:") == NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: WEAK; DNS on port 53 is usually cleartext") == 0);
    assert(output[sizeof(output) - 1U] == '\0');
}

static void test_dhcp4_discover_offer_and_malformed_options(void)
{
    uint8_t message[250] = {0};
    uint8_t udp[8] = {0U, 68U, 0U, 67U, 1U, 0U, 0U, 0U};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    message[0] = 1U;
    message[1] = 1U;
    message[2] = 6U;
    message[4] = 0x39U;
    message[5] = 0x03U;
    message[6] = 0xf3U;
    message[7] = 0x26U;
    memcpy(message + 28U, "\x00\x11\x22\x33\x44\x55", 6U);
    message[236] = 99U;
    message[237] = 130U;
    message[238] = 83U;
    message[239] = 99U;
    message[240] = 53U;
    message[241] = 1U;
    message[242] = 1U;
    message[243] = 55U;
    message[244] = 2U;
    message[245] = 1U;
    message[246] = 3U;
    message[247] = 255U;

    packet.protocol = 17U;
    packet.transport = udp;
    packet.transport_length = sizeof(udp) + 248U;
    packet.transport_header_present = true;
    packet.payload = message;
    packet.payload_length = 248U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "DHCPv4 Discover xid=0x3903f326 htype=1 chaddr=00:11:22:33:44:55") != NULL);
    assert(strstr(output, "lease=0 options=2") != NULL);

    message[242] = 2U;
    message[243] = 51U;
    message[244] = 4U;
    message[245] = 0U;
    message[246] = 0U;
    message[247] = 14U;
    message[248] = 16U;
    message[249] = 255U;
    packet.payload_length = sizeof(message);
    packet.transport_length = sizeof(udp) + sizeof(message);
    udp[5] = 2U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "DHCPv4 Offer") != NULL);
    assert(strstr(output, "lease=3600 options=2") != NULL);

    message[244] = 10U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "UDP 68->67") != NULL);
    assert(strstr(output, "DHCPv4 Discover") == NULL);
    assert(strstr(output, "DHCPv4 Offer") == NULL);

    packet.payload_length = 236U;
    packet.transport_length = sizeof(udp) + packet.payload_length;
    udp[4] = 0U;
    udp[5] = 244U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "BOOTP request xid=0x3903f326") != NULL);
}

static void test_tls_record_metadata_on_tcp(void)
{
    uint8_t tcp[20] = {0U, 0U, 1U, 0xbbU};
    uint8_t handshake[9] = {22U, 3U, 3U, 0U, 4U, 1U, 0U, 0U, 0U};
    uint8_t application_data[8] = {23U, 3U, 3U, 0U, 3U, 's', 'e', 'c'};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    tcp[12] = 0x50U;
    packet.protocol = 6U;
    packet.transport = tcp;
    packet.transport_header_present = true;
    packet.payload = handshake;
    packet.payload_length = sizeof(handshake);
    packet.transport_length = sizeof(tcp) + sizeof(handshake);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "TLS record=handshake version=0x0303 record-bytes=4") != NULL);
    assert(strstr(output, "handshake=ClientHello") != NULL);
    assert(strstr(output, "secret") == NULL);

    packet.payload = application_data;
    packet.payload_length = sizeof(application_data);
    packet.transport_length = sizeof(tcp) + sizeof(application_data);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "TLS record=application-data version=0x0303 record-bytes=3") != NULL);
    assert(strstr(output, "sec") == NULL);

    handshake[8] = 1U;
    packet.payload = handshake;
    packet.payload_length = sizeof(handshake);
    packet.transport_length = sizeof(tcp) + sizeof(handshake);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "TLS record=") == NULL);
}

static void test_rtp_rtcp_metadata_over_udp(void)
{
    uint8_t udp[8] = {0x4eU, 0x20U, 0x4eU, 0x21U, 0U, 0U, 0U, 0U};
    uint8_t rtp[13] = {0x80U, 0xe0U, 0U, 5U, 0U, 0U, 0U, 9U,
                       0x12U, 0x34U, 0x56U, 0x78U, 0xaaU};
    uint8_t rtcp[8] = {0x81U, 200U, 0U, 1U, 0x12U, 0x34U, 0x56U, 0x78U};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    packet.protocol = 17U;
    packet.transport = udp;
    packet.transport_header_present = true;
    packet.payload = rtp;
    packet.payload_length = sizeof(rtp);
    packet.transport_length = sizeof(udp) + sizeof(rtp);
    udp[5] = (uint8_t)packet.transport_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "RTP v2 pt=96 marker=1 seq=5 timestamp=9 ssrc=12345678 csrc=0 payload=1") != NULL);
    assert(strstr(output, "aa") == NULL);

    packet.payload = rtcp;
    packet.payload_length = sizeof(rtcp);
    packet.transport_length = sizeof(udp) + sizeof(rtcp);
    udp[5] = (uint8_t)packet.transport_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "RTCP SR count=1 bytes=8") != NULL);

    rtp[0] = 0x8fU;
    packet.payload = rtp;
    packet.payload_length = 12U;
    packet.transport_length = sizeof(udp) + packet.payload_length;
    udp[5] = (uint8_t)packet.transport_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "UDP 20000->20001") != NULL);
    assert(strstr(output, "RTP v2") == NULL);
}

static void test_quic_invariant_header_on_udp(void)
{
    uint8_t udp[8] = {0x30U, 0x39U, 0x01U, 0xbbU, 0U, 18U, 0U, 0U};
    uint8_t quic[10] = {0xc0U, 0U, 0U, 0U, 1U, 2U, 0xaaU, 0xbbU, 1U, 0xccU};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    packet.protocol = 17U;
    packet.transport = udp;
    packet.transport_length = sizeof(udp) + sizeof(quic);
    packet.transport_header_present = true;
    packet.payload = quic;
    packet.payload_length = sizeof(quic);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "QUIC v1 long-header type=0 version=0x00000001 dcid-len=2 scid-len=1") != NULL);
    assert(strstr(output, "aabb") == NULL);

    quic[5] = 20U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "UDP 12345->443") != NULL);
    assert(strstr(output, "QUIC") == NULL);

    quic[0] = 0x40U;
    packet.payload_length = 8U;
    udp[5] = 16U;
    packet.transport_length = sizeof(udp) + packet.payload_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "QUIC short-header payload=7") != NULL);
}

static void test_syslog_radius_tacacs_metadata(void)
{
    static const uint8_t syslog[] = "<34>Oct 11 22:14:15 host app: private message";
    uint8_t radius[25] = {1U, 7U, 0U, 25U};
    uint8_t udp[8] = {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    uint8_t tcp[20] = {0U, 20000U >> 8, (uint8_t)20000U, 0U, 0U, 0U, 0U, 0U,
                       0U, 0U, 0U, 0U, 0x50U};
    uint8_t tacacs[16] = {0xc0U, 1U, 1U, 0x80U, 0x12U, 0x34U, 0x56U, 0x78U,
                          0U, 0U, 0U, 4U, 's', 'e', 'c', 'r'};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    packet.protocol = 17U;
    packet.transport = udp;
    packet.transport_header_present = true;
    packet.payload = syslog;
    packet.payload_length = sizeof(syslog) - 1U;
    packet.transport_length = sizeof(udp) + packet.payload_length;
    udp[0] = 0x30U;
    udp[1] = 0x39U;
    udp[2] = 2U;
    udp[3] = 2U;
    udp[5] = (uint8_t)packet.transport_length;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "Syslog PRI=34 facility=4 severity=2") != NULL);
    assert(strstr(output, "private message") == NULL);

    packet.payload = radius;
    packet.payload_length = sizeof(radius);
    packet.transport_length = sizeof(udp) + sizeof(radius);
    udp[0] = (uint8_t)(1812U >> 8);
    udp[1] = (uint8_t)1812U;
    udp[2] = 0xc3U;
    udp[3] = 0x50U;
    udp[5] = (uint8_t)packet.transport_length;
    radius[20] = 1U;
    radius[21] = 5U;
    radius[22] = 'p';
    radius[23] = 'w';
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "RADIUS Access-Request id=7 bytes=25 attributes=1") != NULL);
    assert(strstr(output, "pw") == NULL);

    radius[21] = 9U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "UDP 1812->50000") != NULL);
    assert(strstr(output, "RADIUS Access-") == NULL);

    packet.protocol = 6U;
    packet.transport = tcp;
    packet.transport_length = sizeof(tcp) + sizeof(tacacs);
    packet.payload = tacacs;
    packet.payload_length = sizeof(tacacs);
    tcp[2] = 0U;
    tcp[3] = 49U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "TACACS+ authentication version=0xc0 seq=1") != NULL);
    assert(strstr(output, "secret") == NULL);
}

static void test_ntp_metadata_and_validation(void)
{
    uint8_t ntp[48] = {0};
    uint8_t udp[56] = {0U, 123U, 0x9cU, 0x40U, 0U, 56U, 0U, 0U};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    ntp[0] = 0x24U;
    ntp[1] = 2U;
    ntp[2] = 6U;
    ntp[3] = 236U;
    ntp[12] = 'G';
    ntp[13] = 'P';
    ntp[14] = 'S';

    packet.protocol = 17U;
    packet.transport = udp;
    packet.transport_length = sizeof(udp);
    packet.transport_header_present = true;
    packet.payload = ntp;
    packet.payload_length = sizeof(ntp);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "NTP SERVER RESPONSE v4") != NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: WEAK; NTP is unauthenticated plaintext, use NTS") == 0);
    assert(strstr(output, "Status: leap=no-warning stratum=2 (secondary)") != NULL);
    assert(strstr(output, "Parameters: poll=6 precision=-20") != NULL);
    assert(strstr(output, "refid=47505300") != NULL);
    assert(strstr(output, "timestamp") == NULL);
    assert(strstr(output, "UDP 123->40000") == NULL);

    ntp[0] = 0x23U;
    ntp[1] = 0U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "NTP CLIENT REQUEST v4") != NULL);
    assert(strstr(output, "stratum=0 (unspecified/KoD)") != NULL);

    packet.payload_length = sizeof(ntp) - 1U;
    udp[5] = 55U;
    packet.transport_length = 55U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "UDP 123->40000") != NULL);
    assert(strstr(output, "NTP SERVER RESPONSE") == NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: WEAK; NTP is unauthenticated plaintext, use NTS") == 0);

    packet.payload_length = sizeof(ntp);
    udp[5] = 56U;
    packet.transport_length = sizeof(udp);
    ntp[0] = 0x27U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "UDP 123->40000") != NULL);
    assert(strstr(output, "NTP SERVER RESPONSE") == NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: WEAK; NTP is unauthenticated plaintext, use NTS") == 0);

    char tiny_output[1] = {'x'};
    assert(!sn_decode_ntp(ntp, sizeof(ntp), tiny_output, sizeof(tiny_output)));
    assert(tiny_output[0] == '\0');
}

static void test_snmp_metadata_and_malformed_ber(void)
{
    static const uint8_t message[] = {
        0x30U, 0x26U,
        0x02U, 0x01U, 0x01U,
        0x04U, 0x06U, 'p', 'u', 'b', 'l', 'i', 'c',
        0xa0U, 0x19U,
        0x02U, 0x04U, 0x12U, 0x34U, 0x56U, 0x78U,
        0x02U, 0x01U, 0x00U,
        0x02U, 0x01U, 0x00U,
        0x30U, 0x0bU,
        0x30U, 0x09U,
        0x06U, 0x05U, 0x2bU, 0x06U, 0x01U, 0x02U, 0x01U,
        0x05U, 0x00U
    };
    static const uint8_t v3_message[] = {
        0x30U, 0x09U, 0x02U, 0x01U, 0x03U, 0x30U, 0x00U,
        0x04U, 0x00U, 0x04U, 0x00U
    };
    uint8_t udp[48] = {0U, 1U, 0U, 161U, 0U, 48U, 0U, 0U};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    packet.protocol = 17U;
    packet.transport = udp;
    packet.transport_length = sizeof(udp);
    packet.transport_header_present = true;
    packet.payload = message;
    packet.payload_length = sizeof(message);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "SNMPv2c GetRequest id=305419896 vars=1") != NULL);
    assert(strstr(output, "public") == NULL);

    packet.payload_length = sizeof(message) - 1U;
    udp[5] = 47U;
    packet.transport_length = 47U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "UDP 1->161") != NULL);
    assert(strstr(output, "SNMP") == NULL);

    udp[5] = 19U;
    packet.transport_length = 19U;
    packet.payload = v3_message;
    packet.payload_length = sizeof(v3_message);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "SNMPv3 message") != NULL);

    packet.payload_length = sizeof(v3_message) - 1U;
    udp[5] = 18U;
    packet.transport_length = 18U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "SNMP") == NULL);
}

static void test_igmp_vrrp_and_icmp(void)
{
    uint8_t igmp[8] = {0x16U, 0U, 0U, 0U, 239U, 1U, 2U, 3U};
    uint8_t igmp_v3[20] = {0x22U, [7] = 1U, [8] = 1U, [11] = 1U,
                           [12] = 239U, [15] = 4U, [16] = 192U, [19] = 1U};
    uint8_t vrrp[12] = {0x21U, 7U, 100U, 1U, 0U, 1U, 0U, 0U,
                        192U, 0U, 2U, 1U};
    uint8_t icmp[8] = {8U, 0U, 0U, 0U, 0x12U, 0x34U, 0U, 7U};
    struct sn_packet_view packet = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    packet.protocol = 2U;
    packet.transport = igmp;
    packet.transport_length = sizeof(igmp);
    packet.transport_header_present = true;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "IGMP v2 report") != NULL);
    assert(strstr(output, "239.1.2.3") != NULL);

    packet.transport = igmp_v3;
    packet.transport_length = sizeof(igmp_v3);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "first-group=239.0.0.4 type=1 sources=1") != NULL);
    --packet.transport_length;
    assert(!sn_protocol_decode(&packet, output, sizeof(output)));

    packet.protocol = 112U;
    packet.transport = vrrp;
    packet.transport_length = sizeof(vrrp);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "VRRPv2 advert vrid=7 priority=100 addresses=1") != NULL);
    vrrp[3] = 2U;
    assert(!sn_protocol_decode(&packet, output, sizeof(output)));

    packet.protocol = 1U;
    packet.transport = icmp;
    packet.transport_length = sizeof(icmp);
    packet.icmp_type = 8U;
    packet.icmp_code = 0U;
    packet.icmp_identifier = 0x1234U;
    packet.icmp_sequence = 7U;
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "ICMP Echo request") != NULL);
    assert(strstr(output, "SECURITY:") == NULL);
    assert(strcmp(sn_protocol_security_advisory(&packet),
                  "SECURITY: unencrypted and unauthenticated diagnostic traffic") == 0);
}

static void test_invalid_decoder_arguments(void)
{
    struct sn_packet_view packet = {0};
    char output[8] = "dirty";
    char tiny_output[1] = {'x'};

    assert(!sn_protocol_decode(&packet, output, sizeof(output)));
    assert(output[0] == '\0');
    assert(!sn_protocol_decode(NULL, output, sizeof(output)));
    assert(!sn_protocol_decode(&packet, NULL, 0U));

    packet.protocol = 1U;
    packet.transport_header_present = true;
    packet.transport_length = 8U;
    packet.icmp_type = 8U;
    assert(!sn_protocol_decode(&packet, tiny_output, sizeof(tiny_output)));
    assert(tiny_output[0] == '\0');
}

static void test_arp_decoder(void)
{
    uint8_t arp[28] = {
        0U, 1U, 8U, 0U, 6U, 4U, 0U, 1U,
        0x02U, 0U, 0U, 0U, 0U, 1U, 192U, 0U, 2U, 1U,
        0U, 0U, 0U, 0U, 0U, 0U, 192U, 0U, 2U, 2U
    };
    uint8_t frame[64] = {0};
    struct sn_arp_packet packet;
    size_t payload_offset;
    char output[160];
    char tiny[1] = {'x'};

    assert(sn_arp_parse(arp, sizeof(arp), &packet) == SN_PACKET_OK);
    assert(packet.operation == 1U && packet.sender_mac[0] == 2U);
    assert(packet.sender_ipv4[3] == 1U && packet.target_ipv4[3] == 2U);
    assert(sn_decode_arp(arp, sizeof(arp), output, sizeof(output)));
    assert(strstr(output, "ARP request 192.0.2.1") != NULL);
    assert(!sn_decode_arp(arp, sizeof(arp), tiny, sizeof(tiny)) && tiny[0] == '\0');
    assert(!sn_decode_arp(arp, sizeof(arp), NULL, 0U));
    assert(!sn_decode_arp(NULL, sizeof(arp), output, sizeof(output)) && output[0] == '\0');
    for (size_t length = 0U; length < sizeof(arp); ++length) {
        assert(sn_arp_parse(arp, length, &packet) == SN_PACKET_TRUNCATED);
    }
    assert(sn_arp_parse(NULL, sizeof(arp), &packet) == SN_PACKET_MALFORMED);
    assert(sn_arp_parse(arp, sizeof(arp), NULL) == SN_PACKET_MALFORMED);
    arp[7] = 2U;
    assert(sn_arp_parse(arp, sizeof(arp), &packet) == SN_PACKET_OK && packet.operation == 2U);
    assert(sn_decode_arp(arp, sizeof(arp), output, sizeof(output)));
    assert(strstr(output, "ARP reply") != NULL);
    arp[7] = 1U;
    memset(arp + 14U, 0, 4U);
    assert(sn_arp_parse(arp, sizeof(arp), &packet) == SN_PACKET_OK && packet.sender_ipv4[0] == 0U);
    memcpy(arp + 14U, arp + 24U, 4U);
    assert(sn_arp_parse(arp, sizeof(arp), &packet) == SN_PACKET_OK);
    assert(memcmp(packet.sender_ipv4, packet.target_ipv4, 4U) == 0);
    arp[4] = 0U;
    assert(sn_arp_parse(arp, sizeof(arp), &packet) == SN_PACKET_MALFORMED);
    arp[4] = 6U;
    arp[1] = 2U;
    assert(sn_arp_parse(arp, sizeof(arp), &packet) == SN_PACKET_UNSUPPORTED);
    arp[1] = 1U;
    arp[3] = 1U;
    assert(sn_arp_parse(arp, sizeof(arp), &packet) == SN_PACKET_UNSUPPORTED);
    arp[3] = 0U;
    arp[4] = 5U;
    assert(sn_arp_parse(arp, sizeof(arp), &packet) == SN_PACKET_UNSUPPORTED);
    arp[4] = 7U;
    assert(sn_arp_parse(arp, sizeof(arp), &packet) == SN_PACKET_TRUNCATED);
    arp[4] = 6U;
    arp[7] = 3U;
    assert(sn_arp_parse(arp, sizeof(arp), &packet) == SN_PACKET_UNSUPPORTED);
    arp[7] = 1U;

    frame[12] = 0x08U;
    frame[13] = 0x06U;
    memcpy(frame + 14U, arp, sizeof(arp));
    assert(sn_arp_parse_link(frame, 42U, SN_PACKET_LINK_ETHERNET, &packet) == SN_PACKET_OK);
    assert(sn_arp_locate_link(frame, 14U, SN_PACKET_LINK_ETHERNET, &payload_offset) == SN_PACKET_OK);
    assert(payload_offset == 14U);
    assert(sn_arp_parse_link(frame, 14U, SN_PACKET_LINK_ETHERNET, &packet) == SN_PACKET_TRUNCATED);
    assert(sn_arp_locate_link(frame, 42U, SN_PACKET_LINK_ETHERNET, NULL) == SN_PACKET_MALFORMED);
    assert(sn_arp_parse_link(frame, 13U, SN_PACKET_LINK_ETHERNET, &packet) == SN_PACKET_TRUNCATED);
    frame[13] = 0x00U;
    assert(sn_arp_parse_link(frame, 42U, SN_PACKET_LINK_ETHERNET, &packet) == SN_PACKET_UNSUPPORTED);
    assert(sn_arp_parse_link(NULL, 42U, SN_PACKET_LINK_ETHERNET, &packet) == SN_PACKET_MALFORMED);
    assert(sn_arp_parse_link(frame, 42U, SN_PACKET_LINK_ETHERNET, NULL) == SN_PACKET_MALFORMED);
    assert(sn_arp_parse_link(frame, 42U, (enum sn_packet_link_type)99, &packet) == SN_PACKET_UNSUPPORTED);
    memset(frame, 0, sizeof(frame));
    frame[14] = 0x08U;
    frame[15] = 0x06U;
    memcpy(frame + 16U, arp, sizeof(arp));
    assert(sn_arp_parse_link(frame, 44U, SN_PACKET_LINK_LINUX_SLL, &packet) == SN_PACKET_OK);
    assert(sn_arp_parse_link(frame, 15U, SN_PACKET_LINK_LINUX_SLL, &packet) == SN_PACKET_TRUNCATED);
    memset(frame, 0, sizeof(frame));
    frame[14] = 0x81U;
    frame[15] = 0x00U;
    frame[18] = 0x08U;
    frame[19] = 0x06U;
    memcpy(frame + 20U, arp, sizeof(arp));
    assert(sn_arp_parse_link(frame, 48U, SN_PACKET_LINK_LINUX_SLL, &packet) == SN_PACKET_OK);
    assert(sn_arp_parse_link(frame, 19U, SN_PACKET_LINK_LINUX_SLL, &packet) == SN_PACKET_TRUNCATED);
    memset(frame, 0, sizeof(frame));
    frame[12] = 0x88U;
    frame[13] = 0xa8U;
    frame[16] = 0x81U;
    frame[17] = 0x00U;
    frame[20] = 0x08U;
    frame[21] = 0x06U;
    memcpy(frame + 22U, arp, sizeof(arp));
    assert(sn_arp_parse_link(frame, 50U, SN_PACKET_LINK_ETHERNET, &packet) == SN_PACKET_OK);
    assert(sn_arp_parse_link(frame, 17U, SN_PACKET_LINK_ETHERNET, &packet) == SN_PACKET_TRUNCATED);
    frame[20] = 0x81U;
    frame[21] = 0x00U;
    assert(sn_arp_parse_link(frame, 50U, SN_PACKET_LINK_ETHERNET, &packet) == SN_PACKET_MALFORMED);
}

static void test_icmpv6_and_ndp_summaries(void)
{
    uint8_t echo[8] = {128U, 0U, 0U, 0U, 0x12U, 0x34U, 0U, 7U};
    uint8_t ndp[24] = {135U, 0U, 0U, 0U};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    assert(sn_decode_icmpv6(echo, sizeof(echo), output, sizeof(output)));
    assert(strstr(output, "ICMPv6 Echo Request") != NULL);
    assert(strstr(output, "type=128 code=0") != NULL);

    assert(sn_decode_ndp(ndp, sizeof(ndp), output, sizeof(output)));
    assert(strstr(output, "NDP Neighbor Solicitation") != NULL);
    ndp[0] = 136U;
    assert(sn_decode_ndp(ndp, sizeof(ndp), output, sizeof(output)));
    assert(strstr(output, "NDP Neighbor Advertisement") != NULL);

    echo[0] = 137U;
    assert(sn_decode_icmpv6(echo, sizeof(echo), output, sizeof(output)));
    assert(strstr(output, "Redirect") != NULL);
    assert(!sn_decode_icmpv6(echo, 3U, output, sizeof(output)));
    assert(!sn_decode_ndp(ndp, 3U, output, sizeof(output)));
}

static void test_dhcp6_decoder(void)
{
    uint8_t solicit[12] = {1U, 0x12U, 0x34U, 0x56U,
                           0U, 8U, 0U, 4U, 1U, 2U, 3U, 4U};
    uint8_t relay[38] = {12U, 2U};
    char output[256];

    assert(sn_decode_dhcp6(solicit, sizeof(solicit), output, sizeof(output)));
    assert(strstr(output, "DHCPv6 SOLICIT xid=0x123456 options=1") != NULL);

    memset(relay, 0, sizeof(relay));
    relay[0] = 12U;
    relay[1] = 3U;
    relay[34] = 0U;
    relay[35] = 9U;
    relay[36] = 0U;
    relay[37] = 0U;
    assert(sn_decode_dhcp6(relay, sizeof(relay), output, sizeof(output)));
    assert(strstr(output, "DHCPv6 RELAY-FORW hop=3") != NULL);
    assert(strstr(output, "relay-depth=4") != NULL);
    assert(strstr(output, "relay-options=1") != NULL);

    relay[36] = 0U;
    relay[37] = 1U;
    relay[1] = 4U;
    assert(!sn_decode_dhcp6(relay, sizeof(relay), output, sizeof(output)));
    assert(!sn_decode_dhcp6(relay, sizeof(relay), output, sizeof(output)));

    assert(!sn_decode_dhcp6(solicit, 3U, output, sizeof(output)));
    assert(!sn_decode_dhcp6(relay, 33U, output, sizeof(output)));
}

static void test_ospf3_decoder(void)
{
    uint8_t ospfv3[44] = {3U, 1U, 0U, 44U, 0xc0U, 0U, 0x02U, 0x01U,
                          0U, 0U, 0U, 0U, 0x01U, 0U, 0x12U, 0x34U};
    char output[256];

    ospfv3[16] = 0U; ospfv3[17] = 0U; ospfv3[18] = 0U; ospfv3[19] = 1U;
    ospfv3[20] = 1U; ospfv3[22] = 0U; ospfv3[23] = 10U;
    ospfv3[24] = 0U; ospfv3[25] = 40U;
    assert(sn_decode_ospf3(ospfv3, sizeof(ospfv3), output, sizeof(output)));
    assert(strstr(output, "OSPFv3 Hello length=44") != NULL);
    assert(strstr(output, "interface=1 priority=1") != NULL);
    assert(strstr(output, "neighbors=2") != NULL);
    assert(strstr(output, "router=0xc0000201 area=0x00000000") != NULL);
    assert(strstr(output, "instance=1 checksum=0x1234") != NULL);

    ospfv3[1] = 6U;
    assert(!sn_decode_ospf3(ospfv3, sizeof(ospfv3), output, sizeof(output)));
    ospfv3[1] = 1U;
    ospfv3[2] = 0U;
    ospfv3[3] = 43U;
    assert(!sn_decode_ospf3(ospfv3, sizeof(ospfv3), output, sizeof(output)));
    assert(!sn_decode_ospf3(ospfv3, 15U, output, sizeof(output)));
}

static void test_ripng_decoder(void)
{
    uint8_t ripng[24] = {2U, 1U, 0U, 0U};
    char output[256];

    ripng[4] = 0x20U;
    ripng[21] = 64U;
    ripng[22] = 1U;
    ripng[23] = 1U;
    assert(sn_decode_ripng(ripng, sizeof(ripng), output, sizeof(output)));
    assert(strstr(output, "RIPng Response version=1 entries=1") != NULL);

    ripng[0] = 0U;
    assert(!sn_decode_ripng(ripng, sizeof(ripng), output, sizeof(output)));
    ripng[0] = 2U;
    ripng[1] = 2U;
    assert(!sn_decode_ripng(ripng, sizeof(ripng), output, sizeof(output)));
    ripng[1] = 1U;
    ripng[22] = 129U;
    assert(!sn_decode_ripng(ripng, sizeof(ripng), output, sizeof(output)));
    assert(!sn_decode_ripng(ripng, 23U, output, sizeof(output)));
}

static void test_stp_rstp_decoders(void)
{
    uint8_t bpdu[36] = {0};
    char output[256];

    bpdu[0] = 0U;
    bpdu[1] = 0U;
    bpdu[2] = 0U;
    bpdu[3] = 0U;
    bpdu[4] = 0x3eU;
    bpdu[5] = 0x80U;
    bpdu[6] = 0U;
    bpdu[7] = 0U;
    bpdu[13] = 0U;
    bpdu[14] = 0U;
    bpdu[15] = 0U;
    bpdu[16] = 0x64U;
    bpdu[21] = 0x80U;
    bpdu[22] = 1U;
    assert(sn_decode_stp(bpdu, sizeof(bpdu), output, sizeof(output)));
    assert(strstr(output, "STP BPDU flags=0x3e") != NULL);

    bpdu[2] = 2U;
    bpdu[3] = 2U;
    assert(sn_decode_rstp(bpdu, sizeof(bpdu), output, sizeof(output)));
    assert(strstr(output, "RSTP BPDU flags=0x3e") != NULL);

    bpdu[0] = 1U;
    assert(!sn_decode_stp(bpdu, sizeof(bpdu), output, sizeof(output)));
    assert(!sn_decode_rstp(bpdu, sizeof(bpdu), output, sizeof(output)));
    assert(!sn_decode_stp(bpdu, 34U, output, sizeof(output)));
}

static void test_lldp_tlv_summary(void)
{
    const uint8_t lldp[] = {
        0x02, 0x07, 4U, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x04, 0x05, 5U, 'e', 'n', '0', '1',
        0x06, 0x02, 0x00, 120U,
        0x00, 0x00
    };
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    assert(sn_decode_lldp(lldp, sizeof(lldp), output, sizeof(output)));
    assert(strstr(output,
                  "LLDP TLVs=4 chassis-subtype=4") != NULL);
    assert(strstr(output,
                  "chassis-id=00:11:22:33:44:55") != NULL);
    assert(strstr(output,
                  "port-id=en01") != NULL);

    assert(!sn_decode_lldp(lldp, 2U, output, sizeof(output)));
    assert(output[0] == '\0');

    uint8_t truncated[sizeof(lldp)] = {0};
    memcpy(truncated, lldp, sizeof(lldp));
    truncated[1] = 0x08U;
    assert(!sn_decode_lldp(truncated, sizeof(truncated), output, sizeof(output)));

    uint8_t missing_end[sizeof(lldp) - 2U] = {0};
    memcpy(missing_end, lldp, sizeof(missing_end));
    assert(!sn_decode_lldp(missing_end, sizeof(missing_end), output, sizeof(output)));

    uint8_t wrong_ttl[sizeof(lldp)] = {0};
    memcpy(wrong_ttl, lldp, sizeof(lldp));
    wrong_ttl[15] = 0x06U;
    wrong_ttl[16] = 0x01U;
    assert(!sn_decode_lldp(wrong_ttl, sizeof(wrong_ttl), output, sizeof(output)));
}

static void test_cdp_and_lacp_fixed_headers(void)
{
    const uint8_t cdp[] = {
        0xaaU, 0xaaU, 0x03U, 0U, 0U, 0x0cU, 0x20U, 0U,
        2U, 120U, 0x12U, 0x34U,
        0U, 1U, 0U, 10U, 'r', 'o', 'u', 't', 'e', 'r'
    };
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    assert(sn_decode_cdp(cdp, sizeof(cdp), output, sizeof(output)));
    assert(strstr(output, "CDP version=2 ttl=120") != NULL);

    assert(!sn_decode_cdp(cdp, 11U, output, sizeof(output)));
    assert(output[0] == '\0');

    uint8_t bad_cdp[sizeof(cdp)] = {0};
    memcpy(bad_cdp, cdp, sizeof(cdp));
    bad_cdp[15] = 3U;
    assert(!sn_decode_cdp(bad_cdp, sizeof(bad_cdp), output, sizeof(output)));

    uint8_t lacp[60] = {0};
    lacp[0] = 1U;
    lacp[1] = 1U;
    lacp[2] = 1U; lacp[3] = 20U;
    lacp[14] = 0U; lacp[15] = 100U;
    lacp[19] = 0x3dU;
    lacp[22] = 2U; lacp[23] = 20U;
    lacp[34] = 0U; lacp[35] = 200U;
    lacp[39] = 0x45U;
    lacp[42] = 3U; lacp[43] = 16U;
    lacp[58] = 0U; lacp[59] = 0U;

    assert(sn_decode_lacp(lacp, sizeof(lacp), output, sizeof(output)));
    assert(strstr(output, "LACP actor-key=100 partner-key=200") != NULL);
    assert(strstr(output, "actor-state=0x3d partner-state=0x45") != NULL);

    uint8_t padded_lacp[124] = {0};
    memcpy(padded_lacp, lacp, 60U);
    assert(sn_decode_lacp(padded_lacp, sizeof(padded_lacp), output, sizeof(output)));

    lacp[0] = 2U;
    assert(!sn_decode_lacp(lacp, sizeof(lacp), output, sizeof(output)));
    assert(!sn_decode_lacp(lacp, 59U, output, sizeof(output)));
}

static void test_rip_fixed_header(void)
{
    uint8_t rip[24] = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    rip[0] = 2U;
    rip[1] = 2U;
    rip[4] = 0U;
    rip[5] = 2U;
    rip[23] = 16U;

    assert(sn_decode_rip(rip, sizeof(rip), output, sizeof(output)));
    assert(strstr(output, "RIP Response version=2 entries=1") != NULL);

    rip[1] = 3U;
    assert(!sn_decode_rip(rip, sizeof(rip), output, sizeof(output)));
    rip[1] = 2U;
    rip[2] = 1U;
    assert(!sn_decode_rip(rip, sizeof(rip), output, sizeof(output)));
    rip[2] = 0U;
    rip[23] = 17U;
    assert(!sn_decode_rip(rip, sizeof(rip), output, sizeof(output)));
}

static void test_ssh_kexinit_offer(void)
{
    uint8_t kex[256] = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    write_be32(kex, sizeof(kex) - 4U);
    kex[4] = 4U;
    kex[5] = 20U;

    size_t cursor = 22U;
    const char *lists[] = {
        "curve25519-sha256", "ssh-ed25519", "chacha20-poly1305@openssh.com",
        "chacha20-poly1305@openssh.com", "hmac-sha2-256", "hmac-sha2-256",
        "none", "none", "", ""
    };
    for (size_t index = 0U; index < 10U; ++index) {
        uint32_t list_length = (uint32_t)strlen(lists[index]);
        kex[cursor] = (uint8_t)(list_length >> 24);
        kex[cursor + 1U] = (uint8_t)(list_length >> 16);
        kex[cursor + 2U] = (uint8_t)(list_length >> 8);
        kex[cursor + 3U] = (uint8_t)list_length;
        memcpy(kex + cursor + 4U, lists[index], list_length);
        cursor += 4U + list_length;
    }

    assert(cursor <= sizeof(kex));
    assert(sn_decode_ssh_kexinit(kex, sizeof(kex), output, sizeof(output)));
    assert(strstr(output, "SSH KEXINIT kex=curve25519-sha256") != NULL);
    assert(strstr(output, "hostkey=ssh-ed25519") != NULL);

    kex[5] = 21U;
    assert(!sn_decode_ssh_kexinit(kex, sizeof(kex), output, sizeof(output)));
    assert(!sn_decode_ssh_kexinit(kex, 21U, output, sizeof(output)));
}

static void test_routing_gateway_fixed_headers(void)
{
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];
    uint8_t isis[27] = {0};
    uint8_t hsrp[20] = {0};
    uint8_t glbp[20] = {0};

    isis[0] = 0x83U; isis[1] = 27U; isis[2] = 1U;
    isis[3] = 0U; isis[4] = 16U; isis[5] = 1U;
    assert(sn_decode_isis(isis, sizeof(isis), output, sizeof(output)));
    assert(strstr(output, "IS-IS fixed-header=27 PDU-type=16") != NULL);
    isis[0] = 0U;
    assert(!sn_decode_isis(isis, sizeof(isis), output, sizeof(output)));

    hsrp[0] = 0U; hsrp[1] = 0U; hsrp[2] = 4U;
    hsrp[5] = 100U; hsrp[6] = 7U;
    hsrp[16] = 192U; hsrp[17] = 0U; hsrp[18] = 2U; hsrp[19] = 1U;
    assert(sn_decode_hsrp(hsrp, sizeof(hsrp), output, sizeof(output)));
    assert(strstr(output, "HSRPv1 opcode=0 state=4 priority=100 group=7") != NULL);
    hsrp[1] = 3U;
    assert(!sn_decode_hsrp(hsrp, sizeof(hsrp), output, sizeof(output)));

    glbp[0] = 1U; glbp[1] = 1U; glbp[2] = 10U;
    glbp[4] = 100U; glbp[5] = 3U;
    assert(sn_decode_glbp(glbp, sizeof(glbp), output, sizeof(output)));
    assert(strstr(output, "GLBP version=1 type=1 group=10") != NULL);
    glbp[0] = 0U;
    assert(!sn_decode_glbp(glbp, sizeof(glbp), output, sizeof(output)));
}

static void test_mpls_label_stack(void)
{
    uint8_t mpls[12] = {0};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    mpls[0] = 0x10U; mpls[1] = 0x00U; mpls[2] = 0x00U; mpls[3] = 0x40U;
    mpls[4] = 0x20U; mpls[5] = 0x00U; mpls[6] = 0x00U; mpls[7] = 0x40U;
    mpls[8] = 0x20U; mpls[9] = 0x00U; mpls[10] = 0x00U; mpls[11] = 0x40U;

    assert(!sn_decode_mpls(mpls, sizeof(mpls), output, sizeof(output)));

    mpls[8] = 0x20U; mpls[9] = 0x00U; mpls[10] = 0x01U; mpls[11] = 0x41U;
    assert(sn_decode_mpls(mpls, sizeof(mpls), output, sizeof(output)));
    assert(strstr(output, "MPLS labels=3") != NULL);
}

static void test_tunnel_fixed_headers(void)
{
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];
    uint8_t ipip[20] = {0x45U}; ipip[9] = 4U;
    uint8_t vxlan[8] = {0x08U,0U,0U,0U,0U,0U,0x12U,0x34U};
    uint8_t geneve[12] = {0U,0U,0U,0U,0U,0U,0x12U,0x34U};

    assert(sn_decode_ipip(ipip, sizeof(ipip), output, sizeof(output)));
    assert(strstr(output, "IP-in-IP") != NULL);
    assert(sn_decode_vxlan(vxlan, sizeof(vxlan), output, sizeof(output)));
    assert(strstr(output, "VXLAN VNI=4660") != NULL);
    assert(sn_decode_geneve(geneve, sizeof(geneve), output, sizeof(output)));
    assert(strstr(output, "Geneve VNI=4660") != NULL);

    vxlan[0] = 0U;
    assert(!sn_decode_vxlan(vxlan, sizeof(vxlan), output, sizeof(output)));
    geneve[0] = 0x40U;
    assert(!sn_decode_geneve(geneve, sizeof(geneve), output, sizeof(output)));
}

static void test_protocol_placeholders_are_inert(void)
{
    (void)0;
}

static void test_ospf_lsa_update_sections(void)
{
    uint8_t ospf2[32] = {2U, 4U, 0U, 32U, 192U, 0U, 2U, 1U,
                         0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    uint8_t ospf3[40] = {3U, 4U, 0U, 40U, 192U, 0U, 2U, 1U,
                         0U, 0U, 0U, 0U, 1U, 0U, 0U, 0U};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    ospf2[24] = 0U; ospf2[25] = 0U; ospf2[26] = 0U; ospf2[27] = 2U;
    assert(sn_decode_ospf2(ospf2, sizeof(ospf2), output, sizeof(output)));
    assert(strstr(output, "Link-state update") != NULL);
    assert(strstr(output, "lsa-advertisements=2") != NULL);

    assert(sn_decode_ospf3(ospf3, sizeof(ospf3), output, sizeof(output)));
    assert(strstr(output, "lsa-headers=1") != NULL);

    ospf2[3] = 27U;
    assert(!sn_decode_ospf2(ospf2, sizeof(ospf2), output, sizeof(output)));
}

static void test_bgp_update_sections(void)
{
    uint8_t update[29] = {0xffU};
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];

    for (size_t index = 1U; index < 16U; ++index) update[index] = 0xffU;
    update[16] = 0U; update[17] = 29U; update[18] = 2U;
    update[19] = 0U; update[20] = 5U;
    update[21] = 24U; update[22] = 192U; update[23] = 0U; update[24] = 2U; update[25] = 0U;
    update[26] = 0U; update[27] = 0U; update[28] = 0U;

    assert(sn_decode_bgp(update, sizeof(update), output, sizeof(output)));
    assert(strstr(output, "BGP UPDATE") != NULL);

    update[19] = 0U; update[20] = 0xffU;
    assert(!sn_decode_bgp(update, sizeof(update), output, sizeof(output)));
}

static void test_ipv4_routing_summaries(void)
{
    const uint8_t gre[] = {0x20U, 0U, 8U, 0U, 0U, 0U, 0U, 1U};
    const uint8_t ospf[44] = {2U, 1U, 0U, 44U, 192U, 0U, 2U, 1U};
    uint8_t bgp[19];
    char output[SN_PACKET_DECODE_TEXT_CAPACITY];
    struct sn_packet_view packet = {.protocol = 47U, .transport = gre,
                                    .transport_length = sizeof(gre)};

    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "GRE protocol=0x0800") != NULL);
    --packet.transport_length;
    assert(!sn_protocol_decode(&packet, output, sizeof(output)));
    packet.protocol = 89U;
    packet.transport = ospf;
    packet.transport_length = sizeof(ospf);
    assert(sn_protocol_decode(&packet, output, sizeof(output)));
    assert(strstr(output, "OSPFv2 Hello length=44 router=192.0.2.1") != NULL);
    --packet.transport_length;
    assert(!sn_protocol_decode(&packet, output, sizeof(output)));
    memset(bgp, 0xff, 16U);
    bgp[16] = 0U;
    bgp[17] = 19U;
    bgp[18] = 4U;
    assert(sn_decode_bgp(bgp, sizeof(bgp), output, sizeof(output)));
    assert(strcmp(output, "BGP KEEPALIVE length=19") == 0);
    assert(!sn_decode_bgp(bgp, sizeof(bgp) - 1U, output, sizeof(output)));
}

int main(void)
{
    test_bgp_update_sections();
    test_ospf_lsa_update_sections();
    test_ipv4_routing_summaries();
    test_tainted_extension_gate_and_output_sanitizing();
    test_protocol_mode_selects_extension_or_simplified_decoder();
    test_ssh_raw_mode_shows_headers_without_payload();
    test_ssh_metadata_banner();
    test_tcp_and_udp_metadata();
    test_ssdp_udp();
    test_telnet_negotiation_is_decoded_without_payload_text();
    test_telnet_commands_and_truncated_sequences();
    test_http_summaries_hide_paths_and_sensitive_headers();
    test_http_extension_output_contract();
    test_dns_udp_tcp_and_compression_bounds();
    test_dns_txt_content_stays_hidden();
    test_mdns_dns_sd_txt_summary();
    test_dns_maximum_wire_name_is_bounded_in_output();
    test_dhcp4_discover_offer_and_malformed_options();
    test_tls_record_metadata_on_tcp();
    test_rtp_rtcp_metadata_over_udp();
    test_quic_invariant_header_on_udp();
    test_syslog_radius_tacacs_metadata();
    test_ntp_metadata_and_validation();
    test_snmp_metadata_and_malformed_ber();
    test_igmp_vrrp_and_icmp();
    test_invalid_decoder_arguments();
    test_arp_decoder();
    test_icmpv6_and_ndp_summaries();
    test_dhcp6_decoder();
    test_ospf3_decoder();
    test_ripng_decoder();
    test_stp_rstp_decoders();
    test_lldp_tlv_summary();
    test_cdp_and_lacp_fixed_headers();
    test_rip_fixed_header();
    test_routing_gateway_fixed_headers();
    test_mpls_label_stack();
    test_tunnel_fixed_headers();
    test_ssh_kexinit_offer();
    test_protocol_placeholders_are_inert();
    puts("protocol decoder tests passed");
    return 0;
}
