#ifndef SNIFFIT_NG_TEST_SCAN_FRAMES_H
#define SNIFFIT_NG_TEST_SCAN_FRAMES_H

#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define SCAN_FRAME_CAPACITY 256U
#define SCAN_ETHERNET_LENGTH 14U
#define SCAN_IPV4_LENGTH 20U

static inline void scan_write_be16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

struct scan_ip_spec {
    uint8_t source[4];
    uint8_t destination[4];
    uint8_t ttl;
    uint16_t ip_id;
    bool dont_fragment;
    uint16_t fragment_offset;
};

static inline size_t scan_build_frame(uint8_t *frame, const struct scan_ip_spec *ip_spec,
                                      uint8_t protocol, const uint8_t *transport,
                                      size_t transport_length)
{
    uint8_t *ip = frame + SCAN_ETHERNET_LENGTH;
    uint32_t sum = 0U;
    uint16_t fragment = (uint16_t)((ip_spec->dont_fragment ? 0x4000U : 0U) |
                                   (ip_spec->fragment_offset & 0x1fffU));

    assert(SCAN_ETHERNET_LENGTH + SCAN_IPV4_LENGTH + transport_length <= SCAN_FRAME_CAPACITY);
    memset(frame, 0, SCAN_ETHERNET_LENGTH + SCAN_IPV4_LENGTH);
    memcpy(frame, "\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01", 12U);
    scan_write_be16(frame + 12U, 0x0800U);
    ip[0] = 0x45U;
    scan_write_be16(ip + 2U, (uint16_t)(SCAN_IPV4_LENGTH + transport_length));
    scan_write_be16(ip + 4U, ip_spec->ip_id);
    scan_write_be16(ip + 6U, fragment);
    ip[8] = ip_spec->ttl;
    ip[9] = protocol;
    memcpy(ip + 12U, ip_spec->source, 4U);
    memcpy(ip + 16U, ip_spec->destination, 4U);
    for (size_t index = 0U; index < SCAN_IPV4_LENGTH; index += 2U) {
        sum += ((uint32_t)ip[index] << 8) | ip[index + 1U];
    }
    while ((sum >> 16) != 0U) {
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    scan_write_be16(ip + 10U, (uint16_t)~sum);
    memcpy(ip + SCAN_IPV4_LENGTH, transport, transport_length);
    return SCAN_ETHERNET_LENGTH + SCAN_IPV4_LENGTH + transport_length;
}

static inline size_t scan_build_tcp(uint8_t *tcp, uint16_t source_port, uint16_t destination_port,
                                    uint8_t flags, uint16_t window, const uint8_t *options,
                                    size_t options_length, size_t payload_length)
{
    size_t header_length = 20U + options_length;

    assert(options_length % 4U == 0U && header_length <= 60U);
    memset(tcp, 0, header_length + payload_length);
    scan_write_be16(tcp, source_port);
    scan_write_be16(tcp + 2U, destination_port);
    tcp[4] = 0x12U;
    tcp[5] = 0x34U;
    tcp[6] = 0x56U;
    tcp[7] = 0x78U;
    tcp[12] = (uint8_t)((header_length / 4U) << 4);
    tcp[13] = flags;
    scan_write_be16(tcp + 14U, window);
    if (options_length > 0U) {
        memcpy(tcp + 20U, options, options_length);
    }
    for (size_t index = 0U; index < payload_length; ++index) {
        tcp[header_length + index] = (uint8_t)('a' + index % 26U);
    }
    return header_length + payload_length;
}

static inline size_t scan_build_icmp_echo(uint8_t *icmp, uint8_t type, uint16_t identifier,
                                          uint16_t sequence, size_t payload_length)
{
    memset(icmp, 0, 8U + payload_length);
    icmp[0] = type;
    scan_write_be16(icmp + 4U, identifier);
    scan_write_be16(icmp + 6U, sequence);
    return 8U + payload_length;
}

static inline size_t scan_build_udp(uint8_t *udp, uint16_t source_port,
                                    uint16_t destination_port, size_t payload_length)
{
    memset(udp, 0, 8U + payload_length);
    scan_write_be16(udp, source_port);
    scan_write_be16(udp + 2U, destination_port);
    scan_write_be16(udp + 4U, (uint16_t)(8U + payload_length));
    return 8U + payload_length;
}

/* Linux-style SYN options: MSS 1460, SACK permitted, timestamps, NOP, window scale 7. */
static const uint8_t scan_linux_syn_options[20] = {
    0x02U, 0x04U, 0x05U, 0xb4U, 0x04U, 0x02U, 0x08U, 0x0aU, 0x00U, 0x00U,
    0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, 0x03U, 0x03U, 0x07U,
};

static const uint8_t scan_mss_only_options[4] = {0x02U, 0x04U, 0x05U, 0xb4U};

#endif
