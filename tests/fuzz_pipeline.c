#include "sniffit_ng/monitor.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define RECORD_HEADER_LENGTH 4U
#define MAX_PAYLOAD_LENGTH 1600U
#define ETHERNET_LENGTH 14U

/* Input is a sequence of records: mode, selector, 16-bit length, payload. */
enum frame_mode {
    RAW_ETHERNET,
    RAW_SLL,
    IPV4_UDP,
    IPV4_TCP,
    IPV4_ANY,
    IPV6_UDP,
    IPV6_TCP,
    IPV6_ANY,
    NON_IP,
    FRAME_MODE_COUNT
};

static const uint16_t ports[] = {
    22U, 23U, 49U, 53U, 67U, 68U, 80U, 123U, 161U, 162U, 179U, 443U, 514U, 520U, 521U, 546U,
    547U, 1812U, 1900U, 1985U, 3222U, 4789U, 5004U, 5005U, 5353U, 6081U, 8000U, 8080U
};

/* 802.3 length values select the LLC-encapsulated protocols. */
static const uint16_t ethertypes[] = {
    0x0806U, 0x8100U, 0x8809U, 0x8847U, 0x88a8U, 0x88ccU, 0x0040U, 0x0100U
};

static void write_be16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)(value & 0xffU);
}

static void write_ipv4_checksum(uint8_t *header)
{
    uint32_t sum = 0U;

    for (size_t offset = 0U; offset < 20U; offset += 2U) {
        sum += ((uint32_t)header[offset] << 8) | header[offset + 1U];
    }
    while ((sum >> 16) != 0U) {
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    write_be16(header + 10U, (uint16_t)~sum);
}

static size_t write_transport(uint8_t *transport, bool udp, uint8_t selector,
                              const uint8_t *payload, size_t length)
{
    size_t header_length = udp ? 8U : 20U;
    uint16_t port = ports[selector % (sizeof(ports) / sizeof(ports[0]))];

    write_be16(transport, (selector & 0x80U) != 0U ? port : 40000U);
    write_be16(transport + 2U, (selector & 0x80U) != 0U ? 40000U : port);
    if (udp) {
        write_be16(transport + 4U, (uint16_t)(header_length + length));
    } else {
        transport[12] = 0x50U;
        transport[13] = 0x18U;
    }
    memcpy(transport + header_length, payload, length);
    return header_length + length;
}

/* Exact-size allocations let AddressSanitizer see reads past the captured bytes. */
static uint8_t *build_frame(enum frame_mode mode, uint8_t selector, const uint8_t *payload,
                            size_t length, size_t *frame_length)
{
    uint8_t scratch[ETHERNET_LENGTH + 40U + 20U + MAX_PAYLOAD_LENGTH] = {0};
    uint8_t *ip = scratch + ETHERNET_LENGTH;
    size_t total;
    uint8_t *frame;

    memcpy(scratch, "\x01\x80\xc2\x00\x00\x00\x02\x00\x00\x00\x00", 11U);
    scratch[11] = selector;
    if (mode == RAW_ETHERNET || mode == RAW_SLL) {
        memcpy(scratch, payload, length);
        total = length;
    } else if (mode == NON_IP) {
        write_be16(scratch + 12U,
                   ethertypes[selector % (sizeof(ethertypes) / sizeof(ethertypes[0]))]);
        memcpy(ip, payload, length);
        total = ETHERNET_LENGTH + length;
    } else if (mode == IPV4_UDP || mode == IPV4_TCP || mode == IPV4_ANY) {
        size_t body;

        write_be16(scratch + 12U, 0x0800U);
        if (mode == IPV4_ANY) {
            memcpy(ip + 20U, payload, length);
            body = length;
        } else {
            body = write_transport(ip + 20U, mode == IPV4_UDP, selector, payload, length);
        }
        ip[0] = 0x45U;
        write_be16(ip + 2U, (uint16_t)(20U + body));
        ip[8] = 64U;
        ip[9] = mode == IPV4_UDP ? 17U : mode == IPV4_TCP ? 6U : selector;
        ip[12] = 192U;
        ip[14] = 2U;
        ip[15] = 1U;
        ip[16] = 198U;
        ip[17] = 51U;
        ip[18] = 100U;
        ip[19] = 2U;
        write_ipv4_checksum(ip);
        total = ETHERNET_LENGTH + 20U + body;
    } else {
        size_t body;

        write_be16(scratch + 12U, 0x86ddU);
        if (mode == IPV6_ANY) {
            memcpy(ip + 40U, payload, length);
            body = length;
        } else {
            body = write_transport(ip + 40U, mode == IPV6_UDP, selector, payload, length);
        }
        ip[0] = 0x60U;
        write_be16(ip + 4U, (uint16_t)body);
        ip[6] = mode == IPV6_UDP ? 17U : mode == IPV6_TCP ? 6U : selector;
        ip[7] = 255U;
        ip[8] = 0xfeU;
        ip[9] = 0x80U;
        ip[23] = 1U;
        ip[24] = 0xffU;
        ip[25] = 0x02U;
        ip[39] = 1U;
        total = ETHERNET_LENGTH + 40U + body;
    }

    frame = malloc(total > 0U ? total : 1U);
    if (frame != NULL) {
        memcpy(frame, scratch, total);
        *frame_length = total;
    }
    return frame;
}

typedef bool decoder_function(const uint8_t *bytes, size_t length, char *output,
                              size_t output_capacity);

/* Built and tested, but not yet called by the application. */
decoder_function sn_decode_arp, sn_decode_cdp, sn_decode_geneve, sn_decode_ipip,
    sn_decode_isis, sn_decode_lacp, sn_decode_lldp, sn_decode_mpls, sn_decode_rstp,
    sn_decode_stp, sn_decode_vxlan;

static decoder_function *const standalone_decoders[] = {
    sn_decode_arp, sn_decode_cdp, sn_decode_geneve, sn_decode_ipip, sn_decode_isis,
    sn_decode_lacp, sn_decode_lldp, sn_decode_mpls, sn_decode_rstp, sn_decode_stp,
    sn_decode_vxlan
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const enum sn_decoder_mode modes[SN_DECODER_MODULE_COUNT];
    static struct sn_monitor monitor;
    char text[SN_PACKET_DECODE_TEXT_CAPACITY];
    time_t seconds = 1000;
    size_t offset = 0U;

    if (size < RECORD_HEADER_LENGTH) {
        return 0;
    }
    for (size_t index = 0U;
         index < sizeof(standalone_decoders) / sizeof(standalone_decoders[0]); ++index) {
        (void)standalone_decoders[index](data, size, text, sizeof(text));
    }
    sn_monitor_init(&monitor, SN_FLOW_DEFAULT_IDLE_TIMEOUT_NS);
    (void)sn_monitor_set_hex_views(&monitor, true, true);
    (void)sn_monitor_set_all_full_decode(&monitor, true);
    sn_monitor_set_scan_decode(&monitor, (data[0] & 0x80U) != 0U);
    sn_monitor_set_payload_inspection(&monitor, true);
    sn_flow_table_set_nemesiis_detection(&monitor.flows, true);
    sn_monitor_set_decode_options(&monitor, true, true, modes);

    while (size - offset >= RECORD_HEADER_LENGTH) {
        enum frame_mode mode = (enum frame_mode)((data[offset] & 0x7fU) % FRAME_MODE_COUNT);
        uint8_t selector = data[offset + 1U];
        size_t length = ((size_t)data[offset + 2U] << 8) | data[offset + 3U];
        struct sn_capture_packet packet = {0};
        struct sn_monitor_event event;
        uint8_t *frame;

        offset += RECORD_HEADER_LENGTH;
        if (length > size - offset) {
            length = size - offset;
        }
        if (length > MAX_PAYLOAD_LENGTH) {
            length = MAX_PAYLOAD_LENGTH;
        }
        frame = build_frame(mode, selector, data + offset, length, &packet.captured_length);
        offset += length;
        if (frame == NULL) {
            break;
        }
        packet.data = frame;
        packet.wire_length = packet.captured_length;
        packet.link_type = mode == RAW_SLL ? SN_PACKET_LINK_LINUX_SLL : SN_PACKET_LINK_ETHERNET;
        packet.timestamp.tv_sec = seconds++;
        (void)sn_monitor_process(&monitor, &packet);
        while (sn_monitor_next_event(&monitor, &event)) {
        }
        free(frame);
    }
    sn_monitor_destroy(&monitor);
    return 0;
}
