#include "sniffit_ng/packet.h"

#include <string.h>

#define ETHERNET_HEADER_LENGTH 14U
#define LINUX_SLL_HEADER_LENGTH 16U
#define IPV4_MIN_HEADER_LENGTH 20U
#define IPV6_HEADER_LENGTH 40U
#define TCP_MIN_HEADER_LENGTH 20U
#define UDP_HEADER_LENGTH 8U
#define ICMP_MIN_HEADER_LENGTH 4U
#define IGMP_MIN_HEADER_LENGTH 8U
#define VRRP_MIN_HEADER_LENGTH 8U
#define IPV4_ETHERTYPE 0x0800U
#define IPV6_ETHERTYPE 0x86ddU
#define VLAN_ETHERTYPE 0x8100U
#define QINQ_ETHERTYPE 0x88a8U
#define PROVIDER_VLAN_ETHERTYPE 0x9100U

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

static bool is_vlan_ethertype(uint16_t ethertype)
{
    return ethertype == VLAN_ETHERTYPE ||
           ethertype == QINQ_ETHERTYPE ||
           ethertype == PROVIDER_VLAN_ETHERTYPE;
}

static bool ipv4_checksum_valid(const uint8_t *header, size_t header_length)
{
    uint32_t sum = 0;

    for (size_t offset = 0; offset < header_length; offset += 2) {
        sum += ((uint32_t)header[offset] << 8) | (uint32_t)header[offset + 1];
    }

    while ((sum >> 16) != 0U) {
        sum = (sum & 0xffffU) + (sum >> 16);
    }

    return sum == 0xffffU;
}

static enum sn_packet_result parse_ipv6_extension_headers(
    const uint8_t *packet_payload,
    size_t payload_length,
    uint8_t base_next_header,
    uint8_t *terminal_next_header,
    uint8_t *extension_header_count,
    bool *fragmented,
    bool *fragment_more,
    uint16_t *fragment_offset,
    uint32_t *fragment_identification,
    const uint8_t **transport,
    size_t *transport_length)
{
    const uint8_t *cursor = packet_payload;
    size_t remaining = payload_length;
    uint8_t next_header = base_next_header;

    *transport = packet_payload;
    *transport_length = payload_length;
    *terminal_next_header = next_header;
    *extension_header_count = 0U;
    *fragmented = false;
    *fragment_more = false;
    *fragment_offset = 0U;
    *fragment_identification = 0U;

    /* Options inside a multi-fragment datagram stay part of the data to reassemble. */
    while (next_header == 0U || next_header == 43U || next_header == 44U ||
           next_header == 51U ||
           (next_header == 60U &&
            (!*fragmented || (*fragment_offset == 0U && !*fragment_more)))) {
        size_t header_length;

        if (*extension_header_count == 8U) {
            return SN_PACKET_UNSUPPORTED;
        }
        if (remaining < 2U) {
            return SN_PACKET_TRUNCATED;
        }
        if (next_header == 44U) {
            uint16_t fragment_word;

            if (remaining < 8U) {
                return SN_PACKET_TRUNCATED;
            }
            fragment_word = read_be16(cursor + 2U);
            *fragmented = true;
            *fragment_more = (fragment_word & 0x0001U) != 0U;
            *fragment_offset = (uint16_t)(((uint32_t)(fragment_word & 0xfff8U) >> 3U) * 8U);
            *fragment_identification = ((uint32_t)cursor[4] << 24) |
                                       ((uint32_t)cursor[5] << 16) |
                                       ((uint32_t)cursor[6] << 8) |
                                       (uint32_t)cursor[7];
            next_header = cursor[0];
            header_length = 8U;
        } else if (next_header == 51U) {
            if (remaining < 12U) {
                return SN_PACKET_TRUNCATED;
            }
            header_length = (size_t)(cursor[1] + 2U) * 4U;
            if (header_length < 12U || header_length > remaining) {
                return SN_PACKET_MALFORMED;
            }
            next_header = cursor[0];
        } else {
            header_length = (size_t)(cursor[1] + 1U) * 8U;
            if (header_length < 8U || header_length > remaining) {
                return SN_PACKET_MALFORMED;
            }
            next_header = cursor[0];
        }

        ++*extension_header_count;
        cursor += header_length;
        remaining -= header_length;
    }

    *terminal_next_header = next_header;
    *transport = cursor;
    *transport_length = remaining;
    return SN_PACKET_OK;
}

enum sn_packet_result sn_packet_parse_ipv6(
    const uint8_t *captured,
    size_t captured_length,
    struct sn_ipv6_packet_view *view)
{
    size_t payload_length;

    if (view == NULL) {
        return SN_PACKET_MALFORMED;
    }
    *view = (struct sn_ipv6_packet_view){0};
    if (captured == NULL) {
        return SN_PACKET_MALFORMED;
    }
    if (captured_length < IPV6_HEADER_LENGTH) {
        return SN_PACKET_TRUNCATED;
    }
    if ((captured[0] >> 4) != 6U) {
        return SN_PACKET_MALFORMED;
    }

    payload_length = read_be16(captured + 4U);
    if (payload_length == 0U && captured[6] != 0U) {
        if (captured[6] == 59U) {
            memcpy(view->source_ipv6, captured + 8U, sizeof(view->source_ipv6));
            memcpy(view->destination_ipv6, captured + 24U, sizeof(view->destination_ipv6));
            view->traffic_class = (uint8_t)((captured[0] << 4) | (captured[1] >> 4));
            view->flow_label = ((uint32_t)(captured[1] & 0x0fU) << 16) |
                               ((uint32_t)captured[2] << 8) | captured[3];
            view->base_next_header = captured[6];
            view->next_header = captured[6];
            view->hop_limit = captured[7];
            view->ipv6_packet = captured;
            view->ipv6_packet_length = IPV6_HEADER_LENGTH;
            view->payload = captured + IPV6_HEADER_LENGTH;
            view->payload_length = 0U;
            view->transport = captured + IPV6_HEADER_LENGTH;
            view->transport_length = 0U;
            return SN_PACKET_OK;
        }
        return SN_PACKET_UNSUPPORTED;
    }
    if (payload_length > captured_length - IPV6_HEADER_LENGTH) {
        return SN_PACKET_TRUNCATED;
    }

    memcpy(view->source_ipv6, captured + 8U, sizeof(view->source_ipv6));
    memcpy(view->destination_ipv6, captured + 24U, sizeof(view->destination_ipv6));
    view->traffic_class = (uint8_t)((captured[0] << 4) | (captured[1] >> 4));
    view->flow_label = ((uint32_t)(captured[1] & 0x0fU) << 16) |
                       ((uint32_t)captured[2] << 8) | captured[3];
    view->base_next_header = captured[6];
    view->next_header = captured[6];
    view->hop_limit = captured[7];
    view->ipv6_packet = captured;
    view->ipv6_packet_length = IPV6_HEADER_LENGTH + payload_length;

    if (payload_length == 0U) {
        const uint8_t *hop = captured + IPV6_HEADER_LENGTH;
        size_t hop_length;
        size_t option_offset;
        bool jumbo_option = false;

        if (captured_length - IPV6_HEADER_LENGTH < 8U) {
            return SN_PACKET_TRUNCATED;
        }
        hop_length = (size_t)(hop[1] + 1U) * 8U;
        if (hop_length > captured_length - IPV6_HEADER_LENGTH) {
            return SN_PACKET_TRUNCATED;
        }
        option_offset = 2U;
        while (option_offset < hop_length) {
            uint8_t option_type = hop[option_offset];
            if (option_type == 0U) {
                ++option_offset;
                continue;
            }
            if (option_offset + 1U >= hop_length) {
                return SN_PACKET_TRUNCATED;
            }
            {
                size_t option_length = hop[option_offset + 1U];
                if (option_type == 0xc2U) {
                    if (option_length != 4U || option_offset + 6U > hop_length) {
                        return SN_PACKET_MALFORMED;
                    }
                    {
                        uint32_t jumbo_length = ((uint32_t)hop[option_offset + 2U] << 24) |
                                                ((uint32_t)hop[option_offset + 3U] << 16) |
                                                ((uint32_t)hop[option_offset + 4U] << 8) |
                                                (uint32_t)hop[option_offset + 5U];
                        if (jumbo_length <= 65535U) {
                            return SN_PACKET_MALFORMED;
                        }
                        view->jumbogram = true;
                        view->jumbo_payload_length = jumbo_length;
                        jumbo_option = true;
                    }
                }
                if (option_offset + 2U + option_length > hop_length) {
                    return SN_PACKET_TRUNCATED;
                }
                option_offset += 2U + option_length;
            }
        }
        if (!jumbo_option) {
            return SN_PACKET_MALFORMED;
        }
        view->ipv6_packet_length = IPV6_HEADER_LENGTH;
        view->payload = NULL;
        view->payload_length = 0U;
        return SN_PACKET_UNSUPPORTED;
    }

    {
        enum sn_packet_result extension_result = parse_ipv6_extension_headers(
            captured + IPV6_HEADER_LENGTH,
            payload_length,
            view->base_next_header,
            &view->next_header,
            &view->extension_header_count,
            &view->fragmented,
            &view->fragment_more,
            &view->fragment_offset,
            &view->fragment_identification,
            &view->transport,
            &view->transport_length);
        if (extension_result != SN_PACKET_OK) {
            return extension_result;
        }
    }

    view->payload = view->transport;
    view->payload_length = view->transport_length;

    if (view->fragmented && view->fragment_offset != 0U) {
        view->payload = view->transport;
        view->payload_length = view->transport_length;
    } else if (view->next_header == 6U) {
        size_t tcp_header_length;
        if (view->transport_length < TCP_MIN_HEADER_LENGTH) {
            return SN_PACKET_MALFORMED;
        }
        tcp_header_length = (size_t)(view->transport[12] >> 4) * 4U;
        if (tcp_header_length < TCP_MIN_HEADER_LENGTH || tcp_header_length > view->transport_length) {
            return SN_PACKET_MALFORMED;
        }
        view->source_port = read_be16(view->transport);
        view->destination_port = read_be16(view->transport + 2U);
        view->transport_header_present = true;
        view->payload = view->transport + tcp_header_length;
        view->payload_length = view->transport_length - tcp_header_length;
        view->transport_length = tcp_header_length;
    } else if (view->next_header == 58U) {
        if (view->transport_length < 4U) {
            return SN_PACKET_MALFORMED;
        }
        view->icmpv6_type = view->transport[0];
        view->icmpv6_code = view->transport[1];
        if (view->icmpv6_type == 128U || view->icmpv6_type == 129U) {
            if (view->transport_length < 8U) {
                return SN_PACKET_MALFORMED;
            }
            view->icmpv6_identifier = read_be16(view->transport + 4U);
            view->icmpv6_sequence = read_be16(view->transport + 6U);
            view->payload = view->transport + 8U;
            view->payload_length = view->transport_length - 8U;
        } else {
            view->payload = view->transport + 4U;
            view->payload_length = view->transport_length - 4U;
        }
        view->transport_header_present = true;
    } else if (view->next_header == 17U) {
        size_t udp_length;
        if (view->transport_length < UDP_HEADER_LENGTH) {
            return SN_PACKET_MALFORMED;
        }
        udp_length = read_be16(view->transport + 4U);
        if (udp_length < UDP_HEADER_LENGTH || udp_length > view->transport_length) {
            return SN_PACKET_MALFORMED;
        }
        view->source_port = read_be16(view->transport);
        view->destination_port = read_be16(view->transport + 2U);
        view->transport_header_present = true;
        view->transport_length = udp_length;
        view->payload = view->transport + UDP_HEADER_LENGTH;
        view->payload_length = udp_length - UDP_HEADER_LENGTH;
    }
    return SN_PACKET_OK;
}

enum sn_packet_result sn_packet_parse_link_non_ip(
    const uint8_t *captured,
    size_t captured_length,
    enum sn_packet_link_type link_type,
    struct sn_ethernet_packet_view *view)
{
    size_t network_offset;
    uint16_t ethertype;
    const uint8_t *payload;
    size_t payload_length;

    if (view == NULL) {
        return SN_PACKET_MALFORMED;
    }
    *view = (struct sn_ethernet_packet_view){0};
    if (captured == NULL) {
        return SN_PACKET_MALFORMED;
    }
    if (link_type == SN_PACKET_LINK_ETHERNET) {
        network_offset = ETHERNET_HEADER_LENGTH;
        if (captured_length < network_offset) {
            return SN_PACKET_TRUNCATED;
        }
        memcpy(view->destination_mac, captured, 6U);
        memcpy(view->source_mac, captured + 6U, 6U);
        ethertype = read_be16(captured + 12U);
        while (is_vlan_ethertype(ethertype)) {
            if (view->vlan_depth == 2U) {
                return SN_PACKET_MALFORMED;
            }
            if (captured_length - network_offset < 4U) {
                return SN_PACKET_TRUNCATED;
            }
            ethertype = read_be16(captured + network_offset + 2U);
            network_offset += 4U;
            ++view->vlan_depth;
        }
    } else if (link_type == SN_PACKET_LINK_LINUX_SLL) {
        network_offset = LINUX_SLL_HEADER_LENGTH;
        if (captured_length < network_offset) {
            return SN_PACKET_TRUNCATED;
        }
        ethertype = read_be16(captured + 14U);
    } else {
        return SN_PACKET_UNSUPPORTED;
    }

    view->ethertype = ethertype;
    payload = captured + network_offset;
    payload_length = captured_length - network_offset;
    view->payload = payload;
    view->payload_length = payload_length;

    if (ethertype == 0x0806U) {
        view->protocol = SN_NON_IP_ARP;
    } else if (ethertype == 0x88ccU) {
        view->protocol = SN_NON_IP_LLDP;
    } else if (ethertype == 0x8809U) {
        if (payload_length >= 1U && payload[0] == 1U) {
            view->protocol = SN_NON_IP_LACP;
        }
    } else if (payload_length >= 3U &&
               payload[0] == 0xfeU && payload[1] == 0xfeU && payload[2] == 0x03U) {
        view->protocol = SN_NON_IP_ISIS;
    } else if (payload_length >= 8U &&
               payload[0] == 0x42U && payload[1] == 0x42U && payload[2] == 0x03U) {
        view->protocol = payload[5] >= 2U ? SN_NON_IP_RSTP : SN_NON_IP_STP;
    } else if (payload_length >= 8U &&
               payload[0] == 0xaaU && payload[1] == 0xaaU && payload[2] == 0x03U &&
               payload[3] == 0U && payload[4] == 0U && payload[5] == 0x0cU &&
               read_be16(payload + 6U) == 0x2000U) {
        view->protocol = SN_NON_IP_CDP;
    }

    if (view->protocol == SN_NON_IP_UNKNOWN) {
        return SN_PACKET_UNSUPPORTED;
    }
    return SN_PACKET_OK;
}

enum sn_packet_result sn_packet_parse_link_ipv6(
    const uint8_t *captured,
    size_t captured_length,
    enum sn_packet_link_type link_type,
    struct sn_ipv6_packet_view *view)
{
    size_t network_offset;
    size_t protocol_offset;
    uint16_t ethertype;

    if (view == NULL) {
        return SN_PACKET_MALFORMED;
    }
    *view = (struct sn_ipv6_packet_view){0};
    if (captured == NULL) {
        return SN_PACKET_MALFORMED;
    }
    if (link_type == SN_PACKET_LINK_ETHERNET) {
        network_offset = ETHERNET_HEADER_LENGTH;
        protocol_offset = 12U;
    } else if (link_type == SN_PACKET_LINK_LINUX_SLL) {
        network_offset = LINUX_SLL_HEADER_LENGTH;
        protocol_offset = 14U;
    } else {
        return SN_PACKET_UNSUPPORTED;
    }
    if (captured_length < network_offset) {
        return SN_PACKET_TRUNCATED;
    }

    ethertype = read_be16(captured + protocol_offset);
    for (size_t vlan_depth = 0U; is_vlan_ethertype(ethertype); ++vlan_depth) {
        if (vlan_depth == 2U) {
            return SN_PACKET_MALFORMED;
        }
        if (captured_length - network_offset < 4U) {
            return SN_PACKET_TRUNCATED;
        }
        ethertype = read_be16(captured + network_offset + 2U);
        network_offset += 4U;
    }
    if (ethertype != IPV6_ETHERTYPE) {
        return SN_PACKET_UNSUPPORTED;
    }
    return sn_packet_parse_ipv6(captured + network_offset,
                                captured_length - network_offset, view);
}

enum sn_packet_result sn_packet_parse_ethernet_ipv4(
    const uint8_t *captured,
    size_t captured_length,
    struct sn_packet_view *view)
{
    return sn_packet_parse_link_ipv4(captured, captured_length,
                                     SN_PACKET_LINK_ETHERNET, view);
}

enum sn_packet_result sn_packet_parse_link_ipv4(
    const uint8_t *captured,
    size_t captured_length,
    enum sn_packet_link_type link_type,
    struct sn_packet_view *view)
{
    size_t network_offset;
    size_t protocol_offset;
    uint16_t ethertype;
    const uint8_t *ip;
    size_t ip_header_length;
    size_t ip_total_length;
    size_t ip_payload_length;
    uint16_t fragment_field;

    if (view == NULL) {
        return SN_PACKET_MALFORMED;
    }
    *view = (struct sn_packet_view){0};
    if (captured == NULL) {
        return SN_PACKET_MALFORMED;
    }
    if (link_type == SN_PACKET_LINK_ETHERNET) {
        network_offset = ETHERNET_HEADER_LENGTH;
        protocol_offset = 12U;
    } else if (link_type == SN_PACKET_LINK_LINUX_SLL) {
        network_offset = LINUX_SLL_HEADER_LENGTH;
        protocol_offset = 14U;
    } else {
        return SN_PACKET_UNSUPPORTED;
    }
    if (captured_length < network_offset) {
        return SN_PACKET_TRUNCATED;
    }

    ethertype = read_be16(captured + protocol_offset);
    for (size_t vlan_depth = 0; is_vlan_ethertype(ethertype); ++vlan_depth) {
        if (vlan_depth == 2U) {
            return SN_PACKET_MALFORMED;
        }
        if (captured_length - network_offset < 4U) {
            return SN_PACKET_TRUNCATED;
        }
        ethertype = read_be16(captured + network_offset + 2U);
        network_offset += 4U;
    }
    if (ethertype != IPV4_ETHERTYPE) {
        return SN_PACKET_UNSUPPORTED;
    }
    if (captured_length - network_offset < IPV4_MIN_HEADER_LENGTH) {
        return SN_PACKET_TRUNCATED;
    }

    ip = captured + network_offset;
    if ((ip[0] >> 4) != 4U) {
        return SN_PACKET_MALFORMED;
    }
    ip_header_length = (size_t)(ip[0] & 0x0fU) * 4U;
    if (ip_header_length < IPV4_MIN_HEADER_LENGTH) {
        return SN_PACKET_MALFORMED;
    }
    if (captured_length - network_offset < ip_header_length) {
        return SN_PACKET_TRUNCATED;
    }

    ip_total_length = read_be16(ip + 2U);
    if (ip_total_length < ip_header_length) {
        return SN_PACKET_MALFORMED;
    }
    if (ip_total_length > captured_length - network_offset) {
        return SN_PACKET_TRUNCATED;
    }

    view->ipv4_packet = ip;
    view->ipv4_packet_length = ip_total_length;
    memcpy(view->source_ipv4, ip + 12U, sizeof(view->source_ipv4));
    memcpy(view->destination_ipv4, ip + 16U, sizeof(view->destination_ipv4));
    view->protocol = ip[9];
    view->ipv4_header_length = ip_header_length;
    view->ipv4_total_length = ip_total_length;
    view->ipv4_checksum_valid = ipv4_checksum_valid(ip, ip_header_length);

    fragment_field = read_be16(ip + 6U);
    view->fragment_offset = (uint16_t)(fragment_field & 0x1fffU);
    view->more_fragments = (fragment_field & 0x2000U) != 0U;

    ip_payload_length = ip_total_length - ip_header_length;
    view->transport = ip + ip_header_length;
    view->transport_length = ip_payload_length;
    view->payload = view->transport;
    view->payload_length = ip_payload_length;

    if (view->fragment_offset != 0U) {
        return SN_PACKET_OK;
    }

    switch (view->protocol) {
    case 6U: {
        size_t tcp_header_length;

        if (ip_payload_length < TCP_MIN_HEADER_LENGTH) {
            return SN_PACKET_MALFORMED;
        }
        tcp_header_length = (size_t)(view->transport[12] >> 4) * 4U;
        if (tcp_header_length < TCP_MIN_HEADER_LENGTH ||
            tcp_header_length > ip_payload_length) {
            return SN_PACKET_MALFORMED;
        }
        view->payload = view->transport + tcp_header_length;
        view->payload_length = ip_payload_length - tcp_header_length;
        view->transport_header_present = true;
        return SN_PACKET_OK;
    }
    case 17U: {
        size_t udp_length;

        if (ip_payload_length < UDP_HEADER_LENGTH) {
            return SN_PACKET_MALFORMED;
        }
        udp_length = read_be16(view->transport + 4U);
        if (udp_length < UDP_HEADER_LENGTH || udp_length > ip_payload_length) {
            return SN_PACKET_MALFORMED;
        }
        view->transport_length = udp_length;
        view->payload = view->transport + UDP_HEADER_LENGTH;
        view->payload_length = udp_length - UDP_HEADER_LENGTH;
        view->transport_header_present = true;
        return SN_PACKET_OK;
    }
    case 1U:
        if (ip_payload_length < ICMP_MIN_HEADER_LENGTH) {
            return SN_PACKET_MALFORMED;
        }
        view->icmp_type = view->transport[0];
        view->icmp_code = view->transport[1];
        if (view->icmp_type == 0U || view->icmp_type == 8U) {
            if (ip_payload_length < 8U) {
                return SN_PACKET_MALFORMED;
            }
            view->icmp_identifier = read_be16(view->transport + 4U);
            view->icmp_sequence = read_be16(view->transport + 6U);
            view->payload = view->transport + 8U;
            view->payload_length = ip_payload_length - 8U;
        } else {
            view->payload = view->transport + ICMP_MIN_HEADER_LENGTH;
            view->payload_length = ip_payload_length - ICMP_MIN_HEADER_LENGTH;
        }
        view->transport_header_present = true;
        return SN_PACKET_OK;
    case 2U:
        if (ip_payload_length < IGMP_MIN_HEADER_LENGTH) {
            return SN_PACKET_MALFORMED;
        }
        view->payload = view->transport + IGMP_MIN_HEADER_LENGTH;
        view->payload_length = ip_payload_length - IGMP_MIN_HEADER_LENGTH;
        view->transport_header_present = true;
        return SN_PACKET_OK;
    case 112U: {
        uint8_t version;
        uint8_t packet_type;
        size_t address_count;
        size_t header_length;

        if (ip_payload_length < VRRP_MIN_HEADER_LENGTH) {
            return SN_PACKET_MALFORMED;
        }
        version = (uint8_t)(view->transport[0] >> 4);
        packet_type = (uint8_t)(view->transport[0] & 0x0fU);
        address_count = view->transport[3];
        header_length = VRRP_MIN_HEADER_LENGTH + address_count * 4U;
        if ((version != 2U && version != 3U) || packet_type != 1U ||
            header_length > ip_payload_length) {
            return SN_PACKET_MALFORMED;
        }
        view->payload = view->transport + header_length;
        view->payload_length = ip_payload_length - header_length;
        view->transport_header_present = true;
        return SN_PACKET_OK;
    }
    case 47U:
    case 89U:
        return SN_PACKET_OK;
    default:
        return SN_PACKET_UNSUPPORTED;
    }
}
