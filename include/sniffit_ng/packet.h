#ifndef SNIFFIT_NG_PACKET_H
#define SNIFFIT_NG_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum sn_packet_result {
    SN_PACKET_OK,
    SN_PACKET_UNSUPPORTED,
    SN_PACKET_TRUNCATED,
    SN_PACKET_MALFORMED
};

enum sn_packet_link_type {
    SN_PACKET_LINK_ETHERNET,
    SN_PACKET_LINK_LINUX_SLL
};

enum sn_non_ip_protocol {
    SN_NON_IP_UNKNOWN,
    SN_NON_IP_ARP,
    SN_NON_IP_LLDP,
    SN_NON_IP_STP,
    SN_NON_IP_RSTP,
    SN_NON_IP_LACP,
    SN_NON_IP_CDP,
    SN_NON_IP_ISIS
};

struct sn_ethernet_packet_view {
    uint8_t source_mac[6];
    uint8_t destination_mac[6];
    uint16_t ethertype;
    uint8_t vlan_depth;
    enum sn_non_ip_protocol protocol;
    const uint8_t *payload;
    size_t payload_length;
};

struct sn_packet_view {
    uint8_t source_ipv4[4];
    uint8_t destination_ipv4[4];
    uint8_t protocol;
    uint8_t icmp_type;
    uint8_t icmp_code;
    uint16_t icmp_identifier;
    uint16_t icmp_sequence;
    uint16_t fragment_offset;
    bool more_fragments;
    bool transport_header_present;
    bool ipv4_checksum_valid;
    const uint8_t *ipv4_packet;
    size_t ipv4_packet_length;
    size_t ipv4_header_length;
    size_t ipv4_total_length;
    const uint8_t *transport;
    size_t transport_length;
    const uint8_t *payload;
    size_t payload_length;
};

struct sn_ipv6_packet_view {
    uint8_t source_ipv6[16];
    uint8_t destination_ipv6[16];
    uint8_t traffic_class;
    uint32_t flow_label;
    uint8_t base_next_header;
    uint8_t next_header;
    uint8_t hop_limit;
    uint8_t extension_header_count;
    bool jumbogram;
    uint32_t jumbo_payload_length;
    bool fragmented;
    bool fragment_more;
    uint16_t fragment_offset;
    uint32_t fragment_identification;
    uint8_t icmpv6_type;
    uint8_t icmpv6_code;
    uint16_t icmpv6_identifier;
    uint16_t icmpv6_sequence;
    uint16_t source_port;
    uint16_t destination_port;
    bool transport_header_present;
    const uint8_t *transport;
    size_t transport_length;
    const uint8_t *ipv6_packet;
    size_t ipv6_packet_length;
    const uint8_t *payload;
    size_t payload_length;
};

enum sn_packet_result sn_packet_parse_ipv6(
    const uint8_t *captured,
    size_t captured_length,
    struct sn_ipv6_packet_view *view);

enum sn_packet_result sn_packet_parse_link_non_ip(
    const uint8_t *captured,
    size_t captured_length,
    enum sn_packet_link_type link_type,
    struct sn_ethernet_packet_view *view);

enum sn_packet_result sn_packet_parse_link_ipv6(
    const uint8_t *captured,
    size_t captured_length,
    enum sn_packet_link_type link_type,
    struct sn_ipv6_packet_view *view);

enum sn_packet_result sn_packet_parse_ethernet_ipv4(
    const uint8_t *captured,
    size_t captured_length,
    struct sn_packet_view *view);

enum sn_packet_result sn_packet_parse_link_ipv4(
    const uint8_t *captured,
    size_t captured_length,
    enum sn_packet_link_type link_type,
    struct sn_packet_view *view);

#endif
