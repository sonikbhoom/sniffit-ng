#ifndef SNIFFIT_NG_PROTOCOL_DECODE_INTERNAL_H
#define SNIFFIT_NG_PROTOCOL_DECODE_INTERNAL_H
#include "sniffit_ng/packet.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool sn_decode_bgp(const uint8_t *bytes, size_t length, char *output, size_t output_capacity);
bool sn_decode_ospf2(const uint8_t *bytes, size_t length, char *output, size_t output_capacity);
bool sn_decode_ospf3(const uint8_t *bytes, size_t length, char *output, size_t output_capacity);
bool sn_decode_gre(const uint8_t *bytes, size_t length, char *output, size_t output_capacity);

static inline bool sn_decode_result_fits(int formatted_length, size_t output_capacity)
{
    return formatted_length >= 0 && (size_t)formatted_length < output_capacity;
}

bool sn_decode_icmp(const struct sn_packet_view *packet,
                    char *output,
                    size_t output_capacity);
bool sn_decode_tcp(const struct sn_packet_view *packet,
                   char *output,
                   size_t output_capacity,
                   bool tainted_extensions);
bool sn_decode_telnet(const uint8_t *bytes,
                      size_t length,
                      char *output,
                      size_t output_capacity);
bool sn_decode_ssh_raw_headers(const struct sn_packet_view *packet,
                               char *output,
                               size_t output_capacity);
bool sn_decode_ssh_metadata(const uint8_t *bytes,
                            size_t length,
                            char *output,
                            size_t output_capacity);
bool sn_decode_ssh_kexinit(const uint8_t *bytes,
                           size_t length,
                           char *output,
                           size_t output_capacity);
bool sn_decode_http(const uint8_t *bytes,
                    size_t length,
                    char *output,
                    size_t output_capacity,
                    bool tainted_extensions);
bool sn_decode_udp(const struct sn_packet_view *packet,
                   char *output,
                   size_t output_capacity);
bool sn_decode_ssdp(const uint8_t *bytes, size_t length, char *output, size_t capacity);
bool sn_decode_igmp(const struct sn_packet_view *packet,
                    char *output,
                    size_t output_capacity);
bool sn_decode_vrrp(const struct sn_packet_view *packet,
                    char *output,
                    size_t output_capacity);
bool sn_decode_snmp(const uint8_t *bytes,
                    size_t length,
                    char *output,
                    size_t output_capacity);
bool sn_decode_ntp(const uint8_t *bytes,
                   size_t length,
                   char *output,
                   size_t output_capacity);
bool sn_decode_quic(const uint8_t *bytes,
                    size_t length,
                    char *output,
                    size_t output_capacity);
bool sn_decode_rtp(const uint8_t *bytes,
                   size_t length,
                   char *output,
                   size_t output_capacity);
bool sn_decode_rtcp(const uint8_t *bytes,
                    size_t length,
                    char *output,
                    size_t output_capacity);
bool sn_decode_syslog(const uint8_t *bytes,
                      size_t length,
                      char *output,
                      size_t output_capacity);
bool sn_decode_radius(const uint8_t *bytes,
                      size_t length,
                      char *output,
                      size_t output_capacity);
bool sn_decode_tacacs(const uint8_t *bytes,
                      size_t length,
                      char *output,
                      size_t output_capacity);
bool sn_decode_dns(const uint8_t *bytes,
                   size_t length,
                   char *output,
                   size_t output_capacity);
bool sn_decode_mdns(const uint8_t *bytes,
                    size_t length,
                    char *output,
                    size_t output_capacity);
bool sn_decode_dns_tcp(const uint8_t *bytes,
                       size_t length,
                       char *output,
                       size_t output_capacity);
bool sn_decode_tls(const uint8_t *bytes,
                   size_t length,
                   char *output,
                   size_t output_capacity);
bool sn_decode_dhcp4(const uint8_t *bytes,
                     size_t length,
                     char *output,
                     size_t output_capacity);
bool sn_decode_dhcp6(const uint8_t *bytes,
                     size_t length,
                     char *output,
                     size_t output_capacity);
bool sn_decode_icmpv6(const uint8_t *bytes,
                      size_t length,
                      char *output,
                      size_t output_capacity);
bool sn_decode_stp(const uint8_t *bytes,
                   size_t length,
                   char *output,
                   size_t output_capacity);
bool sn_decode_rstp(const uint8_t *bytes,
                    size_t length,
                    char *output,
                    size_t output_capacity);
bool sn_decode_ripng(const uint8_t *bytes,
                     size_t length,
                     char *output,
                     size_t output_capacity);
bool sn_decode_rip(const uint8_t *bytes,
                   size_t length,
                   char *output,
                   size_t output_capacity);
bool sn_decode_isis(const uint8_t *bytes,
                    size_t length,
                    char *output,
                    size_t output_capacity);
bool sn_decode_hsrp(const uint8_t *bytes,
                    size_t length,
                    char *output,
                    size_t output_capacity);
bool sn_decode_glbp(const uint8_t *bytes,
                    size_t length,
                    char *output,
                    size_t output_capacity);
bool sn_decode_ndp(const uint8_t *bytes,
                   size_t length,
                   char *output,
                   size_t output_capacity);

#endif
