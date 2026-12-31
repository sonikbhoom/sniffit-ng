#include "sniffit_ng/ui_window.h"
#include "sniffit_ng/scan_classify.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

void sn_ui_format_flow_marker(bool priority, bool local,
                             char *output, size_t capacity)
{
    if (output == NULL || capacity == 0U) {
        return;
    }
    if (priority && local) {
        (void)snprintf(output, capacity, "PL");
    } else if (priority) {
        (void)snprintf(output, capacity, "P");
    } else if (local) {
        (void)snprintf(output, capacity, "L");
    } else {
        output[0] = '\0';
    }
}

size_t sn_ui_window_start(size_t item_count,
                          size_t selected,
                          size_t visible_count,
                          size_t current_start)
{
    size_t maximum_start;

    if (item_count == 0U || visible_count == 0U) {
        return 0U;
    }
    if (selected >= item_count) {
        selected = item_count - 1U;
    }
    maximum_start = item_count > visible_count ? item_count - visible_count : 0U;
    if (current_start > maximum_start) {
        current_start = maximum_start;
    }
    if (selected < current_start) {
        current_start = selected;
    } else if (selected - current_start >= visible_count) {
        current_start = selected - visible_count + 1U;
    }
    return current_start;
}

static int compare_endpoint(const struct sn_flow_endpoint *left,
                            const struct sn_flow_endpoint *right)
{
    int address_order;

    if (left->address_family != right->address_family) {
        return left->address_family < right->address_family ? -1 : 1;
    }
    if (left->address_family == SN_ADDRESS_FAMILY_IPV6) {
        address_order = memcmp(left->ipv6, right->ipv6, sizeof(left->ipv6));
    } else {
        address_order = memcmp(left->ipv4, right->ipv4, sizeof(left->ipv4));
    }

    if (address_order != 0) {
        return address_order;
    }
    if (left->port < right->port) {
        return -1;
    }
    if (left->port > right->port) {
        return 1;
    }
    return 0;
}

static int compare_flows(const struct sn_flow *left, const struct sn_flow *right)
{
    if (left->protocol != right->protocol) {
        return left->protocol < right->protocol ? -1 : 1;
    }

    int endpoint_order = compare_endpoint(&left->endpoints[0], &right->endpoints[0]);
    if (endpoint_order != 0) {
        return endpoint_order;
    }
    return compare_endpoint(&left->endpoints[1], &right->endpoints[1]);
}

static int compare_flow_pointers(const void *left, const void *right)
{
    const struct sn_flow *const *left_flow = left;
    const struct sn_flow *const *right_flow = right;

    return compare_flows(*left_flow, *right_flow);
}

void sn_ui_sort_flows(const struct sn_flow **flows, size_t flow_count)
{
    if (flows != NULL && flow_count > 1U) {
        qsort(flows, flow_count, sizeof(*flows), compare_flow_pointers);
    }
}

bool sn_ui_flow_is_priority(const struct sn_flow *flow,
                            const struct sn_ui_priority_port *priority_ports,
                            size_t priority_count)
{
    if (flow == NULL || priority_ports == NULL) {
        return false;
    }
    for (size_t priority_index = 0U; priority_index < priority_count;
         ++priority_index) {
        if (flow->protocol == priority_ports[priority_index].protocol &&
            (flow->endpoints[0].port == priority_ports[priority_index].port ||
             flow->endpoints[1].port == priority_ports[priority_index].port)) {
            return true;
        }
    }
    return false;
}

static uint64_t flow_total_bytes(const struct sn_flow *flow)
{
    if (UINT64_MAX - flow->bytes[0] < flow->bytes[1]) {
        return UINT64_MAX;
    }
    return flow->bytes[0] + flow->bytes[1];
}

void sn_ui_sort_flows_by_priority(const struct sn_flow **flows,
                                  size_t flow_count,
                                  const struct sn_ui_priority_port *priority_ports,
                                  size_t priority_count)
{
    if (flows == NULL || flow_count < 2U) {
        return;
    }
    for (size_t index = 1U; index < flow_count; ++index) {
        const struct sn_flow *current = flows[index];
        bool current_priority = sn_ui_flow_is_priority(
            current, priority_ports, priority_count);
        size_t insertion = index;

        while (insertion > 0U) {
            const struct sn_flow *previous = flows[insertion - 1U];
            bool previous_priority = sn_ui_flow_is_priority(
                previous, priority_ports, priority_count);
            uint64_t current_bytes = flow_total_bytes(current);
            uint64_t previous_bytes = flow_total_bytes(previous);
            bool precedes = current_priority != previous_priority ?
                current_priority : current_bytes != previous_bytes ?
                    current_bytes > previous_bytes :
                    compare_flows(current, previous) < 0;

            if (!precedes) {
                break;
            }
            flows[insertion] = previous;
            --insertion;
        }
        flows[insertion] = current;
    }
}

void sn_ui_sort_flows_by_priority_and_recency(
    const struct sn_flow **flows,
    size_t flow_count,
    const struct sn_ui_priority_port *priority_ports,
    size_t priority_count,
    uint64_t now_ns,
    uint64_t recent_window_ns)
{
    if (flows == NULL || flow_count < 2U) {
        return;
    }
    for (size_t index = 1U; index < flow_count; ++index) {
        const struct sn_flow *current = flows[index];
        bool current_priority = sn_ui_flow_is_priority(current, priority_ports, priority_count);
        bool current_recent = now_ns >= current->last_seen_ns &&
                              now_ns - current->last_seen_ns <= recent_window_ns;
        size_t insertion = index;

        while (insertion > 0U) {
            const struct sn_flow *previous = flows[insertion - 1U];
            bool previous_priority = sn_ui_flow_is_priority(previous, priority_ports, priority_count);
            bool previous_recent = now_ns >= previous->last_seen_ns &&
                                   now_ns - previous->last_seen_ns <= recent_window_ns;
            uint64_t current_bytes = flow_total_bytes(current);
            uint64_t previous_bytes = flow_total_bytes(previous);
            bool precedes;

            if (current_priority != previous_priority) {
                precedes = current_priority;
            } else if (current_priority) {
                precedes = current_bytes != previous_bytes ?
                    current_bytes > previous_bytes :
                    compare_flows(current, previous) < 0;
            } else if (current_recent != previous_recent) {
                precedes = current_recent;
            } else if (current_recent) {
                precedes = previous->last_seen_ns < current->last_seen_ns ||
                    (previous->last_seen_ns == current->last_seen_ns &&
                     compare_flows(current, previous) < 0);
            } else if (current_bytes != previous_bytes) {
                precedes = current_bytes > previous_bytes;
            } else {
                precedes = compare_flows(current, previous) < 0;
            }

            if (!precedes) {
                break;
            }
            flows[insertion] = previous;
            --insertion;
        }
        flows[insertion] = current;
    }
}

const char *sn_ui_port_service_name(uint8_t protocol, uint16_t port)
{
    if (protocol == 6U) {
        switch (port) {
        case 20U: return "FTP-data";
        case 21U: return "FTP";
        case 22U: return "SSH";
        case 23U: return "Telnet";
        case 25U: return "SMTP";
        case 53U: return "DNS";
        case 80U: return "HTTP";
        case 110U: return "POP3";
        case 143U: return "IMAP";
        case 443U: return "HTTPS";
        case 587U: return "Submission";
        case 993U: return "IMAPS";
        case 995U: return "POP3S";
        case 8080U: return "HTTP-alt";
        default: return NULL;
        }
    }
    if (protocol == 17U) {
        switch (port) {
        case 53U: return "DNS";
        case 67U: return "DHCP-server";
        case 68U: return "DHCP-client";
        case 69U: return "TFTP";
        case 123U: return "NTP";
        case 161U: return "SNMP";
        case 443U: return "QUIC";
        case 1900U: return "SSDP";
        case 5353U: return "mDNS";
        default: return NULL;
        }
    }
    return NULL;
}

bool sn_ui_resolve_service_name(uint8_t protocol, uint16_t port, char *name, size_t capacity)
{
    const char *service;
    size_t length;

    if (name == NULL || capacity == 0U) {
        return false;
    }
    name[0] = '\0';
    if (port == 0U || (protocol != 6U && protocol != 17U)) {
        return false;
    }
    service = sn_ui_port_service_name(protocol, port);
    if (service == NULL) {
        const struct servent *entry = getservbyport(htons(port), protocol == 6U ? "tcp" : "udp");
        if (entry == NULL || entry->s_name == NULL) {
            return false;
        }
        service = entry->s_name;
    }
    for (length = 0U; length < capacity && service[length] != '\0'; ++length) {
        unsigned char byte = (unsigned char)service[length];
        if (byte < 0x21U || byte > 0x7eU) {
            return false;
        }
    }
    if (length == 0U || length == capacity) {
        return false;
    }
    memcpy(name, service, length + 1U);
    return true;
}

static bool endpoint_matches(const struct sn_flow_endpoint *endpoint,
                             bool ip_enabled,
                             const uint8_t ip[4],
                             bool port_enabled,
                             uint16_t port)
{
    return (!ip_enabled || (ip != NULL && memcmp(endpoint->ipv4, ip, 4U) == 0)) &&
           (!port_enabled || endpoint->port == port);
}

const char *sn_ui_service_profile_name(enum sn_ui_service_profile profile)
{
    switch (profile) {
    case SN_UI_SERVICE_GENERAL: return "general";
    case SN_UI_SERVICE_DNS: return "DNS / mDNS";
    case SN_UI_SERVICE_LAN: return "LAN IPv4";
    case SN_UI_SERVICE_ROUTING: return "routing";
    case SN_UI_SERVICE_SCAN: return "scan / trace";
    default: return "unknown";
    }
}

static bool flow_has_port(const struct sn_flow *flow, uint16_t port)
{
    return flow->endpoints[0].port == port || flow->endpoints[1].port == port;
}

static bool matches_service_profile(const struct sn_flow *flow,
                                   enum sn_ui_service_profile profile)
{
    switch (profile) {
    case SN_UI_SERVICE_GENERAL:
        return true;
    case SN_UI_SERVICE_DNS:
        return ((flow->protocol == 6U || flow->protocol == 17U) && flow_has_port(flow, 53U)) ||
               (flow->protocol == 17U && flow_has_port(flow, 5353U));
    case SN_UI_SERVICE_LAN:
        return flow->protocol == 1U || flow->protocol == 2U || flow->protocol == 112U ||
               (flow->protocol == 6U && flow_has_port(flow, 53U)) ||
               (flow->protocol == 17U &&
                (flow_has_port(flow, 53U) || flow_has_port(flow, 67U) ||
                 flow_has_port(flow, 68U) || flow_has_port(flow, 123U) ||
                 flow_has_port(flow, 1900U) || flow_has_port(flow, 5353U)));
    case SN_UI_SERVICE_ROUTING:
        return (flow->protocol == 6U && flow_has_port(flow, 179U)) ||
               flow->protocol == 47U || flow->protocol == 89U;
    case SN_UI_SERVICE_SCAN:
        /* SYN flows drop out once TCP payload shows a real session. */
        return (flow->scan_kinds & ~sn_scan_kind_bit(SN_SCAN_TCP_SYN)) != 0U ||
               ((flow->scan_kinds & sn_scan_kind_bit(SN_SCAN_TCP_SYN)) != 0U &&
                !flow->tcp_payload_seen);
    default:
        return false;
    }
}

bool sn_ui_flow_matches(const struct sn_flow *flow,
                        const struct sn_ui_flow_filter *filter)
{
    if (flow == NULL || filter == NULL) {
        return false;
    }
    if (filter->focus_enabled) {
        bool exact_pair = flow->protocol == filter->protocol;
        bool forward = exact_pair;
        bool reverse = exact_pair;
        if (exact_pair) {
            forward = flow->endpoints[0].address_family == SN_ADDRESS_FAMILY_IPV4 &&
                      flow->endpoints[1].address_family == SN_ADDRESS_FAMILY_IPV4 &&
                      filter->focus_endpoints[0].address_family == SN_ADDRESS_FAMILY_IPV4 &&
                      filter->focus_endpoints[1].address_family == SN_ADDRESS_FAMILY_IPV4 &&
                      memcmp(flow->endpoints[0].ipv4, filter->focus_endpoints[0].ipv4, 4U) == 0 &&
                      flow->endpoints[0].port == filter->focus_endpoints[0].port &&
                      memcmp(flow->endpoints[1].ipv4, filter->focus_endpoints[1].ipv4, 4U) == 0 &&
                      flow->endpoints[1].port == filter->focus_endpoints[1].port;
            reverse = flow->endpoints[0].address_family == SN_ADDRESS_FAMILY_IPV4 &&
                      flow->endpoints[1].address_family == SN_ADDRESS_FAMILY_IPV4 &&
                      filter->focus_endpoints[0].address_family == SN_ADDRESS_FAMILY_IPV4 &&
                      filter->focus_endpoints[1].address_family == SN_ADDRESS_FAMILY_IPV4 &&
                      memcmp(flow->endpoints[0].ipv4, filter->focus_endpoints[1].ipv4, 4U) == 0 &&
                      flow->endpoints[0].port == filter->focus_endpoints[1].port &&
                      memcmp(flow->endpoints[1].ipv4, filter->focus_endpoints[0].ipv4, 4U) == 0 &&
                      flow->endpoints[1].port == filter->focus_endpoints[0].port;
            exact_pair = forward || reverse;
        }
        if (!exact_pair) {
            return false;
        }
    }
    if (!matches_service_profile(flow, filter->service_profile)) {
        return false;
    }
    if (filter->protocol_enabled) {
        if (flow->protocol != filter->protocol) {
            return false;
        }
        if (filter->protocol_port_first != 0U &&
            !((flow->endpoints[0].port >= filter->protocol_port_first &&
               flow->endpoints[0].port <= filter->protocol_port_last) ||
              (flow->endpoints[1].port >= filter->protocol_port_first &&
               flow->endpoints[1].port <= filter->protocol_port_last))) {
            return false;
        }
    } else if (!filter->show_all_protocols &&
               filter->service_profile != SN_UI_SERVICE_SCAN) {
        for (size_t index = 0U; index < filter->hidden_protocol_count &&
                                index < SN_CONFIG_HIDE_PROTOCOL_CAPACITY; ++index) {
            if (flow->protocol == filter->hidden_protocols[index]) {
                return false;
            }
        }
    }
    for (size_t source = 0U; source < 2U; ++source) {
        size_t destination = 1U - source;
        if (endpoint_matches(&flow->endpoints[source],
                             filter->source_ip_enabled, filter->source_ip,
                             filter->source_port_enabled, filter->source_port) &&
            endpoint_matches(&flow->endpoints[destination],
                             filter->destination_ip_enabled, filter->destination_ip,
                             filter->destination_port_enabled, filter->destination_port)) {
            return true;
        }
    }
    return false;
}

int sn_ui_detail_navigation_direction(int key, int up_key, int down_key)
{
    if (key == up_key || key == 'k' || key == 'K') {
        return -1;
    }
    if (key == down_key || key == 'j' || key == 'J') {
        return 1;
    }
    return 0;
}

bool sn_ui_is_quit_key(int key)
{
    return key == 'q' || key == 'Q' || key == 27;
}

bool sn_ui_detail_should_dismiss(int key, int enter_key)
{
    return key == '\n' || key == enter_key || sn_ui_is_quit_key(key);
}
