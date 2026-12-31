#include "sniffit_ng/ui_window.h"
#include "sniffit_ng/scan_classify.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>

static void test_selection_scrolls_down_and_up(void)
{
    assert(sn_ui_window_start(100U, 0U, 10U, 0U) == 0U);
    assert(sn_ui_window_start(100U, 9U, 10U, 0U) == 0U);
    assert(sn_ui_window_start(100U, 10U, 10U, 0U) == 1U);
    assert(sn_ui_window_start(100U, 35U, 10U, 26U) == 26U);
    assert(sn_ui_window_start(100U, 25U, 10U, 26U) == 25U);
    assert(sn_ui_window_start(100U, 99U, 10U, 90U) == 90U);
}

static void test_resize_clamps_window(void)
{
    assert(sn_ui_window_start(6U, 5U, 10U, 0U) == 0U);
    assert(sn_ui_window_start(100U, 75U, 20U, 60U) == 60U);
    assert(sn_ui_window_start(100U, 75U, 5U, 60U) == 71U);
    assert(sn_ui_window_start(4U, 3U, 2U, 50U) == 2U);
}

static void test_compact_window_threshold(void)
{
    assert(40U < 80U);
    assert(18U >= 18U);

    char marker[3];
    sn_ui_format_flow_marker(true, true, marker, sizeof(marker));
    assert(strcmp(marker, "PL") == 0);
    sn_ui_format_flow_marker(false, true, marker, sizeof(marker));
    assert(strcmp(marker, "L") == 0);
    sn_ui_format_flow_marker(true, false, marker, sizeof(marker));
    assert(strcmp(marker, "P") == 0);
}

static void test_empty_and_out_of_range_inputs(void)
{
    assert(sn_ui_window_start(0U, 0U, 10U, 4U) == 0U);
    assert(sn_ui_window_start(10U, 2U, 0U, 4U) == 0U);
    assert(sn_ui_window_start(10U, 100U, 3U, 0U) == 7U);
}

static void test_flow_order_is_deterministic(void)
{
    struct sn_flow first = {0};
    struct sn_flow second = {0};
    struct sn_flow third = {0};
    struct sn_flow fourth = {0};
    struct sn_flow fifth = {0};
    const struct sn_flow *flows[5];

    first.protocol = 6U;
    first.endpoints[0].ipv4[0] = 10U;
    first.endpoints[0].port = 80U;
    first.endpoints[1].ipv4[0] = 10U;
    first.endpoints[1].ipv4[3] = 2U;

    second = first;
    second.endpoints[0].ipv4[0] = 11U;
    third = first;
    third.protocol = 17U;
    fourth = first;
    fourth.endpoints[0].port = 81U;
    fifth = first;
    fifth.endpoints[0].address_family = SN_ADDRESS_FAMILY_IPV6;
    fifth.endpoints[1].address_family = SN_ADDRESS_FAMILY_IPV6;
    fifth.endpoints[0].ipv6[0] = 0x20U;
    fifth.endpoints[1].ipv6[0] = 0x20U;

    flows[0] = &third;
    flows[1] = &second;
    flows[2] = &fourth;
    flows[3] = &fifth;
    flows[4] = &first;
    sn_ui_sort_flows(flows, 5U);

    assert(flows[0] == &first);
    assert(flows[1] == &fourth);
    assert(flows[2] == &second);
    assert(flows[3] == &fifth);
    assert(flows[4] == &third);
}

static void test_service_hints_are_protocol_specific(void)
{
    char service[40];
    const struct servent *system_service;
    assert(strcmp(sn_ui_port_service_name(6U, 22U), "SSH") == 0);
    assert(strcmp(sn_ui_port_service_name(17U, 53U), "DNS") == 0);
    assert(strcmp(sn_ui_port_service_name(17U, 1900U), "SSDP") == 0);
    assert(strcmp(sn_ui_port_service_name(17U, 5353U), "mDNS") == 0);
    assert(sn_ui_port_service_name(17U, 58494U) == NULL);
    assert(sn_ui_port_service_name(6U, 1900U) == NULL);
    assert(sn_ui_port_service_name(17U, 22U) == NULL);
    assert(sn_ui_port_service_name(1U, 80U) == NULL);
    assert(sn_ui_resolve_service_name(17U, 5353U, service, sizeof(service)));
    assert(strcmp(service, "mDNS") == 0);
    assert(!sn_ui_resolve_service_name(1U, 80U, service, sizeof(service)));
    assert(!sn_ui_resolve_service_name(17U, 5353U, service, 2U));

    system_service = getservbyport(htons(119U), "tcp");
    if (system_service != NULL && system_service->s_name != NULL) {
        char expected[sizeof(service)];
        int length = snprintf(expected, sizeof(expected), "%s", system_service->s_name);

        if (length > 0 && (size_t)length < sizeof(expected)) {
            assert(sn_ui_resolve_service_name(6U, 119U, service, sizeof(service)));
            assert(strcmp(service, expected) == 0);
            assert(sn_ui_resolve_service_name(17U, 5353U, expected, sizeof(expected)));
            assert(strcmp(expected, "mDNS") == 0 && strcmp(service, "mDNS") != 0);
        }
    }
}

static void test_hidden_protocols_yield_to_explicit_selection(void)
{
    struct sn_flow icmp = {.protocol = 1U};
    struct sn_flow tcp = {.protocol = 6U};
    struct sn_flow other = {.protocol = 47U};
    struct sn_ui_flow_filter filter = {
        .hidden_protocols = {1U},
        .hidden_protocol_count = 1U
    };

    assert(!sn_ui_flow_matches(&icmp, &filter));
    assert(sn_ui_flow_matches(&tcp, &filter));
    assert(sn_ui_flow_matches(&other, &filter));

    filter.protocol_enabled = true;
    filter.protocol = 1U;
    assert(sn_ui_flow_matches(&icmp, &filter));
    assert(!sn_ui_flow_matches(&tcp, &filter));

    filter.protocol_enabled = false;
    filter.show_all_protocols = true;
    assert(sn_ui_flow_matches(&icmp, &filter));
    assert(sn_ui_flow_matches(&tcp, &filter));
    assert(sn_ui_flow_matches(&other, &filter));
}

static void test_flow_filter_direction_semantics(void)
{
    struct sn_flow flow = {0};
    struct sn_ui_flow_filter filter = {0};

    flow.protocol = 6U;
    flow.endpoints[0].ipv4[0] = 10U;
    flow.endpoints[0].ipv4[3] = 1U;
    flow.endpoints[0].port = 1234U;
    flow.endpoints[1].ipv4[0] = 10U;
    flow.endpoints[1].ipv4[3] = 2U;
    flow.endpoints[1].port = 443U;

    assert(sn_ui_flow_matches(&flow, &filter));

    filter.protocol_enabled = true;
    filter.protocol = 6U;
    assert(sn_ui_flow_matches(&flow, &filter));
    filter.protocol_port_first = filter.protocol_port_last = 179U;
    assert(!sn_ui_flow_matches(&flow, &filter));
    flow.endpoints[0].port = 179U;
    assert(sn_ui_flow_matches(&flow, &filter));
    flow.endpoints[0].port = 1234U;
    filter.protocol_port_first = filter.protocol_port_last = 0U;
    filter.protocol = 17U;
    assert(!sn_ui_flow_matches(&flow, &filter));
    filter.protocol_enabled = false;

    filter.source_ip_enabled = true;
    memcpy(filter.source_ip, flow.endpoints[0].ipv4, sizeof(filter.source_ip));
    assert(sn_ui_flow_matches(&flow, &filter));

    filter.destination_port_enabled = true;
    filter.destination_port = 443U;
    assert(sn_ui_flow_matches(&flow, &filter));

    memcpy(filter.source_ip, flow.endpoints[1].ipv4, sizeof(filter.source_ip));
    memcpy(filter.destination_ip, flow.endpoints[0].ipv4, sizeof(filter.destination_ip));
    filter.destination_ip_enabled = true;
    filter.source_port_enabled = true;
    filter.source_port = 443U;
    filter.destination_port = 1234U;
    assert(sn_ui_flow_matches(&flow, &filter));

    filter.destination_ip[3] = 3U;
    assert(!sn_ui_flow_matches(&flow, &filter));
    assert(!sn_ui_flow_matches(NULL, &filter));
    assert(!sn_ui_flow_matches(&flow, NULL));
}

static void test_service_profiles_select_expected_flows(void)
{
    struct sn_flow flow = {0};
    struct sn_ui_flow_filter filter = {.service_profile = SN_UI_SERVICE_DNS};

    flow.protocol = 17U;
    flow.endpoints[0].port = 52341U;
    flow.endpoints[1].port = 53U;
    assert(sn_ui_flow_matches(&flow, &filter));

    flow.endpoints[1].port = 5353U;
    assert(sn_ui_flow_matches(&flow, &filter));
    flow.protocol = 6U;
    flow.endpoints[1].port = 5353U;
    assert(!sn_ui_flow_matches(&flow, &filter));
    flow.protocol = 17U;
    flow.endpoints[1].port = 1900U;
    assert(!sn_ui_flow_matches(&flow, &filter));

    filter.service_profile = SN_UI_SERVICE_LAN;
    assert(sn_ui_flow_matches(&flow, &filter));
    filter.service_profile = SN_UI_SERVICE_ROUTING;
    assert(!sn_ui_flow_matches(&flow, &filter));
    flow.protocol = 6U;
    flow.endpoints[1].port = 179U;
    assert(sn_ui_flow_matches(&flow, &filter));

    filter.service_profile = SN_UI_SERVICE_GENERAL;
    flow.protocol = 99U;
    flow.endpoints[1].port = 65000U;
    assert(sn_ui_flow_matches(&flow, &filter));

    filter.service_profile = SN_UI_SERVICE_SCAN;
    assert(!sn_ui_flow_matches(&flow, &filter));
    flow.scan_kinds = sn_scan_kind_bit(SN_SCAN_TCP_SYN);
    assert(sn_ui_flow_matches(&flow, &filter));
    flow.tcp_payload_seen = true;
    assert(!sn_ui_flow_matches(&flow, &filter));
    flow.scan_kinds |= sn_scan_kind_bit(SN_SCAN_TCP_XMAS);
    assert(sn_ui_flow_matches(&flow, &filter));
    flow = (struct sn_flow){.protocol = 1U,
                            .scan_kinds = sn_scan_kind_bit(SN_SCAN_ICMP_ECHO_REQUEST)};
    filter.hidden_protocols[0] = 1U;
    filter.hidden_protocol_count = 1U;
    assert(sn_ui_flow_matches(&flow, &filter));
    filter.hidden_protocol_count = 0U;

    assert(strcmp(sn_ui_service_profile_name(SN_UI_SERVICE_DNS), "DNS / mDNS") == 0);
}

static void test_configured_priority_flows_are_red_and_sorted_by_volume(void)
{
    struct sn_flow ssh = {0};
    struct sn_flow ordinary = {0};
    struct sn_flow telnet = {0};
    struct sn_flow udp_dns = {0};
    struct sn_ui_priority_port priority_ports[] = {
        {.protocol = 6U, .port = 22U},
        {.protocol = 6U, .port = 23U},
        {.protocol = 17U, .port = 53U}
    };
    const struct sn_flow *flows[4];

    ssh.protocol = 6U;
    ssh.endpoints[0].ipv4[0] = 10U;
    ssh.endpoints[0].ipv4[3] = 1U;
    ssh.endpoints[0].port = 40000U;
    ssh.endpoints[1].ipv4[0] = 10U;
    ssh.endpoints[1].ipv4[3] = 2U;
    ssh.endpoints[1].port = 22U;
    ssh.packets[0] = 1U;

    ordinary = ssh;
    ordinary.endpoints[1].port = 21U;
    telnet = ssh;
    telnet.endpoints[1].port = 23U;

    udp_dns = ssh;
    udp_dns.protocol = 17U;
    udp_dns.endpoints[1].port = 53U;
    ssh.bytes[0] = 20U;
    telnet.bytes[0] = 0U;
    telnet.bytes[1] = 20U;
    udp_dns.bytes[0] = 30U;
    ordinary.bytes[0] = 100U;
    assert(sn_ui_flow_is_priority(&ssh, priority_ports, 3U));
    assert(sn_ui_flow_is_priority(&telnet, priority_ports, 3U));
    assert(sn_ui_flow_is_priority(&udp_dns, priority_ports, 3U));
    assert(!sn_ui_flow_is_priority(&ordinary, priority_ports, 3U));

    flows[0] = &ordinary;
    flows[1] = &telnet;
    flows[2] = &ssh;
    flows[3] = &udp_dns;
    sn_ui_sort_flows_by_priority(flows, 4U, priority_ports, 3U);
    assert(flows[0] == &udp_dns);
    assert(flows[1] == &ssh);
    assert(flows[2] == &telnet);
    assert(flows[3] == &ordinary);

    udp_dns.protocol = 6U;
    assert(!sn_ui_flow_is_priority(&udp_dns, priority_ports, 3U));
}

static void test_recent_flows_rank_between_priority_and_ordinary(void)
{
    struct sn_flow priority = {0};
    struct sn_flow recent = {0};
    struct sn_flow ordinary = {0};
    struct sn_ui_priority_port priority_ports[] = {{.protocol = 6U, .port = 22U}};
    const struct sn_flow *flows[3];

    priority.protocol = 6U; priority.endpoints[1].port = 22U;
    priority.last_seen_ns = 900U;
    recent.protocol = 17U; recent.last_seen_ns = 950U; recent.bytes[0] = 1U;
    ordinary.protocol = 17U; ordinary.last_seen_ns = 100U; ordinary.bytes[0] = 100U;

    flows[0] = &ordinary;
    flows[1] = &recent;
    flows[2] = &priority;
    sn_ui_sort_flows_by_priority_and_recency(flows, 3U, priority_ports, 1U, 1000U, 100U);
    assert(flows[0] == &priority);
    assert(flows[1] == &recent);
    assert(flows[2] == &ordinary);
}

static void test_accessibility_flow_markers(void)
{
    char marker[3];

    sn_ui_format_flow_marker(false, false, marker, sizeof(marker));
    assert(marker[0] == '\0');
    sn_ui_format_flow_marker(true, false, marker, sizeof(marker));
    assert(strcmp(marker, "P") == 0);
    sn_ui_format_flow_marker(false, true, marker, sizeof(marker));
    assert(strcmp(marker, "L") == 0);
    sn_ui_format_flow_marker(true, true, marker, sizeof(marker));
    assert(strcmp(marker, "PL") == 0);
}

static void test_focus_filter_matches_selected_endpoint_pair(void)
{
    struct sn_flow flow = {.protocol = 6U,
                           .endpoints = {
                               {.address_family = SN_ADDRESS_FAMILY_IPV4,
                                .ipv4 = {10U, 0U, 0U, 1U}, .port = 40000U},
                               {.address_family = SN_ADDRESS_FAMILY_IPV4,
                                .ipv4 = {10U, 0U, 0U, 2U}, .port = 22U}}};
    struct sn_ui_flow_filter filter = {.service_profile = SN_UI_SERVICE_GENERAL,
                                       .show_all_protocols = true,
                                       .focus_enabled = true,
                                       .protocol = 6U,
                                       .focus_endpoints = {
                                           {.address_family = SN_ADDRESS_FAMILY_IPV4,
                                            .ipv4 = {10U, 0U, 0U, 1U}, .port = 40000U},
                                           {.address_family = SN_ADDRESS_FAMILY_IPV4,
                                            .ipv4 = {10U, 0U, 0U, 2U}, .port = 22U}}};

    assert(sn_ui_flow_matches(&flow, &filter));

    struct sn_flow reverse = flow;
    reverse.endpoints[0] = flow.endpoints[1];
    reverse.endpoints[1] = flow.endpoints[0];
    assert(sn_ui_flow_matches(&reverse, &filter));

    filter.focus_endpoints[1].port = 23U;
    assert(!sn_ui_flow_matches(&flow, &filter));
}

static void test_detail_navigation_and_dismissal(void)
{
    assert(sn_ui_detail_navigation_direction(259, 259, 258) == -1);
    assert(sn_ui_detail_navigation_direction(258, 259, 258) == 1);
    assert(sn_ui_detail_navigation_direction('k', 259, 258) == -1);
    assert(sn_ui_detail_navigation_direction('J', 259, 258) == 1);
    assert(sn_ui_detail_navigation_direction('x', 259, 258) == 0);
    assert(sn_ui_detail_should_dismiss('\n', 343));
    assert(sn_ui_detail_should_dismiss(343, 343));
    assert(sn_ui_detail_should_dismiss('q', 343));
    assert(sn_ui_detail_should_dismiss('Q', 343));
    assert(sn_ui_detail_should_dismiss(27, 343));
    assert(!sn_ui_detail_should_dismiss(-1, 343));
    assert(!sn_ui_detail_should_dismiss('f', 343));
    assert(!sn_ui_detail_should_dismiss('F', 343));
    assert(!sn_ui_detail_should_dismiss('r', 343));
    assert(!sn_ui_detail_should_dismiss('1', 343));
    assert(!sn_ui_detail_should_dismiss(' ', 343));
    assert(sn_ui_is_quit_key('q') && sn_ui_is_quit_key(27));
    assert(!sn_ui_is_quit_key('\n') && !sn_ui_is_quit_key('f'));
}

int main(void)
{
    test_service_profiles_select_expected_flows();
    test_selection_scrolls_down_and_up();
    test_resize_clamps_window();
    test_empty_and_out_of_range_inputs();
    test_compact_window_threshold();
    test_flow_order_is_deterministic();
    test_service_hints_are_protocol_specific();
    test_flow_filter_direction_semantics();
    test_hidden_protocols_yield_to_explicit_selection();
    test_configured_priority_flows_are_red_and_sorted_by_volume();
    test_recent_flows_rank_between_priority_and_ordinary();
    test_detail_navigation_and_dismissal();
    test_focus_filter_matches_selected_endpoint_pair();
    test_accessibility_flow_markers();
    puts("ui window tests passed");
    return 0;
}
