#define _POSIX_C_SOURCE 200809L

#include "sniffit_ng/config.h"
#include "test_temp.h"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void write_config_file(char *path, const char *contents)
{
    char template[4096];
    int descriptor;
    FILE *stream;

    assert(sn_test_temp_template(template, sizeof(template), "sniffit-ng-config"));
    descriptor = mkstemp(template);
    assert(descriptor >= 0);
    stream = fdopen(descriptor, "w");
    assert(stream != NULL);
    assert(fputs(contents, stream) >= 0);
    assert(fclose(stream) == 0);
    assert(snprintf(path, 80U, "%s", template) > 0);
}

static void test_payload_inspection_requires_recorded_ack(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;

    write_config_file(path, "inspect_payloads = true\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(strstr(error, "acknowledgment") != NULL);
    assert(unlink(path) == 0);

    write_config_file(path,
        "inspect_payloads = true\n"
        SN_CONFIG_DECODE_ACK_COMMENT "\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.inspect_payloads);
    assert(config.decode_acknowledged);
    assert(unlink(path) == 0);
}

static void test_startup_options(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;

    sn_config_init(&config);
    assert(config.startup_delay_ms == 4000U && !config.startup_wait_for_space);
    write_config_file(path, "startup_delay_ms = 0\nstartup_wait_for_space = true\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.startup_delay_ms == 0U && config.startup_wait_for_space);
    assert(unlink(path) == 0);
    write_config_file(path, "startup_delay_ms = 60000\nstartup_wait_for_space = false\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.startup_delay_ms == 60000U && !config.startup_wait_for_space);
    assert(unlink(path) == 0);
    write_config_file(path, "theme = neo\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(strcmp(config.theme, "neo") == 0);
    assert(unlink(path) == 0);
    const char *invalid[] = {"startup_delay_ms = 60001\n", "startup_delay_ms = -1\n",
                             "startup_delay_ms = 1.5\n", "startup_wait_for_space = yes\n",
                             "theme =\n", "theme = a-name-that-is-too-long\n",
                             "theme = neo\ntheme = cool\n",
                             "startup_delay_ms = 1\nstartup_delay_ms = 2\n",
                             "startup_wait_for_space = true\nstartup_wait_for_space = false\n"};
    for (size_t index = 0U; index < sizeof(invalid) / sizeof(invalid[0]); ++index) {
        write_config_file(path, invalid[index]);
        assert(!sn_config_load_file(path, &config, error, sizeof(error)));
        assert(unlink(path) == 0);
    }
}

static void test_payload_inspection_defaults_off(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;

    write_config_file(path, "inspect_payloads = false\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(!config.inspect_payloads);
    assert(!config.decode_acknowledged);
    assert(!config.external_plugins_acknowledged);
    assert(!config.full_decode);
    assert(!config.all_full_decode);
    assert(!config.mdns_full_decode);
    assert(!config.resolve_external_addr);
    assert(!config.show_raw_flows);
    assert(!config.tainted_extensions);
    assert(config.ui_priority_count == 2U);
    assert(config.ui_priority_ports[0].protocol == 6U);
    assert(config.ui_priority_ports[0].port == 22U);
    assert(config.ui_priority_ports[1].protocol == 6U);
    assert(config.ui_priority_ports[1].port == 23U);
    for (size_t index = 0U; index < SN_DECODER_MODULE_COUNT; ++index) {
        assert(config.decoder_modes[index] == SN_DECODER_SIMPLIFIED);
    }
    assert(unlink(path) == 0);
}

static void test_full_decode_requires_specific_ack(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;
    static const char *const sensitive_settings[] = {
        "inspect_payloads = true\n",
        "full_decode = true\n",
        "all_full_decode = true\n",
        "mdns_full_decode = true\n",
        "scan_full_decode = true\n",
        "enable_cve_2026_142748_detection = true\n",
        "tls = raw\n",
    };

    for (size_t index = 0U;
         index < sizeof(sensitive_settings) / sizeof(sensitive_settings[0]); ++index) {
        char combined[1024];

        write_config_file(path, sensitive_settings[index]);
        assert(!sn_config_load_file(path, &config, error, sizeof(error)));
        assert(unlink(path) == 0);
        (void)snprintf(combined, sizeof(combined), "%s%s\n",
                       sensitive_settings[index], SN_CONFIG_DECODE_ACK_COMMENT);
        write_config_file(path, combined);
        assert(sn_config_load_file(path, &config, error, sizeof(error)));
        assert(config.decode_acknowledged);
        assert(unlink(path) == 0);
    }

    write_config_file(path, "tainted_extensions = true\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(strstr(error, "external plugin") != NULL);
    assert(unlink(path) == 0);

    write_config_file(path, "tainted_extensions = true\n"
                      SN_CONFIG_PLUGIN_ACK_COMMENT "\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.tainted_extensions && config.external_plugins_acknowledged);
    assert(!config.decode_acknowledged);
    assert(unlink(path) == 0);

    write_config_file(path, "cve_detection_log = relative.jsonl\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(strstr(error, "cve_detection_log") != NULL);
    assert(unlink(path) == 0);

    write_config_file(path, "cve_detection_log = /tmp/nemesiis-alerts.jsonl\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(strcmp(config.cve_detection_log_path, "/tmp/nemesiis-alerts.jsonl") == 0);
    assert(unlink(path) == 0);
}

static void test_all_full_decode_configuration(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;

    write_config_file(path, "all_full_decode = true\n" SN_CONFIG_DECODE_ACK_COMMENT "\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.all_full_decode && config.decode_acknowledged);
    assert(unlink(path) == 0);

    write_config_file(path, SN_CONFIG_DECODE_ACK_COMMENT "\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.decode_acknowledged && !config.all_full_decode);
    assert(unlink(path) == 0);

    write_config_file(path, "all_full_decode = false\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(!config.all_full_decode && !config.decode_acknowledged);
    assert(unlink(path) == 0);

    write_config_file(path, "all_full_decode = maybe\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(strstr(error, "all_full_decode") != NULL);
    assert(unlink(path) == 0);

    write_config_file(path, "all_full_decode = false\nall_full_decode = false\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);
}

static void test_ui_priority_ports_parse_tcp_and_udp(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;

    write_config_file(path, "ui_priority = 22/tcp, 23/tcp, 53/udp\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.ui_priority_count == 3U);
    assert(config.ui_priority_ports[0].protocol == 6U);
    assert(config.ui_priority_ports[0].port == 22U);
    assert(config.ui_priority_ports[1].protocol == 6U);
    assert(config.ui_priority_ports[1].port == 23U);
    assert(config.ui_priority_ports[2].protocol == 17U);
    assert(config.ui_priority_ports[2].port == 53U);
    assert(unlink(path) == 0);

    write_config_file(path, "ui_priority =\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.ui_priority_count == 0U);
    assert(unlink(path) == 0);
}

static void test_ui_priority_ports_reject_invalid_entries(void)
{
    static const char *invalid_values[] = {
        "0/tcp", "65536/tcp", "22/sctp", "22/tcp,", "22/tcp,22/tcp", "/udp"
    };

    for (size_t index = 0U; index < sizeof(invalid_values) / sizeof(invalid_values[0]); ++index) {
        char path[80];
        char error[256] = {0};
        char contents[128];
        struct sn_app_config config;

        assert(snprintf(contents, sizeof(contents), "ui_priority = %s\n",
                        invalid_values[index]) > 0);
        write_config_file(path, contents);
        assert(!sn_config_load_file(path, &config, error, sizeof(error)));
        assert(strstr(error, "ui_priority") != NULL);
        assert(unlink(path) == 0);
    }

    {
        char path[80];
        char error[256] = {0};
        struct sn_app_config config;
        write_config_file(path, "ui_priority = 22/tcp\nui_priority = 53/udp\n");
        assert(!sn_config_load_file(path, &config, error, sizeof(error)));
        assert(unlink(path) == 0);
    }
}

static void test_raw_flow_and_tainted_extension_options(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;

    write_config_file(path,
        "show_raw_flows = true\n"
        "tainted_extensions = true\n"
        SN_CONFIG_PLUGIN_ACK_COMMENT "\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.show_raw_flows);
    assert(config.tainted_extensions);
    assert(unlink(path) == 0);

    write_config_file(path, "tainted_extensions = maybe\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(strstr(error, "tainted_extensions") != NULL);
    assert(unlink(path) == 0);

    write_config_file(path,
        "show_raw_flows = true\n"
        "show_raw_flows = false\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);
}

static void test_decoder_modes_are_named_and_validated(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;

    write_config_file(path,
        "dns = raw\n"
        "http = simplified\n"
        "telnet = raw\n"
        "ssh = raw\n"
        SN_CONFIG_DECODE_ACK_COMMENT "\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.decoder_modes[SN_DECODER_DNS] == SN_DECODER_RAW);
    assert(config.decoder_modes[SN_DECODER_HTTP] == SN_DECODER_SIMPLIFIED);
    assert(config.decoder_modes[SN_DECODER_TELNET] == SN_DECODER_RAW);
    assert(config.decoder_modes[SN_DECODER_SSH] == SN_DECODER_RAW);
    assert(unlink(path) == 0);

    write_config_file(path, "dns = detailed\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(strstr(error, "raw or simplified") != NULL);
    assert(unlink(path) == 0);

    write_config_file(path, "dns = raw\ndns = simplified\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);
}

static void test_external_address_lookup_is_opt_in(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;

    write_config_file(path, "resolve_external_addr = true\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.resolve_external_addr);
    assert(unlink(path) == 0);

    write_config_file(path, "resolve_external_addr = false\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(!config.resolve_external_addr);
    assert(unlink(path) == 0);

    write_config_file(path, "resolve_external_addr = maybe\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(strstr(error, "resolve_external_addr") != NULL);
    assert(unlink(path) == 0);

    write_config_file(path,
                      "resolve_external_addr = false\n"
                      "resolve_external_addr = true\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);
}

static void test_unknown_duplicate_and_invalid_values_are_rejected(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;

    write_config_file(path, "unknown = true\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);

    write_config_file(path, "inspect_payloads = maybe\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);

    write_config_file(path, "inspect_payloads = false\ninspect_payloads = true\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);
}

static void test_hide_protocol_defaults_and_parsing(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;

    sn_config_init(&config);
    assert(config.hide_protocol_count == 1U && config.hide_protocols[0] == 1U);

    write_config_file(path, "inspect_payloads = false\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.hide_protocol_count == 1U && config.hide_protocols[0] == 1U);
    assert(unlink(path) == 0);

    write_config_file(path, "hide_protocol = icmp, IGMP,vrrp\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.hide_protocol_count == 3U);
    assert(config.hide_protocols[0] == 1U && config.hide_protocols[1] == 2U &&
           config.hide_protocols[2] == 112U);
    assert(unlink(path) == 0);

    write_config_file(path, "hide_protocol =\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.hide_protocol_count == 0U);
    assert(unlink(path) == 0);

    static const char *const invalid[] = {
        "hide_protocol = gre\n", "hide_protocol = icmp,icmp\n",
        "hide_protocol = icmp,\n", "hide_protocol = icmp\nhide_protocol = udp\n"
    };
    for (size_t index = 0U; index < sizeof(invalid) / sizeof(invalid[0]); ++index) {
        write_config_file(path, invalid[index]);
        assert(!sn_config_load_file(path, &config, error, sizeof(error)));
        assert(unlink(path) == 0);
    }
}

static void test_priority_log_rotation_keys(void)
{
    struct sn_app_config config;
    char error[128];
    char path[80];

    sn_config_init(&config);
    assert(config.priority_log_max_bytes == 10UL * 1024UL * 1024UL);
    assert(config.priority_log_keep == 7U);
    write_config_file(path, "priority_log_max_mb = 2\npriority_log_keep = 3\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.priority_log_max_bytes == 2UL * 1024UL * 1024UL);
    assert(config.priority_log_keep == 3U);
    assert(unlink(path) == 0);
    write_config_file(path, "priority_log_max_mb = 0\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);
    write_config_file(path, "priority_log_keep = 101\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);
    write_config_file(path, "priority_log_keep = abc\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);
}

static void test_priority_log_path(void)
{
    char path[80];
    char error[256] = {0};
    struct sn_app_config config;

    sn_config_init(&config);
    assert(config.priority_log_path[0] == '\0');

    write_config_file(path, "priority_log = /var/tmp/sniffit-priority.jsonl\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(strcmp(config.priority_log_path, "/var/tmp/sniffit-priority.jsonl") == 0);
    assert(unlink(path) == 0);

    write_config_file(path, "priority_log =\n");
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    assert(config.priority_log_path[0] == '\0');
    assert(unlink(path) == 0);

    write_config_file(path, "priority_log = relative.jsonl\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);

    write_config_file(path, "priority_log = /a\npriority_log = /b\n");
    assert(!sn_config_load_file(path, &config, error, sizeof(error)));
    assert(unlink(path) == 0);
}

int main(void)
{
    test_startup_options();
    test_priority_log_path();
    test_priority_log_rotation_keys();
    test_hide_protocol_defaults_and_parsing();
    test_payload_inspection_requires_recorded_ack();
    test_payload_inspection_defaults_off();
    test_full_decode_requires_specific_ack();
    test_all_full_decode_configuration();
    test_ui_priority_ports_parse_tcp_and_udp();
    test_ui_priority_ports_reject_invalid_entries();
    test_external_address_lookup_is_opt_in();
    test_unknown_duplicate_and_invalid_values_are_rejected();
    test_raw_flow_and_tainted_extension_options();
    test_decoder_modes_are_named_and_validated();
    puts("config tests passed");
    return 0;
}
