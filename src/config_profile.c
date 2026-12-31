#include "sniffit_ng/config_profiles.h"

#include "sniffit_config_template.h"
#include "sniffit_ng/config.h"

static bool config_loads(const char *path, char *error, size_t error_capacity)
{
    struct sn_app_config config;

    sn_config_init(&config);
    return sn_config_load_file(path, &config, error, error_capacity);
}

/* Add a renamed key to .renamed so that older files keep their value. */
const struct sn_config_profile sn_sniffit_config_profile = {
    .template_text = (const char *)sn_config_template,
    .acknowledgments = {SN_CONFIG_DECODE_ACK_COMMENT, SN_CONFIG_PLUGIN_ACK_COMMENT, NULL},
    /* The narrower per-feature lines used before 0.1.7. */
    .legacy_acknowledgments = {
        "## User has acknowledged to behave ethically and inspect only authorized traffic.",
        "## User acknowledges Telnet hex display can expose credentials and private traffic.",
        "## User acknowledges mDNS hex display can expose private device and service names.",
        "## User acknowledges scancap stores and displays packet bytes from unauthenticated sources.",
        NULL,
    },
    .fallback_settings = "",
    .new_file_settings = (const char *)sn_config_template,
    .loads = config_loads,
};
