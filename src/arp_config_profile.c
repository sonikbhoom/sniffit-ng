#include "sniffit_ng/config_profiles.h"

#include "arpwatch_config_template.h"
#include "sniffit_ng/arp_config.h"

static bool config_loads(const char *path, char *error, size_t error_capacity)
{
    struct sn_arp_config config;

    return sn_arp_config_load(path, &config, error, error_capacity);
}

/* Add a renamed key to .renamed so that older files keep their value. */
const struct sn_config_profile sn_arp_config_profile = {
    .template_text = (const char *)arpwatch_config_template,
    .acknowledgments = {NULL},
    .legacy_acknowledgments = {NULL},
    /* Logging is on by default and needs a directory only the user can choose. */
    .fallback_settings = "packet_logging = false\naddress_logging = false\n",
    .new_file_settings = "tui = true\npacket_logging = false\naddress_logging = false\n",
    .new_file_note = "Logging is off. To turn it on, set log_directory to an existing "
                     "owner-only directory and enable packet_logging and address_logging.",
    .loads = config_loads,
};
